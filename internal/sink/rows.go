package sink

import (
	"encoding/json"
	"log/slog"
	"time"

	"github.com/SignalGate/signalgate/internal/model"
)

// The column lists must match migrations/clickhouse (the schema tests check
// name, order and table shape). If the Event struct grows a field that is
// also added to the schema, extend eventColumns and eventRow in lockstep;
// checkColumns and checkRow follow.

// eventColumns is the column list of the events table: the request
// metadata, custom, the fingerprint fields grouped by the detector that
// produces them (in the order of model.Event and of the schema file), then
// envelope_error, the one server-set column both tables share. No verdict
// and no other checks-only column.
// Kept in lockstep with eventRow below. DO NOT reorder without changing both.
var eventColumns = []string{
	// Required metadata
	"ip", "method", "tenant_id", "timestamp", "user_id",
	// Analytics passthrough (slot 5, after user_id)
	"custom",
	// screen
	"color_depth", "pixel_depth", "screen_avail_height", "screen_height", "screen_width",
	// navigator
	"cookie_enabled", "device_memory", "hardware_concurrency", "languages",
	"languages_length", "main_language", "max_touch_points", "user_agent_platform",
	// connection
	"connection_downlink", "connection_effective_type", "connection_rtt",
	// gpu
	"gpu_aliased_point_size_range_max", "gpu_max_anisotropy",
	"gpu_max_combined_texture_image_units", "gpu_max_renderbuffer_size",
	"gpu_max_texture_size", "gpu_max_varying_vectors", "gpu_max_vertex_attribs",
	"gpu_renderer", "gpu_shading_language_version", "gpu_vendor",
	"gpu_webgl2_supported", "gpu_webgl_version",
	// canvas
	"canvas_fingerprint_hash",
	// fonts
	"fonts_count", "fonts_hash",
	// timezone
	"timezone", "timezone_date_format_locale", "timezone_dst_supported",
	"timezone_offset", "timezone_offset_jan", "timezone_offset_jun",
	// user agent (UA-CH)
	"ua_data_brands", "ua_data_platform",
	// user agent high entropy
	"user_agent_high_entropy_architecture", "user_agent_high_entropy_bitness",
	"user_agent_high_entropy_model", "user_agent_high_entropy_platform_version",
	// audio
	"audio_fingerprint_hash", "audio_frequency_data_hash", "audio_oscillator_sum",
	"audio_base_latency", "audio_channel_count", "audio_max_channel_count",
	"audio_sample_rate",
	// battery
	"battery_charging", "battery_level",
	// webrtc
	"webrtc_local_ips", "webrtc_stun_reflexive_ip", "webrtc_supported",
	// server-set, both tables
	"envelope_error",
}

// checksTail is the server-set tail of the checks table, after the columns
// it shares with events: the check's latency, its verdict, the matched rule
// ids and its id, in that order.
var checksTail = []string{"processing_time_us", "verdict", "rules", "check_id"}

// checkColumns is the column list of the checks table: eventColumns, then
// checksTail (check_id last).
var checkColumns = append(append([]string(nil), eventColumns...), checksTail...)

// Pointer-type conversion helpers. clickhouse-go v2 will not auto-convert
// *int to Nullable(UInt16) etc. — the Go type must match the column's
// underlying width/signedness, wrapped in a pointer for Nullable.
//
// The unsigned helpers SATURATE at the column's maximum rather than wrapping.
// A plain uint8(*p) turns 260 into 4: a number that looks small and ordinary,
// the worst outcome for a count whose signal is that it is abnormally large.
// Saturating keeps an extreme value extreme; under-range (negative) clamps
// to 0 for the same reason.
func clampToU8(p *int) *uint8 {
	if p == nil {
		return nil
	}
	v := *p
	switch {
	case v < 0:
		v = 0
	case v > 255:
		v = 255
	}
	u := uint8(v)
	return &u
}

func toU8(p *int) *uint8 { return clampToU8(p) }

func toU16(p *int) *uint16 {
	if p == nil {
		return nil
	}
	v := *p
	switch {
	case v < 0:
		v = 0
	case v > 65535:
		v = 65535
	}
	u := uint16(v)
	return &u
}

func toU32(p *int) *uint32 {
	if p == nil {
		return nil
	}
	v := *p
	switch {
	case v < 0:
		v = 0
	case v > 4294967295:
		v = 4294967295
	}
	u := uint32(v)
	return &u
}
func toI16(p *int) *int16 {
	if p == nil {
		return nil
	}
	v := int16(*p)
	return &v
}
func toF32(p *float64) *float32 {
	if p == nil {
		return nil
	}
	v := float32(*p)
	return &v
}

// encodeCustom JSON-encodes the analytics passthrough for the custom String
// column. A nil map and an encoding error give "": custom never drops the
// row. The event's own map is not modified.
func encodeCustom(custom map[string]interface{}) string {
	if custom == nil {
		return ""
	}
	b, err := json.Marshal(custom)
	if err != nil {
		return ""
	}
	return string(b)
}

// eventRow maps an Event into ClickHouse column values in eventColumns' order.
// Nullable columns receive Go pointers of the exact ClickHouse width
// (via the to* helpers above); clickhouse-go passes NULL when the pointer
// is nil. Value columns get their zero value when absent (the schema gives
// them an empty-string default), so "" survives a round-trip.
// verdict is NOT included: it is only in the checks table, via checkRow.
// envelope_error is the event's EnvelopeError ("" when the envelope opened).
func eventRow(e *model.Event) []any {
	// timestamp is an RFC 3339 string in Event; ClickHouse's DateTime64(3)
	// accepts a time.Time. RFC3339 covers the numeric-offset forms too
	// (e.g. 2006-01-02T15:04:05+00:00).
	//
	// On parse failure (malformed outer timestamp): log a warning and fall back
	// to the current time so the row is not dropped. The bad timestamp is
	// surfaced in logs for investigation rather than silently overwritten.
	ts, err := time.Parse(time.RFC3339, e.Timestamp)
	if err != nil {
		slog.Warn("event row: the timestamp is not RFC 3339; the row is stored at the current time",
			slog.String("err", err.Error()))
		ts = time.Now().UTC()
	}

	// Array fields default to empty slice, never nil — avoids ClickHouse
	// "expected non-null" errors on Array(String).
	langs := e.Languages
	if langs == nil {
		langs = []string{}
	}
	webrtcIPs := e.WebRTCLocalIPs
	if webrtcIPs == nil {
		webrtcIPs = []string{}
	}

	// Column widths: color_depth/pixel_depth/screen_*/fonts_count/
	// gpu_max_combined_*/gpu_max_varying_vectors/gpu_max_vertex_attribs = UInt16;
	// hardware_concurrency/languages_length/max_touch_points/audio_*channel_count
	// = UInt8; connection_rtt/gpu_max_renderbuffer_size/gpu_max_texture_size/
	// audio_sample_rate = UInt32; device_memory/connection_downlink/
	// gpu_aliased_*/gpu_max_anisotropy/battery_level = Float32;
	// audio_oscillator_sum/audio_base_latency = Float64; timezone_offset* =
	// Int16 (signed).
	return []any{
		// Required metadata
		e.IP, e.Method, e.TenantID, ts, e.UserID,
		// Analytics passthrough at slot 5, a JSON-encoded String.
		encodeCustom(e.Custom),
		// screen
		toU16(e.ColorDepth), toU16(e.PixelDepth), toU16(e.ScreenAvailHeight), toU16(e.ScreenHeight), toU16(e.ScreenWidth),
		// navigator
		e.CookieEnabled, toF32(e.DeviceMemory), toU8(e.HardwareConcurrency), langs,
		toU8(e.LanguagesLength), e.MainLanguage, toU8(e.MaxTouchPoints), e.UserAgentPlatform,
		// connection
		toF32(e.ConnectionDownlink), e.ConnectionEffType, toU32(e.ConnectionRTT),
		// gpu
		toF32(e.GPUAliasedPointSizeRangeMax), toF32(e.GPUMaxAnisotropy),
		toU16(e.GPUMaxCombinedTexImageUnits), toU32(e.GPUMaxRenderbufferSize),
		toU32(e.GPUMaxTextureSize), toU16(e.GPUMaxVaryingVectors), toU16(e.GPUMaxVertexAttribs),
		e.GPURenderer, e.GPUShadingLangVer, e.GPUVendor,
		e.GPUWebGL2Supported, e.GPUWebGLVersion,
		// canvas
		e.CanvasFingerprintHash,
		// fonts
		toU16(e.FontsCount), e.FontsHash,
		// timezone
		e.Timezone, e.TimezoneDateFormatLocale, e.TimezoneDSTSupported,
		toI16(e.TimezoneOffset), toI16(e.TimezoneOffsetJan), toI16(e.TimezoneOffsetJun),
		// user agent (UA-CH)
		e.UADataBrands, e.UADataPlatform,
		// user agent high entropy
		e.UAHighEntropyArchitecture, e.UAHighEntropyBitness,
		e.UAHighEntropyModel, e.UAHighEntropyPlatformVersion,
		// audio
		e.AudioFingerprintHash, e.AudioFrequencyDataHash, e.AudioOscillatorSum,
		e.AudioBaseLatency, toU8(e.AudioChannelCount), toU8(e.AudioMaxChannelCount),
		toU32(e.AudioSampleRate),
		// battery
		e.BatteryCharging, toF32(e.BatteryLevel),
		// webrtc
		webrtcIPs, e.WebRTCSTUNReflexiveIP, e.WebRTCSupported,
		// server-set, both tables
		e.EnvelopeError,
	}
}

// checkRow maps an Event into ClickHouse column values in checkColumns' order.
// It is the event row values followed by processing_time_us (UInt32), the
// verdict, the matched rule IDs and the check id (a UUID; the zero UUID when
// unset) as the final element. Rules coalesces nil to an empty []string{} —
// clickhouse-go maps []string to Array(String) and rejects a nil slice on a
// non-Nullable Array column.
func checkRow(e *model.Event) []any {
	rules := e.Rules
	if rules == nil {
		rules = []string{}
	}
	return append(eventRow(e), clampToU32(e.ProcessingTimeUS), e.Verdict, rules, e.CheckID)
}

// clampToU32 is the processing_time_us value: saturated at the UInt32
// maximum (about 71 minutes) and clamped to 0 below, never wrapped.
func clampToU32(v int64) uint32 {
	switch {
	case v < 0:
		return 0
	case v > 4294967295:
		return 4294967295
	}
	return uint32(v)
}
