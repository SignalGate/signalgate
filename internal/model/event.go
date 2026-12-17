package model

import (
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/SignalGate/signalgate/internal/core/fields"
)

// Event is the fully assembled event that flows through the rule engine
// and on to the event sink. It combines required metadata (from the outer
// request body) with optional fingerprint fields (from the encrypted payload).
//
// The fingerprint fields are the rows of the canonical field table
// (internal/core/fields): each JSON tag is a row's name, which is also the
// collector's wire name, the ClickHouse column and the rule field. They are
// grouped by the detector that produces them, in the table's order; the order
// carries no meaning on the wire. The drift tests of this package pin the
// fields against the table in both directions, with their Go types.
type Event struct {
	// ── Required metadata (outer body + authenticated tenant, never the payload) ─
	IP        string `json:"ip"`
	Method    string `json:"method"`
	TenantID  string `json:"tenant_id"`
	Timestamp string `json:"timestamp"`
	UserID    string `json:"user_id"`
	// Verdict is the resolved check action persisted for analytics
	// ("allow" | "block" | "dry_run_block"). Set server-side for /v1/check;
	// empty string for /v1/log. Never read from the request body.
	Verdict string `json:"verdict"`
	// ProcessingTimeUS is the check's whole-request server time in
	// microseconds, stamped server-side before persisting to checks (the
	// value returned in the /v1/check response). Zero and omitted from JSON
	// for /v1/log events — events has no such column.
	ProcessingTimeUS int64 `json:"processing_time_us,omitempty"`
	// Rules is the list of ALL matched rule UUIDs from engine.Evaluate,
	// stamped server-side for /v1/check and persisted to checks.rules
	// (Array(String)). Empty when no rule matched or the envelope did not
	// open. Never set for /v1/log events — events has no such column
	// (omitempty).
	Rules []string `json:"rules,omitempty"`
	// CheckID is the server-generated id of a /v1/check (a UUIDv7): returned
	// in the response and persisted to checks.check_id. The zero UUID (and
	// omitted from JSON) for /v1/log events — events has no such column.
	// Never read from the request.
	CheckID uuid.UUID `json:"check_id,omitzero"`
	// EnvelopeError is the raw code (internal/envelope) of an envelope that
	// was missing or did not open, persisted to envelope_error in both
	// tables; empty when it opened. Never read from the request: the
	// envelope's inner decode drops every server-set name.
	EnvelopeError string `json:"envelope_error,omitempty"`

	// ── Analytics passthrough (top-level, NOT in the FieldValue engine switch) ─
	// The request's custom object, for both routes. Persisted to the
	// custom column as JSON text.
	Custom map[string]interface{} `json:"custom,omitempty"`

	// ── screen ───────────────────────────────────────────────────────────
	ColorDepth        *int `json:"color_depth,omitempty"`
	PixelDepth        *int `json:"pixel_depth,omitempty"`
	ScreenAvailHeight *int `json:"screen_avail_height,omitempty"`
	ScreenHeight      *int `json:"screen_height,omitempty"`
	ScreenWidth       *int `json:"screen_width,omitempty"`

	// ── navigator ────────────────────────────────────────────────────────
	CookieEnabled       *bool    `json:"cookie_enabled,omitempty"`
	DeviceMemory        *float64 `json:"device_memory,omitempty"`
	HardwareConcurrency *int     `json:"hardware_concurrency,omitempty"`
	Languages           []string `json:"languages,omitempty"`
	LanguagesLength     *int     `json:"languages_length,omitempty"`
	MainLanguage        string   `json:"main_language,omitempty"`
	MaxTouchPoints      *int     `json:"max_touch_points,omitempty"`
	UserAgentPlatform   string   `json:"user_agent_platform,omitempty"`

	// ── connection ───────────────────────────────────────────────────────
	ConnectionDownlink *float64 `json:"connection_downlink,omitempty"`
	ConnectionEffType  string   `json:"connection_effective_type,omitempty"`
	ConnectionRTT      *int     `json:"connection_rtt,omitempty"`

	// ── gpu ──────────────────────────────────────────────────────────────
	GPUAliasedPointSizeRangeMax *float64 `json:"gpu_aliased_point_size_range_max,omitempty"`
	GPUMaxAnisotropy            *float64 `json:"gpu_max_anisotropy,omitempty"`
	GPUMaxCombinedTexImageUnits *int     `json:"gpu_max_combined_texture_image_units,omitempty"`
	GPUMaxRenderbufferSize      *int     `json:"gpu_max_renderbuffer_size,omitempty"`
	GPUMaxTextureSize           *int     `json:"gpu_max_texture_size,omitempty"`
	GPUMaxVaryingVectors        *int     `json:"gpu_max_varying_vectors,omitempty"`
	GPUMaxVertexAttribs         *int     `json:"gpu_max_vertex_attribs,omitempty"`
	GPURenderer                 string   `json:"gpu_renderer,omitempty"`
	GPUShadingLangVer           string   `json:"gpu_shading_language_version,omitempty"`
	GPUVendor                   string   `json:"gpu_vendor,omitempty"`
	GPUWebGL2Supported          *bool    `json:"gpu_webgl2_supported,omitempty"`
	GPUWebGLVersion             string   `json:"gpu_webgl_version,omitempty"`

	// ── canvas ───────────────────────────────────────────────────────────
	CanvasFingerprintHash string `json:"canvas_fingerprint_hash,omitempty"`

	// ── fonts ────────────────────────────────────────────────────────────
	FontsCount *int   `json:"fonts_count,omitempty"`
	FontsHash  string `json:"fonts_hash,omitempty"`

	// ── timezone ─────────────────────────────────────────────────────────
	Timezone                 string `json:"timezone,omitempty"`
	TimezoneDateFormatLocale string `json:"timezone_date_format_locale,omitempty"`
	TimezoneDSTSupported     *bool  `json:"timezone_dst_supported,omitempty"`
	TimezoneOffset           *int   `json:"timezone_offset,omitempty"`
	TimezoneOffsetJan        *int   `json:"timezone_offset_jan,omitempty"`
	TimezoneOffsetJun        *int   `json:"timezone_offset_jun,omitempty"`

	// ── user agent (UA-CH) ───────────────────────────────────────────────
	UADataBrands   string `json:"ua_data_brands,omitempty"`
	UADataPlatform string `json:"ua_data_platform,omitempty"`

	// ── user agent high entropy ──────────────────────────────────────────
	UAHighEntropyArchitecture    string `json:"user_agent_high_entropy_architecture,omitempty"`
	UAHighEntropyBitness         string `json:"user_agent_high_entropy_bitness,omitempty"`
	UAHighEntropyModel           string `json:"user_agent_high_entropy_model,omitempty"`
	UAHighEntropyPlatformVersion string `json:"user_agent_high_entropy_platform_version,omitempty"`

	// ── audio ────────────────────────────────────────────────────────────
	AudioFingerprintHash   string   `json:"audio_fingerprint_hash,omitempty"`
	AudioFrequencyDataHash string   `json:"audio_frequency_data_hash,omitempty"`
	AudioOscillatorSum     *float64 `json:"audio_oscillator_sum,omitempty"`
	AudioBaseLatency       *float64 `json:"audio_base_latency,omitempty"`
	AudioChannelCount      *int     `json:"audio_channel_count,omitempty"`
	AudioMaxChannelCount   *int     `json:"audio_max_channel_count,omitempty"`
	AudioSampleRate        *int     `json:"audio_sample_rate,omitempty"`

	// ── battery ──────────────────────────────────────────────────────────
	BatteryCharging *bool    `json:"battery_charging,omitempty"`
	BatteryLevel    *float64 `json:"battery_level,omitempty"`

	// ── webrtc ───────────────────────────────────────────────────────────
	WebRTCLocalIPs        []string `json:"webrtc_local_ips,omitempty"`
	WebRTCSTUNReflexiveIP string   `json:"webrtc_stun_reflexive_ip,omitempty"`
	WebRTCSupported       *bool    `json:"webrtc_supported,omitempty"`
}

// FieldValue returns the string representation of a field by its predicate name.
// Uses a switch (not reflection) for hot-path performance. It resolves exactly
// the predicate fields of internal/core/fields (fields.IsPredicateField): the
// four request fields and every row of the field table; a field that is
// absent (NULL, the empty string or an empty list) reports false.
//
// A float field is rendered as ClickHouse's toString renders its column
// (Float32 or Float64, as migrations/clickhouse declares it), which is the
// text the miners read, so a mined `equal` or `in` on a float field matches
// the event it was mined from: 0.123456789 in a Float32 column is
// "0.12345679", 1e6 is "1000000", 2e-05 is "0.00002". The internal/sink
// tests pin each float field's width to its column and the rendering to a
// real ClickHouse.
func (e *Event) FieldValue(name string) (string, bool) {
	switch name {
	// Required metadata
	case "ip":
		return e.IP, e.IP != ""
	case "method":
		return e.Method, e.Method != ""
	case "tenant_id":
		return e.TenantID, e.TenantID != ""
	case "user_id":
		return e.UserID, e.UserID != ""

	// screen
	case "color_depth":
		return ptrInt(e.ColorDepth)
	case "pixel_depth":
		return ptrInt(e.PixelDepth)
	case "screen_avail_height":
		return ptrInt(e.ScreenAvailHeight)
	case "screen_height":
		return ptrInt(e.ScreenHeight)
	case "screen_width":
		return ptrInt(e.ScreenWidth)

	// navigator
	case "cookie_enabled":
		return ptrBool(e.CookieEnabled)
	case "device_memory":
		return ptrFloat32(e.DeviceMemory)
	case "hardware_concurrency":
		return ptrInt(e.HardwareConcurrency)
	case "languages":
		if len(e.Languages) > 0 {
			return strings.Join(e.Languages, ","), true
		}
		return "", false
	case "languages_length":
		return ptrInt(e.LanguagesLength)
	case "main_language":
		return e.MainLanguage, e.MainLanguage != ""
	case "max_touch_points":
		return ptrInt(e.MaxTouchPoints)
	case "user_agent_platform":
		return e.UserAgentPlatform, e.UserAgentPlatform != ""

	// connection
	case "connection_downlink":
		return ptrFloat32(e.ConnectionDownlink)
	case "connection_effective_type":
		return e.ConnectionEffType, e.ConnectionEffType != ""
	case "connection_rtt":
		return ptrInt(e.ConnectionRTT)

	// gpu
	case "gpu_aliased_point_size_range_max":
		return ptrFloat32(e.GPUAliasedPointSizeRangeMax)
	case "gpu_max_anisotropy":
		return ptrFloat32(e.GPUMaxAnisotropy)
	case "gpu_max_combined_texture_image_units":
		return ptrInt(e.GPUMaxCombinedTexImageUnits)
	case "gpu_max_renderbuffer_size":
		return ptrInt(e.GPUMaxRenderbufferSize)
	case "gpu_max_texture_size":
		return ptrInt(e.GPUMaxTextureSize)
	case "gpu_max_varying_vectors":
		return ptrInt(e.GPUMaxVaryingVectors)
	case "gpu_max_vertex_attribs":
		return ptrInt(e.GPUMaxVertexAttribs)
	case "gpu_renderer":
		return e.GPURenderer, e.GPURenderer != ""
	case "gpu_shading_language_version":
		return e.GPUShadingLangVer, e.GPUShadingLangVer != ""
	case "gpu_vendor":
		return e.GPUVendor, e.GPUVendor != ""
	case "gpu_webgl2_supported":
		return ptrBool(e.GPUWebGL2Supported)
	case "gpu_webgl_version":
		return e.GPUWebGLVersion, e.GPUWebGLVersion != ""

	// canvas
	case "canvas_fingerprint_hash":
		return e.CanvasFingerprintHash, e.CanvasFingerprintHash != ""

	// fonts
	case "fonts_count":
		return ptrInt(e.FontsCount)
	case "fonts_hash":
		return e.FontsHash, e.FontsHash != ""

	// timezone
	case "timezone":
		return e.Timezone, e.Timezone != ""
	case "timezone_date_format_locale":
		return e.TimezoneDateFormatLocale, e.TimezoneDateFormatLocale != ""
	case "timezone_dst_supported":
		return ptrBool(e.TimezoneDSTSupported)
	case "timezone_offset":
		return ptrInt(e.TimezoneOffset)
	case "timezone_offset_jan":
		return ptrInt(e.TimezoneOffsetJan)
	case "timezone_offset_jun":
		return ptrInt(e.TimezoneOffsetJun)

	// user agent (UA-CH)
	case "ua_data_brands":
		return e.UADataBrands, e.UADataBrands != ""
	case "ua_data_platform":
		return e.UADataPlatform, e.UADataPlatform != ""

	// user agent high entropy
	case "user_agent_high_entropy_architecture":
		return e.UAHighEntropyArchitecture, e.UAHighEntropyArchitecture != ""
	case "user_agent_high_entropy_bitness":
		return e.UAHighEntropyBitness, e.UAHighEntropyBitness != ""
	case "user_agent_high_entropy_model":
		return e.UAHighEntropyModel, e.UAHighEntropyModel != ""
	case "user_agent_high_entropy_platform_version":
		return e.UAHighEntropyPlatformVersion, e.UAHighEntropyPlatformVersion != ""

	// audio
	case "audio_fingerprint_hash":
		return e.AudioFingerprintHash, e.AudioFingerprintHash != ""
	case "audio_frequency_data_hash":
		return e.AudioFrequencyDataHash, e.AudioFrequencyDataHash != ""
	case "audio_oscillator_sum":
		return ptrFloat64(e.AudioOscillatorSum)
	case "audio_base_latency":
		return ptrFloat64(e.AudioBaseLatency)
	case "audio_channel_count":
		return ptrInt(e.AudioChannelCount)
	case "audio_max_channel_count":
		return ptrInt(e.AudioMaxChannelCount)
	case "audio_sample_rate":
		return ptrInt(e.AudioSampleRate)

	// battery
	case "battery_charging":
		return ptrBool(e.BatteryCharging)
	case "battery_level":
		return ptrFloat32(e.BatteryLevel)

	// webrtc
	case "webrtc_local_ips":
		if len(e.WebRTCLocalIPs) > 0 {
			return strings.Join(e.WebRTCLocalIPs, ","), true
		}
		return "", false
	case "webrtc_stun_reflexive_ip":
		return e.WebRTCSTUNReflexiveIP, e.WebRTCSTUNReflexiveIP != ""
	case "webrtc_supported":
		return ptrBool(e.WebRTCSupported)
	default:
		return "", false
	}
}

// ── pointer helpers (avoid verbose nil checks in the switch) ─────────

func ptrInt(p *int) (string, bool) {
	if p == nil {
		return "", false
	}
	return strconv.Itoa(*p), true
}

// ptrFloat32 renders a field stored in a Float32 column: the value rounded
// to float32 and printed as ClickHouse's toString prints the column, the
// text the miners read (fields.FormatFloat32).
func ptrFloat32(p *float64) (string, bool) {
	if p == nil {
		return "", false
	}
	return fields.FormatFloat32(*p), true
}

// ptrFloat64 renders a field stored in a Float64 column as ClickHouse's
// toString prints it (fields.FormatFloat64).
func ptrFloat64(p *float64) (string, bool) {
	if p == nil {
		return "", false
	}
	return fields.FormatFloat64(*p), true
}

func ptrBool(p *bool) (string, bool) {
	if p == nil {
		return "", false
	}
	return strconv.FormatBool(*p), true
}
