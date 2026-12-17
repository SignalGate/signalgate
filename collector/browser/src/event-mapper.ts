import type { FingerprintData } from './types';

/**
 * Flat event payload keyed by wire field name (the JSON names of the server's
 * Event fields, for example `gpu_renderer` or `timezone_offset`).
 */
export type FlatEventPayload = Record<string, unknown>;

function trunc16(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  return value.slice(0, 16).toLowerCase();
}

/**
 * Map the rich, nested detector output onto the flat, name-keyed shape the
 * rule engine understands. Fields are grouped by detector, mostly in
 * alphabetical order; the order carries no meaning on the wire.
 *
 * Null / undefined / empty values are omitted (matches Go `omitempty`).
 * Falsy-but-meaningful values (0, false) ARE kept.
 * Type coercions live here (ua_data_brands array → joined string; etc.).
 * The four hash fields (audio_fingerprint_hash, audio_frequency_data_hash,
 * canvas_fingerprint_hash, fonts_hash) are truncated to 16 lowercase hex chars.
 *
 * Metadata fields (ip, method, tenant_id, timestamp, user_id) are NOT
 * produced here — the tenant backend fills those in.
 */
export function toEventPayload(raw: Partial<FingerprintData>): FlatEventPayload {
  const out: FlatEventPayload = {};

  // put: omit null / undefined / '' / []. Keep 0 and false.
  const put = <T>(key: string, value: T | null | undefined): void => {
    if (value === null || value === undefined) return;
    if (typeof value === 'string' && value === '') return;
    if (Array.isArray(value) && value.length === 0) return;
    out[key] = value;
  };

  // putHash: truncate to 16 lowercase hex, then apply omit-empty.
  const putHash = (key: string, value: string | null | undefined): void => {
    const v = trunc16(value);
    if (v) put(key, v);
  };

  // ── screen ─────────────────────────────────────────────────────────
  const screen = raw.screen;
  if (screen) {
    put('color_depth', screen.color_depth);
    put('pixel_depth', screen.pixel_depth);
    put('screen_avail_height', screen.screen_avail_height);
    put('screen_height', screen.screen_height);
    put('screen_width', screen.screen_width);
  }

  // ── navigator ──────────────────────────────────────────────────────
  const nav = raw.navigator;
  if (nav) {
    put('cookie_enabled', nav.cookie_enabled);
    put('device_memory', nav.device_memory);
    put('hardware_concurrency', nav.hardware_concurrency);
    if (nav.languages && nav.languages.length > 0) {
      put('languages', Array.from(nav.languages));
      put('languages_length', nav.languages.length);
      put('main_language', nav.languages[0]);
    }
    put('max_touch_points', nav.max_touch_points);
    put('user_agent_platform', nav.platform);
  }

  // ── connection ─────────────────────────────────────────────────────
  const conn = raw.connection;
  if (conn) {
    put('connection_downlink', conn.downlink);
    put('connection_effective_type', conn.effectiveType);
    put('connection_rtt', conn.rtt);
  }

  // ── gpu ────────────────────────────────────────────────────────────
  const gpu = raw.gpu;
  if (gpu) {
    put('gpu_aliased_point_size_range_max', (() => {
      if (Array.isArray(gpu.aliased_point_size_range) && gpu.aliased_point_size_range.length >= 2) {
        return gpu.aliased_point_size_range[1];
      }
      return undefined;
    })());
    put('gpu_max_anisotropy', gpu.max_anisotropy);
    put('gpu_max_combined_texture_image_units', gpu.max_combined_texture_image_units);
    put('gpu_max_renderbuffer_size', gpu.max_renderbuffer_size);
    put('gpu_max_texture_size', gpu.max_texture_size);
    put('gpu_max_varying_vectors', gpu.max_varying_vectors);
    put('gpu_max_vertex_attribs', gpu.max_vertex_attribs);
    put('gpu_renderer', gpu.renderer);
    put('gpu_shading_language_version', gpu.shading_language_version);
    put('gpu_vendor', gpu.vendor);
    put('gpu_webgl2_supported', gpu.webgl2_supported);
    put('gpu_webgl_version', gpu.webgl_version);
  }

  // ── canvas ─────────────────────────────────────────────────────────
  if (raw.canvas) {
    putHash('canvas_fingerprint_hash', raw.canvas.canvas_fingerprint_hash);
  }

  // ── fonts ──────────────────────────────────────────────────────────
  if (raw.fonts) {
    put('fonts_count', raw.fonts.fonts_count);
    putHash('fonts_hash', raw.fonts.fonts_hash);
  }

  // ── timezone ───────────────────────────────────────────────────────
  const tz = raw.timezone;
  if (tz) {
    put('timezone', tz.timezone);
    put('timezone_date_format_locale', tz.date_format_locale);
    put('timezone_dst_supported', tz.dst_supported);
    put('timezone_offset', tz.timezone_offset);
    put('timezone_offset_jan', tz.timezone_offset_jan);
    put('timezone_offset_jun', tz.timezone_offset_jun);
  }

  // ── user agent (UA-CH) ─────────────────────────────────────────────
  const ua = raw.user_agent;
  if (ua) {
    // Event expects a string, not an array — join on comma.
    if (Array.isArray(ua.ua_data_brands) && ua.ua_data_brands.length > 0) {
      put('ua_data_brands', ua.ua_data_brands.join(','));
    }
    put('ua_data_platform', ua.ua_data_platform);
  }

  // ── user agent high entropy ────────────────────────────────────────
  const hue = raw.user_agent_high_entropy;
  if (hue) {
    put('user_agent_high_entropy_architecture', hue.architecture);
    put('user_agent_high_entropy_bitness', hue.bitness);
    put('user_agent_high_entropy_model', hue.model);
    put('user_agent_high_entropy_platform_version', hue.platform_version);
  }

  // ── audio ──────────────────────────────────────────────────────────
  const audio = raw.audio;
  if (audio) {
    putHash('audio_fingerprint_hash', audio.audio_fingerprint_hash);
    putHash('audio_frequency_data_hash', audio.frequency_data_hash);
    put('audio_oscillator_sum', audio.oscillator_sum);
    const ctx = audio.audio_context_properties;
    if (ctx) {
      put('audio_base_latency', ctx.base_latency);
      put('audio_channel_count', ctx.channel_count);
      put('audio_max_channel_count', ctx.max_channel_count);
      put('audio_sample_rate', ctx.sample_rate);
    }
  }

  // ── battery ────────────────────────────────────────────────────────
  if (raw.battery) {
    put('battery_charging', raw.battery.charging);
    put('battery_level', raw.battery.level);
  }

  // ── webrtc ─────────────────────────────────────────────────────────
  const rtc = raw.webrtc;
  if (rtc) {
    if (Array.isArray(rtc.webrtc_local_ips) && rtc.webrtc_local_ips.length > 0) {
      put('webrtc_local_ips', rtc.webrtc_local_ips);
    }
    put('webrtc_stun_reflexive_ip', rtc.webrtc_stun_reflexive_ip);
    put('webrtc_supported', rtc.webrtc_supported);
  }

  return out;
}
