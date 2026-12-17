// The value type of every fingerprint field the collector sends, in the
// order of the server's canonical field table (internal/core/fields; the
// drift test in tests/event-fields.test.ts reads its JSON export and fails
// when this table differs from it).
//
// The server opens an envelope only when every field of the inner `fp`
// that is a table row has its row's type and, for an int or float row, a
// value within the range of its ClickHouse column; it refuses the whole
// envelope otherwise. conformFields therefore drops any value of the wrong
// type (NaN and Infinity, a fraction in an int field, a non-string array
// item) or out of its row's range (a negative value in an unsigned column,
// 70000 in a UInt16 one) before sealing, so one odd browser value costs
// that field, not the envelope.

import type { FlatEventPayload } from './event-mapper';

export type FieldType = 'string' | 'int' | 'float' | 'bool' | 'string_array';

export const FIELD_TYPES: Readonly<Record<string, FieldType>> = Object.freeze({
  // screen
  color_depth: 'int',
  pixel_depth: 'int',
  screen_avail_height: 'int',
  screen_height: 'int',
  screen_width: 'int',
  // navigator
  cookie_enabled: 'bool',
  device_memory: 'float',
  hardware_concurrency: 'int',
  languages: 'string_array',
  languages_length: 'int',
  main_language: 'string',
  max_touch_points: 'int',
  user_agent_platform: 'string',
  // connection
  connection_downlink: 'float',
  connection_effective_type: 'string',
  connection_rtt: 'int',
  // gpu
  gpu_aliased_point_size_range_max: 'float',
  gpu_max_anisotropy: 'float',
  gpu_max_combined_texture_image_units: 'int',
  gpu_max_renderbuffer_size: 'int',
  gpu_max_texture_size: 'int',
  gpu_max_varying_vectors: 'int',
  gpu_max_vertex_attribs: 'int',
  gpu_renderer: 'string',
  gpu_shading_language_version: 'string',
  gpu_vendor: 'string',
  gpu_webgl2_supported: 'bool',
  gpu_webgl_version: 'string',
  // canvas
  canvas_fingerprint_hash: 'string',
  // fonts
  fonts_count: 'int',
  fonts_hash: 'string',
  // timezone
  timezone: 'string',
  timezone_date_format_locale: 'string',
  timezone_dst_supported: 'bool',
  timezone_offset: 'int',
  timezone_offset_jan: 'int',
  timezone_offset_jun: 'int',
  // user agent (UA-CH)
  ua_data_brands: 'string',
  ua_data_platform: 'string',
  // user agent high entropy
  user_agent_high_entropy_architecture: 'string',
  user_agent_high_entropy_bitness: 'string',
  user_agent_high_entropy_model: 'string',
  user_agent_high_entropy_platform_version: 'string',
  // audio
  audio_fingerprint_hash: 'string',
  audio_frequency_data_hash: 'string',
  audio_oscillator_sum: 'float',
  audio_base_latency: 'float',
  audio_channel_count: 'int',
  audio_max_channel_count: 'int',
  audio_sample_rate: 'int',
  // battery
  battery_charging: 'bool',
  battery_level: 'float',
  // webrtc
  webrtc_local_ips: 'string_array',
  webrtc_stun_reflexive_ip: 'string',
  webrtc_supported: 'bool',
});

/** The inclusive bounds of a numeric field's ClickHouse column type. */
export interface FieldRange {
  readonly min: number;
  readonly max: number;
}

// The column types of the numeric rows. A Float32 bound is the largest
// finite float32 as a double, the number the server's field table writes
// (3.4028234663852886e+38); a Float64 bound is the largest finite double.
const UINT8: FieldRange = Object.freeze({ min: 0, max: 255 });
const UINT16: FieldRange = Object.freeze({ min: 0, max: 65535 });
const UINT32: FieldRange = Object.freeze({ min: 0, max: 4294967295 });
const INT16: FieldRange = Object.freeze({ min: -32768, max: 32767 });
const FLOAT32: FieldRange = Object.freeze({ min: -3.4028234663852886e38, max: 3.4028234663852886e38 });
const FLOAT64: FieldRange = Object.freeze({ min: -Number.MAX_VALUE, max: Number.MAX_VALUE });

/**
 * The range of every int and float row, in field-table order (the `range`
 * of fields.json; the drift test in tests/event-fields.test.ts pins it).
 * Rows of the other types have none.
 */
export const FIELD_RANGES: Readonly<Record<string, FieldRange>> = Object.freeze({
  color_depth: UINT16,
  pixel_depth: UINT16,
  screen_avail_height: UINT16,
  screen_height: UINT16,
  screen_width: UINT16,
  device_memory: FLOAT32,
  hardware_concurrency: UINT8,
  languages_length: UINT8,
  max_touch_points: UINT8,
  connection_downlink: FLOAT32,
  connection_rtt: UINT32,
  gpu_aliased_point_size_range_max: FLOAT32,
  gpu_max_anisotropy: FLOAT32,
  gpu_max_combined_texture_image_units: UINT16,
  gpu_max_renderbuffer_size: UINT32,
  gpu_max_texture_size: UINT32,
  gpu_max_varying_vectors: UINT16,
  gpu_max_vertex_attribs: UINT16,
  fonts_count: UINT16,
  timezone_offset: INT16,
  timezone_offset_jan: INT16,
  timezone_offset_jun: INT16,
  audio_oscillator_sum: FLOAT64,
  audio_base_latency: FLOAT64,
  audio_channel_count: UINT8,
  audio_max_channel_count: UINT8,
  audio_sample_rate: UINT32,
  battery_level: FLOAT32,
});

/** hasFieldType reports whether value is a sendable value of type t. */
export function hasFieldType(t: FieldType, value: unknown): boolean {
  switch (t) {
    case 'string':
      return typeof value === 'string' && value !== '';
    case 'int':
      // A safe integer prints as plain digits, the integer literal the
      // server requires (1e21 would print with an exponent).
      return typeof value === 'number' && Number.isSafeInteger(value);
    case 'float':
      return typeof value === 'number' && Number.isFinite(value);
    case 'bool':
      return typeof value === 'boolean';
    case 'string_array':
      return Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === 'string');
  }
}

/**
 * inFieldRange reports whether a number lies within the range of the named
 * row (both bounds included, NaN never), the server's comparison of the
 * value as a double. A row without a range takes any value.
 */
export function inFieldRange(name: string, value: number): boolean {
  const r = Object.prototype.hasOwnProperty.call(FIELD_RANGES, name) ? FIELD_RANGES[name] : undefined;
  return r === undefined || (value >= r.min && value <= r.max);
}

/**
 * conformFields returns the fields of fp that are field-table names with a
 * value of their type (and, for a numeric row, within its range), in the
 * table's order, and the number left out.
 */
export function conformFields(fp: unknown): { fields: FlatEventPayload; dropped: number } {
  const fields: FlatEventPayload = {};
  if (fp === null || typeof fp !== 'object' || Array.isArray(fp)) return { fields, dropped: 0 };
  const given = fp as Record<string, unknown>;
  let kept = 0;
  for (const [name, t] of Object.entries(FIELD_TYPES)) {
    if (!Object.prototype.hasOwnProperty.call(given, name)) continue;
    const value = given[name];
    if (!hasFieldType(t, value)) continue;
    if ((t === 'int' || t === 'float') && !inFieldRange(name, value as number)) continue;
    fields[name] = t === 'string_array' ? (value as string[]).slice() : value;
    kept++;
  }
  return { fields, dropped: Object.keys(given).length - kept };
}
