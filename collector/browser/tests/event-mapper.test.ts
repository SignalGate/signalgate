import { describe, it, expect } from 'vitest';
import { toEventPayload } from '../src/event-mapper';
import type { FingerprintData } from '../src/types';

// Division of contract (NO duplication):
//   - tests/event-fields.test.ts OWNS: the exact set of wire field names, the
//     per-field VALUES + coercions (ua_data_brands join, point-size max, audio
//     hoisting, dst rename), hash-field truncation, and "exactly 55 fields".
//   - THIS file OWNS ONLY the omitempty semantics that event-fields.test.ts does
//     not pin: empty sources are dropped, missing optional detectors drop their
//     fields, and falsy-but-meaningful values (0 / false) are KEPT.

// Fully-populated fixture covering every mapped field. Every wire source below
// is non-empty, so each corresponding wire field MUST be present.
const fullRaw: FingerprintData = {
  canvas: { canvas_fingerprint_hash: 'c-hash', canvas_data_url: 'data:image/png;base64,AAA' },
  gpu: {
    vendor: 'Intel', renderer: 'ANGLE', webgl_version: 'WebGL 1.0',
    shading_language_version: 'WebGL GLSL ES 1.0', max_texture_size: 16384,
    max_renderbuffer_size: 16384, max_viewport_dims: [16384, 16384],
    max_vertex_attribs: 16, max_varying_vectors: 30,
    max_vertex_uniform_vectors: 1024, max_fragment_uniform_vectors: 1024,
    max_vertex_texture_image_units: 16, max_texture_image_units: 16,
    max_combined_texture_image_units: 32, aliased_line_width_range: [1, 1],
    aliased_point_size_range: [1, 1024], max_anisotropy: 16,
    supported_extensions: ['EXT_a'], webgl2_supported: true, renderer_hash: 'r-hash',
  },
  timezone: {
    timezone: 'Europe/Berlin', timezone_offset: -60, timezone_offset_jan: -60,
    timezone_offset_jun: -120, dst_supported: true,
    locale_date_string: '1/15/2000', date_format_locale: 'de-DE',
    timezone_hash: 't-hash',
  },
  fonts: { detected_fonts: ['Arial'], fonts_count: 42, fonts_hash: 'f-hash' },
  user_agent: {
    user_agent_string: 'UA', user_agent_hash: 'u-hash',
    app_name: 'Netscape', app_version: '5.0', app_code_name: 'Mozilla',
    product: 'Gecko', product_sub: null, vendor_sub: null,
    oscpu: null, build_id: null, ua_data: null,
    ua_data_brands: ['Chromium/131', 'Not_A Brand/24'],
    ua_data_mobile: false, ua_data_platform: 'macOS',
  },
  user_agent_high_entropy: {
    architecture: 'arm', bitness: '64', model: 'MacBookPro', platform_version: '14.0.0',
    full_version_list: null, wow64: false,
  },
  audio: {
    audio_supported: true, oscillator_sum: 123.456, compressor_sum: null,
    gain_value: 0.8, frequency_data_hash: 'fd-hash', frequency_data_sum: 100,
    frequency_data_max: 200, frequency_data_min: 0, frequency_data_avg: 50,
    frequency_data_std_dev: 10, frequency_bin_count: 1024,
    time_domain_hash: 'td-hash', time_domain_sum: 500, time_domain_max: 128,
    time_domain_min: 0, time_domain_avg: 64, time_domain_std_dev: 8,
    gain_node_default: 1, gain_node_min: -3.4e38, gain_node_max: 3.4e38,
    frequency_copy_matches: true, time_domain_copy_matches: true,
    frequency_copy_hash: 'fc', time_domain_copy_hash: 'tc',
    all_zeros: false, all_same_value: false, suspiciously_uniform: false,
    is_trapped: false, unique_frequency_values: 200, unique_time_domain_values: 180,
    frequency_uniqueness_ratio: 0.2, time_domain_uniqueness_ratio: 0.18,
    frequency_value_distribution: { q1_0_63: 1, q2_64_127: 2, q3_128_191: 3, q4_192_255: 4 },
    time_domain_value_distribution: { q1_0_63: 1, q2_64_127: 2, q3_128_191: 3, q4_192_255: 4 },
    audio_fingerprint_hash: 'a-hash',
    audio_context_properties: {
      sample_rate: 48000, base_latency: 0.01, output_latency: 0.02,
      channel_count: 2, max_channel_count: 8, channel_count_mode: 'max',
      channel_interpretation: 'speakers',
    },
  },
  webrtc: {
    webrtc_supported: true, webrtc_sdp_fingerprint: 'sha-256 AA:BB',
    webrtc_sdp_fingerprint_algorithm: 'sha-256',
    webrtc_stun_reflexive_ip: '203.0.113.4', webrtc_stun_reflexive_port: 12345,
    webrtc_ice_foundations: ['1'], webrtc_local_ips: ['192.0.2.2'],
    webrtc_candidate_types: ['host'], webrtc_protocols: ['udp'],
    webrtc_ice_candidates_raw: [], webrtc_sdp_media_lines: 1,
    webrtc_sdp_codecs: ['opus/48000/2'], webrtc_dtls_role: 'actpass',
    webrtc_ice_ufrag: 'abc', webrtc_ice_pwd_length: 24,
    webrtc_bundle_policy: '0', webrtc_rtcp_mux: true,
    webrtc_fingerprint_hash: 'w-hash',
  },
  navigator: {
    platform: 'MacIntel', languages: ['en-US', 'en'], web_driver: false,
    vendor: 'Apple', device_memory: 8, hardware_concurrency: 10,
    max_touch_points: 0, cookie_enabled: true, java_enabled: false,
  },
  screen: {
    screen_width: 2560, screen_height: 1440, screen_avail_width: 2560,
    screen_avail_height: 1400, color_depth: 24, pixel_depth: 24,
  },
  connection: { effectiveType: '4g', downlink: 10, rtt: 50 },
  battery: { charging: true, chargingTime: 0, dischargingTime: Infinity, level: 0.87 },
  storage: { localStorageSupported: true, sessionStorageSupported: true, indexedDBSupported: true },
};

describe('toEventPayload — omitempty & presence semantics', () => {
  // The wire field names this file reasons about.
  const K_CANVAS = 'canvas_fingerprint_hash';
  const K_LANGUAGES = 'languages';
  const K_LANGUAGES_LEN = 'languages_length';
  const K_MAIN_LANGUAGE = 'main_language';
  const K_UA_PLATFORM = 'user_agent_platform';
  const K_UA_DATA_BRANDS = 'ua_data_brands';
  const K_UA_DATA_PLATFORM = 'ua_data_platform';
  const K_CONN_DOWNLINK = 'connection_downlink';
  const K_BATTERY_CHARGING = 'battery_charging';
  const K_BATTERY_LEVEL = 'battery_level';
  const K_UA_HE_ARCH = 'user_agent_high_entropy_architecture';
  const K_MAX_TOUCH = 'max_touch_points';
  const K_COOKIE_ENABLED = 'cookie_enabled';

  // Anchor: on a fully-populated fixture every one of the fields this file
  // probes for absence MUST be PRESENT, which is what makes the absence
  // assertions below meaningful (not vacuously true).
  describe('populated fixture → the probed fields are present', () => {
    const flat = toEventPayload(fullRaw);

    it('emits the canvas-hash field when the source is non-empty', () => {
      expect(K_CANVAS in flat).toBe(true);
    });

    it('emits the language-derived fields when navigator.languages is non-empty', () => {
      expect(K_LANGUAGES in flat).toBe(true);
      expect(K_LANGUAGES_LEN in flat).toBe(true);
      expect(K_MAIN_LANGUAGE in flat).toBe(true);
    });

    it('emits the user_agent_platform field when navigator.platform is non-empty', () => {
      expect(K_UA_PLATFORM in flat).toBe(true);
    });

    it('emits the UA-CH brand/platform fields when their sources are non-empty', () => {
      expect(K_UA_DATA_BRANDS in flat).toBe(true);
      expect(K_UA_DATA_PLATFORM in flat).toBe(true);
    });

    it('emits the optional-detector fields when connection/battery/UA-CH are present', () => {
      expect(K_CONN_DOWNLINK in flat).toBe(true);
      expect(K_BATTERY_CHARGING in flat).toBe(true);
      expect(K_UA_HE_ARCH in flat).toBe(true);
    });
  });

  // ── omitempty: empty sources drop their field ────────────────────────────
  describe('drops null / undefined / empty-string / empty-array sources', () => {
    const flat = toEventPayload({
      ...fullRaw,
      canvas: { canvas_fingerprint_hash: null, canvas_data_url: null },
      navigator: { ...fullRaw.navigator, languages: [], platform: '' },
      user_agent: { ...fullRaw.user_agent, ua_data_brands: [], ua_data_platform: null },
    });

    it('omits the canvas-hash field when the hash is null', () => {
      expect(K_CANVAS in flat).toBe(false);
    });

    it('omits all language-derived fields when navigator.languages is []', () => {
      expect(K_LANGUAGES in flat).toBe(false);
      expect(K_LANGUAGES_LEN in flat).toBe(false);
      expect(K_MAIN_LANGUAGE in flat).toBe(false);
    });

    it('omits user_agent_platform when navigator.platform is the empty string', () => {
      expect(K_UA_PLATFORM in flat).toBe(false);
    });

    it('omits ua_data_brands when the brand array is empty', () => {
      expect(K_UA_DATA_BRANDS in flat).toBe(false);
    });

    it('omits ua_data_platform when it is null', () => {
      expect(K_UA_DATA_PLATFORM in flat).toBe(false);
    });
  });

  // ── omitempty: whole optional detector missing ───────────────────────────
  describe('survives fully-missing optional detectors (connection, battery, UA-CH)', () => {
    const flat = toEventPayload({
      ...fullRaw,
      connection: null,
      battery: null,
      user_agent_high_entropy: null,
    });

    it('omits connection-derived fields when connection is null', () => {
      expect(K_CONN_DOWNLINK in flat).toBe(false);
    });

    it('omits battery-derived fields when battery is null', () => {
      expect(K_BATTERY_CHARGING in flat).toBe(false);
    });

    it('omits UA-CH high-entropy fields when user_agent_high_entropy is null', () => {
      expect(K_UA_HE_ARCH in flat).toBe(false);
    });
  });

  // ── falsy-but-meaningful values are KEPT ─────────────────────────────────
  describe('keeps falsy-but-meaningful values (0 / false)', () => {
    const flat = toEventPayload({
      ...fullRaw,
      navigator: { ...fullRaw.navigator, max_touch_points: 0, cookie_enabled: false },
      battery: { charging: false, chargingTime: 0, dischargingTime: 0, level: 0 },
    });

    it('keeps max_touch_points: 0', () => {
      expect(flat[K_MAX_TOUCH]).toBe(0);
    });

    it('keeps cookie_enabled: false', () => {
      expect(flat[K_COOKIE_ENABLED]).toBe(false);
    });

    it('keeps battery_charging: false', () => {
      expect(flat[K_BATTERY_CHARGING]).toBe(false);
    });

    it('keeps battery_level: 0', () => {
      expect(flat[K_BATTERY_LEVEL]).toBe(0);
    });
  });
});
