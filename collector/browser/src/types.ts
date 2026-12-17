export interface GPUData {
  vendor: string | null;
  renderer: string | null;
  webgl_version: string | null;
  shading_language_version: string | null;
  max_texture_size: number | null;
  max_renderbuffer_size: number | null;
  max_viewport_dims: number[] | null;
  max_vertex_attribs: number | null;
  max_varying_vectors: number | null;
  max_vertex_uniform_vectors: number | null;
  max_fragment_uniform_vectors: number | null;
  max_vertex_texture_image_units: number | null;
  max_texture_image_units: number | null;
  max_combined_texture_image_units: number | null;
  aliased_line_width_range: number[] | null;
  aliased_point_size_range: number[] | null;
  max_anisotropy: number | null;
  supported_extensions: string[] | null;
  webgl2_supported: boolean;
  renderer_hash: string | null;
}

export interface CanvasData {
  canvas_fingerprint_hash: string | null;
  canvas_data_url: string | null;
}

export interface TimezoneData {
  timezone: string | null;
  timezone_offset: number | null;
  timezone_offset_jan: number | null;
  timezone_offset_jun: number | null;
  dst_supported: boolean;
  locale_date_string: string | null;
  date_format_locale: string | null;
  timezone_hash: string | null;
}

export interface FontsData {
  detected_fonts: string[];
  fonts_count: number;
  fonts_hash: string | null;
}

export interface UserAgentData {
  user_agent_string: string | null;
  user_agent_hash: string | null;
  app_name: string | null;
  app_version: string | null;
  app_code_name: string | null;
  product: string | null;
  product_sub: string | null;
  vendor_sub: string | null;
  oscpu: string | null;
  build_id: string | null;
  ua_data: null;
  ua_data_brands: string[] | null;
  ua_data_mobile: boolean | null;
  ua_data_platform: string | null;
}

export interface HighEntropyUAData {
  architecture: string | null;
  bitness: string | null;
  model: string | null;
  platform_version: string | null;
  full_version_list: string[] | null;
  wow64: boolean;
}

export interface AudioData {
  audio_supported: boolean;
  oscillator_sum: number | null;
  compressor_sum: number | null;
  gain_value: number | null;
  frequency_data_hash: string | null;
  frequency_data_sum: number | null;
  frequency_data_max: number | null;
  frequency_data_min: number | null;
  frequency_data_avg: number | null;
  frequency_data_std_dev: number | null;
  frequency_bin_count: number | null;
  time_domain_hash: string | null;
  time_domain_sum: number | null;
  time_domain_max: number | null;
  time_domain_min: number | null;
  time_domain_avg: number | null;
  time_domain_std_dev: number | null;
  gain_node_default: number | null;
  gain_node_min: number | null;
  gain_node_max: number | null;
  frequency_copy_matches: boolean | null;
  time_domain_copy_matches: boolean | null;
  frequency_copy_hash: string | null;
  time_domain_copy_hash: string | null;
  all_zeros: boolean;
  all_same_value: boolean;
  suspiciously_uniform: boolean;
  is_trapped: boolean;
  unique_frequency_values: number | null;
  unique_time_domain_values: number | null;
  frequency_uniqueness_ratio: number | null;
  time_domain_uniqueness_ratio: number | null;
  frequency_value_distribution: { q1_0_63: number; q2_64_127: number; q3_128_191: number; q4_192_255: number } | null;
  time_domain_value_distribution: { q1_0_63: number; q2_64_127: number; q3_128_191: number; q4_192_255: number } | null;
  audio_fingerprint_hash: string | null;
  audio_context_properties: {
    sample_rate: number;
    base_latency: number | null;
    output_latency: number | null;
    channel_count: number;
    max_channel_count: number;
    channel_count_mode: string;
    channel_interpretation: string;
  } | null;
}

export interface WebRTCData {
  webrtc_supported: boolean;
  webrtc_sdp_fingerprint: string | null;
  webrtc_sdp_fingerprint_algorithm: string | null;
  webrtc_stun_reflexive_ip: string | null;
  webrtc_stun_reflexive_port: number | null;
  webrtc_ice_foundations: string[];
  webrtc_local_ips: string[];
  webrtc_candidate_types: string[];
  webrtc_protocols: string[];
  webrtc_ice_candidates_raw: string[];
  webrtc_sdp_media_lines: number | null;
  webrtc_sdp_codecs: string[] | null;
  webrtc_dtls_role: string | null;
  webrtc_ice_ufrag: string | null;
  webrtc_ice_pwd_length: number | null;
  webrtc_bundle_policy: string | null;
  webrtc_rtcp_mux: boolean;
  webrtc_fingerprint_hash: string | null;
}

export interface ConnectionData {
  effectiveType: string | null;
  downlink: number | null;
  rtt: number | null;
}

export interface BatteryData {
  charging: boolean;
  chargingTime: number;
  dischargingTime: number;
  level: number;
}

export interface StorageData {
  localStorageSupported: boolean;
  sessionStorageSupported: boolean;
  indexedDBSupported: boolean;
}

export interface NavigatorData {
  platform: string | null;
  languages: readonly string[] | null;
  web_driver: boolean | null;
  vendor: string | null;
  device_memory: number | null;
  hardware_concurrency: number | null;
  max_touch_points: number;
  cookie_enabled: boolean;
  java_enabled: boolean | null;
}

export interface ScreenData {
  screen_width: number | null;
  screen_height: number | null;
  screen_avail_width: number | null;
  screen_avail_height: number | null;
  color_depth: number | null;
  pixel_depth: number | null;
}

export interface FingerprintData {
  canvas: CanvasData;
  gpu: GPUData;
  timezone: TimezoneData;
  fonts: FontsData;
  user_agent: UserAgentData;
  user_agent_high_entropy: HighEntropyUAData | null;
  audio: AudioData;
  webrtc: WebRTCData;
  navigator: NavigatorData;
  screen: ScreenData;
  connection: ConnectionData | null;
  battery: BatteryData | null;
  storage: StorageData;
}

export interface Detector {
  /**
   * Optional surface label. The built-in detectors leave it unset: their
   * surface names come from DETECTOR_NAMES (src/detectors/names.ts), which
   * follows the order of getAllDetectors().
   */
  name?: string;
  collect(): unknown | Promise<unknown>;
}
