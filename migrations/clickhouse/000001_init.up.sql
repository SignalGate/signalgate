-- SignalGate ClickHouse schema, version 1.
--
-- Two tables in the database named by CH_DATABASE (default signalgate):
--   events - one row per logged event: the request metadata, the custom
--            map (JSON text) and the fingerprint fields of the opened
--            envelope. The worker mines rules from this table only.
--   checks - one row per check: the same columns, followed by four the
--            server sets: processing_time_us, verdict, rules and check_id.
--
-- Column names are the JSON names of the server's Event fields. The
-- fingerprint columns are the rows of the canonical field table
-- (internal/core/fields), grouped by the browser detector that produces
-- them. The drift tests of internal/sink check every column against a row
-- and its type, every row against a column, and the sink's insert lists
-- against this file in name and order.
--
-- A fingerprint field the collector did not send is NULL (numbers and
-- booleans) or the empty string or empty array (text and lists).
--
-- Layout: one partition per UTC day of the request timestamp, and a TTL that
-- drops whole parts, so a row lives between 30 and 31 days. The timestamp
-- column is pinned to UTC (DateTime64(3, 'UTC')), so a partition is cut at
-- UTC midnight whatever the server's or the session's time zone. The TTL
-- here is the literal default: signalgate migrate changes it to
-- CH_RETENTION_DAYS (ALTER TABLE ... MODIFY TTL), and no other process
-- touches it.
--
-- Deduplication: the sink sends each batch with its own
-- insert_deduplication_token and keeps the token across the batch's
-- retries, and non_replicated_deduplication_window keeps the tokens of the
-- last 10000 inserted blocks of each table, so a retried batch whose first
-- attempt was stored (its acknowledgement lost) is stored once.
--
-- Table names are unqualified: the statements run in the database of the
-- connection. signalgate migrate creates that database, applies this file
-- with golang-migrate's ClickHouse driver and records the version in the
-- table schema_migrations. To apply it by hand (CH_MANAGE_SCHEMA=false),
-- create the database, run each statement in it and record the version the
-- same way: the server and the worker refuse to start on any other version.
--
-- This file may change in place until the first release. After that, every
-- schema change is a new, forward-only migration, and columns are only ever
-- appended (to both tables in the same migration), never renamed, retyped or
-- dropped.

CREATE TABLE events
(
    -- request metadata
    ip                                       String,
    method                                   LowCardinality(String),
    tenant_id                                String,
    timestamp                                DateTime64(3, 'UTC'),
    user_id                                  String,
    custom                                   String                  DEFAULT '',

    -- screen
    color_depth                              Nullable(UInt16),
    pixel_depth                              Nullable(UInt16),
    screen_avail_height                      Nullable(UInt16),
    screen_height                            Nullable(UInt16),
    screen_width                             Nullable(UInt16),

    -- navigator
    cookie_enabled                           Nullable(Bool),
    device_memory                            Nullable(Float32),
    hardware_concurrency                     Nullable(UInt8),
    languages                                Array(String)           DEFAULT [],
    languages_length                         Nullable(UInt8),
    main_language                            LowCardinality(String)  DEFAULT '',
    max_touch_points                         Nullable(UInt8),
    user_agent_platform                      LowCardinality(String)  DEFAULT '',

    -- connection
    connection_downlink                      Nullable(Float32),
    connection_effective_type                LowCardinality(String)  DEFAULT '',
    connection_rtt                           Nullable(UInt32),

    -- gpu
    gpu_aliased_point_size_range_max         Nullable(Float32),
    gpu_max_anisotropy                       Nullable(Float32),
    gpu_max_combined_texture_image_units     Nullable(UInt16),
    gpu_max_renderbuffer_size                Nullable(UInt32),
    gpu_max_texture_size                     Nullable(UInt32),
    gpu_max_varying_vectors                  Nullable(UInt16),
    gpu_max_vertex_attribs                   Nullable(UInt16),
    gpu_renderer                             String                  DEFAULT '',
    gpu_shading_language_version             String                  DEFAULT '',
    gpu_vendor                               String                  DEFAULT '',
    gpu_webgl2_supported                     Nullable(Bool),
    gpu_webgl_version                        String                  DEFAULT '',

    -- canvas
    canvas_fingerprint_hash                  String                  DEFAULT '',

    -- fonts
    fonts_count                              Nullable(UInt16),
    fonts_hash                               String                  DEFAULT '',

    -- timezone
    timezone                                 LowCardinality(String)  DEFAULT '',
    timezone_date_format_locale              String                  DEFAULT '',
    timezone_dst_supported                   Nullable(Bool),
    timezone_offset                          Nullable(Int16),
    timezone_offset_jan                      Nullable(Int16),
    timezone_offset_jun                      Nullable(Int16),

    -- user agent client hints
    ua_data_brands                           String                  DEFAULT '',
    ua_data_platform                         LowCardinality(String)  DEFAULT '',

    -- user agent high-entropy values
    user_agent_high_entropy_architecture     String                  DEFAULT '',
    user_agent_high_entropy_bitness          String                  DEFAULT '',
    user_agent_high_entropy_model            String                  DEFAULT '',
    user_agent_high_entropy_platform_version String                  DEFAULT '',

    -- audio
    audio_fingerprint_hash                   String                  DEFAULT '',
    audio_frequency_data_hash                String                  DEFAULT '',
    audio_oscillator_sum                     Nullable(Float64),
    audio_base_latency                       Nullable(Float64),
    audio_channel_count                      Nullable(UInt8),
    audio_max_channel_count                  Nullable(UInt8),
    audio_sample_rate                        Nullable(UInt32),

    -- battery
    battery_charging                         Nullable(Bool),
    battery_level                            Nullable(Float32),

    -- webrtc
    webrtc_local_ips                         Array(String)           DEFAULT [],
    webrtc_stun_reflexive_ip                 String                  DEFAULT '',
    webrtc_supported                         Nullable(Bool),

    -- set by the server
    -- the envelope error code of a check or event whose envelope was missing
    -- or invalid (its fingerprint columns are then empty), '' otherwise
    envelope_error                           LowCardinality(String)  DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (tenant_id, method, timestamp, user_id)
TTL toDateTime(timestamp) + INTERVAL 30 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1, non_replicated_deduplication_window = 10000;

CREATE TABLE checks
(
    -- request metadata
    ip                                       String,
    method                                   LowCardinality(String),
    tenant_id                                String,
    timestamp                                DateTime64(3, 'UTC'),
    user_id                                  String,
    custom                                   String                  DEFAULT '',

    -- screen
    color_depth                              Nullable(UInt16),
    pixel_depth                              Nullable(UInt16),
    screen_avail_height                      Nullable(UInt16),
    screen_height                            Nullable(UInt16),
    screen_width                             Nullable(UInt16),

    -- navigator
    cookie_enabled                           Nullable(Bool),
    device_memory                            Nullable(Float32),
    hardware_concurrency                     Nullable(UInt8),
    languages                                Array(String)           DEFAULT [],
    languages_length                         Nullable(UInt8),
    main_language                            LowCardinality(String)  DEFAULT '',
    max_touch_points                         Nullable(UInt8),
    user_agent_platform                      LowCardinality(String)  DEFAULT '',

    -- connection
    connection_downlink                      Nullable(Float32),
    connection_effective_type                LowCardinality(String)  DEFAULT '',
    connection_rtt                           Nullable(UInt32),

    -- gpu
    gpu_aliased_point_size_range_max         Nullable(Float32),
    gpu_max_anisotropy                       Nullable(Float32),
    gpu_max_combined_texture_image_units     Nullable(UInt16),
    gpu_max_renderbuffer_size                Nullable(UInt32),
    gpu_max_texture_size                     Nullable(UInt32),
    gpu_max_varying_vectors                  Nullable(UInt16),
    gpu_max_vertex_attribs                   Nullable(UInt16),
    gpu_renderer                             String                  DEFAULT '',
    gpu_shading_language_version             String                  DEFAULT '',
    gpu_vendor                               String                  DEFAULT '',
    gpu_webgl2_supported                     Nullable(Bool),
    gpu_webgl_version                        String                  DEFAULT '',

    -- canvas
    canvas_fingerprint_hash                  String                  DEFAULT '',

    -- fonts
    fonts_count                              Nullable(UInt16),
    fonts_hash                               String                  DEFAULT '',

    -- timezone
    timezone                                 LowCardinality(String)  DEFAULT '',
    timezone_date_format_locale              String                  DEFAULT '',
    timezone_dst_supported                   Nullable(Bool),
    timezone_offset                          Nullable(Int16),
    timezone_offset_jan                      Nullable(Int16),
    timezone_offset_jun                      Nullable(Int16),

    -- user agent client hints
    ua_data_brands                           String                  DEFAULT '',
    ua_data_platform                         LowCardinality(String)  DEFAULT '',

    -- user agent high-entropy values
    user_agent_high_entropy_architecture     String                  DEFAULT '',
    user_agent_high_entropy_bitness          String                  DEFAULT '',
    user_agent_high_entropy_model            String                  DEFAULT '',
    user_agent_high_entropy_platform_version String                  DEFAULT '',

    -- audio
    audio_fingerprint_hash                   String                  DEFAULT '',
    audio_frequency_data_hash                String                  DEFAULT '',
    audio_oscillator_sum                     Nullable(Float64),
    audio_base_latency                       Nullable(Float64),
    audio_channel_count                      Nullable(UInt8),
    audio_max_channel_count                  Nullable(UInt8),
    audio_sample_rate                        Nullable(UInt32),

    -- battery
    battery_charging                         Nullable(Bool),
    battery_level                            Nullable(Float32),

    -- webrtc
    webrtc_local_ips                         Array(String)           DEFAULT [],
    webrtc_stun_reflexive_ip                 String                  DEFAULT '',
    webrtc_supported                         Nullable(Bool),

    -- set by the server
    -- the envelope error code of a check or event whose envelope was missing
    -- or invalid (its fingerprint columns are then empty), '' otherwise
    envelope_error                           LowCardinality(String)  DEFAULT '',
    -- check evaluation latency in microseconds
    processing_time_us                       UInt32                  DEFAULT 0,
    -- the resolved action: 'allow', 'dry_run_block' or 'block'
    verdict                                  LowCardinality(String)  DEFAULT '',
    -- ids of every rule that matched (not only the deciding one), [] if none
    rules                                    Array(String)           DEFAULT [],
    -- the UUIDv7 the server returns with the verdict (the explain key)
    check_id                                 UUID
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (tenant_id, method, timestamp, user_id)
TTL toDateTime(timestamp) + INTERVAL 30 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1, non_replicated_deduplication_window = 10000;
