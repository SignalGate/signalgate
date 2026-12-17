// Wire field names of toEventPayload.
//
// Pins the full mapping from detector output to the flat, name-keyed event
// payload: the exact set of 55 wire field names, the value each one carries
// (including the coercions), and the 16-hex truncation of the four hash
// fields. The omit-empty rules live in tests/event-mapper.test.ts.
//
// The expected values are authored INDEPENDENTLY of the mapper here (a
// declarative wire-name → value table), so this is not a list asserting
// itself: it catches a renamed or misspelled field, a wrong source field and a
// lost truncation.
//
// The last block checks the mapper against the server's canonical field
// table (internal/core/fields/testdata/fields.json, read by relative path):
// every emitted name is a row, every row is emitted, every name in the
// mapper source is a row, and every value has its row's type.

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { toEventPayload } from '../src/event-mapper';
import { conformFields, FIELD_RANGES, FIELD_TYPES, inFieldRange } from '../src/fields';
import type { FingerprintData } from '../src/types';
import { AUDIO_FP_HASH, AUDIO_FREQ_HASH, CANVAS_HASH, FONTS_HASH, knownRaw } from './helpers/known-raw';

const HERE = dirname(fileURLToPath(import.meta.url));

// The canonical field table of the server (internal/core/fields), exported
// by its Go tests as testdata/fields.json in this repository. The Go drift
// tests read the same file, so a field name the collector sends, the
// server's Event tag and the ClickHouse column cannot drift apart unnoticed.
type FieldType = 'string' | 'int' | 'float' | 'bool' | 'string_array';
interface FieldRow {
  name: string;
  type: FieldType;
  column: string;
  minable: boolean;
  range?: { min: number; max: number };
}
interface FieldTable {
  contract: string;
  version: number;
  request_fields: string[];
  fields: FieldRow[];
}
const FIELD_TABLE: FieldTable = JSON.parse(
  readFileSync(resolve(HERE, '../../../internal/core/fields/testdata/fields.json'), 'utf8'),
);
const TABLE_NAMES = FIELD_TABLE.fields.map((f) => f.name);
const TABLE_BY_NAME = new Map(FIELD_TABLE.fields.map((f) => [f.name, f]));

// The source of the mapper, for the names it emits on every branch.
const MAPPER_SOURCE = readFileSync(resolve(HERE, '../src/event-mapper.ts'), 'utf8');

// The four hash-valued wire fields truncated to 16 lowercase hex chars.
const HASH_FIELDS = new Set([
  'audio_fingerprint_hash',
  'audio_frequency_data_hash',
  'canvas_fingerprint_hash',
  'fonts_hash',
]);

// ── EXPECTED emitted value per wire name ─────────────────────────────────────
// Authored by hand (NOT read back from the mapper), grouped by detector. Each
// value is unique so a mis-wired field (wrong source) is caught. Hash fields
// list the EXPECTED post-truncation value (first 16 chars, lowercased).
const EXPECTED: Record<string, unknown> = {
  // screen
  color_depth: 24,
  pixel_depth: 30,
  screen_avail_height: 1400,
  screen_height: 1440,
  screen_width: 2560,
  // navigator
  cookie_enabled: true,
  device_memory: 8,
  hardware_concurrency: 10,
  languages: ['en-US', 'en', 'fr'],
  languages_length: 3,
  main_language: 'en-US',
  max_touch_points: 5,
  user_agent_platform: 'MacIntel',
  // connection
  connection_downlink: 10,
  connection_effective_type: '4g',
  connection_rtt: 50,
  // gpu
  gpu_aliased_point_size_range_max: 1024,
  gpu_max_anisotropy: 16,
  gpu_max_combined_texture_image_units: 32,
  gpu_max_renderbuffer_size: 16384,
  gpu_max_texture_size: 16384,
  gpu_max_varying_vectors: 30,
  gpu_max_vertex_attribs: 16,
  gpu_renderer: 'ANGLE (Apple, M2)',
  gpu_shading_language_version: 'WebGL GLSL ES 3.00',
  gpu_vendor: 'Google Inc. (Apple)',
  gpu_webgl2_supported: true,
  gpu_webgl_version: 'WebGL 2.0',
  // canvas
  canvas_fingerprint_hash: CANVAS_HASH.slice(0, 16),
  // fonts
  fonts_count: 42,
  fonts_hash: FONTS_HASH.slice(0, 16),
  // timezone
  timezone: 'Europe/Berlin',
  timezone_date_format_locale: 'de-DE',
  timezone_dst_supported: true,
  timezone_offset: -60,
  timezone_offset_jan: -60,
  timezone_offset_jun: -120,
  // user agent (UA-CH)
  ua_data_brands: 'Chromium/131,Not_A Brand/24',
  ua_data_platform: 'macOS',
  // user agent high entropy
  user_agent_high_entropy_architecture: 'arm',
  user_agent_high_entropy_bitness: '64',
  user_agent_high_entropy_model: 'MacBookPro',
  user_agent_high_entropy_platform_version: '14.4.1',
  // audio
  audio_base_latency: 0.013,
  audio_channel_count: 2,
  audio_fingerprint_hash: AUDIO_FP_HASH.slice(0, 16),
  audio_frequency_data_hash: AUDIO_FREQ_HASH.slice(0, 16),
  audio_max_channel_count: 8,
  audio_oscillator_sum: 123.456,
  audio_sample_rate: 48000,
  // battery
  battery_charging: true,
  battery_level: 0.87,
  // webrtc
  webrtc_local_ips: ['192.0.2.2'],
  webrtc_stun_reflexive_ip: '203.0.113.4',
  webrtc_supported: true,
};

const FIELD_NAMES = Object.keys(EXPECTED);

describe('toEventPayload — wire field names', () => {
  describe('every emitted key is a wire field name', () => {
    it('every output key is a lowercase snake_case name (no positional keys)', () => {
      const out = toEventPayload(knownRaw);
      const keys = Object.keys(out);
      expect(keys.length).toBeGreaterThan(0);
      for (const k of keys) {
        expect(k).toMatch(/^[a-z][a-z0-9_]*$/);
        expect(k).not.toMatch(/^\d+$/);
      }
    });

    it('gpu_renderer carries the exact source value', () => {
      const out = toEventPayload(knownRaw);
      expect(out.gpu_renderer).toBe(knownRaw.gpu.renderer);
      expect(out.gpu_renderer).toBe('ANGLE (Apple, M2)');
    });
  });

  describe('hash fields are truncated to 16 lowercase hex', () => {
    it('a 32-char canvas hash is truncated to 16 lowercase hex', () => {
      const out = toEventPayload(knownRaw);
      const v = out.canvas_fingerprint_hash;
      expect(typeof v).toBe('string');
      expect((v as string).length).toBe(16);
      expect(v as string).toMatch(/^[0-9a-f]{16}$/);
      expect(v).toBe(CANVAS_HASH.slice(0, 16));
    });

    it('all four hash fields are truncated to 16 lowercase hex', () => {
      const out = toEventPayload(knownRaw);
      expect(HASH_FIELDS.size).toBe(4);
      for (const name of HASH_FIELDS) {
        const v = out[name];
        expect(typeof v).toBe('string');
        expect((v as string).length).toBe(16);
        expect(v as string).toMatch(/^[0-9a-f]{16}$/);
        expect(v).toBe(EXPECTED[name]);
      }
    });

    it('upper-case hash input is lower-cased', () => {
      const out = toEventPayload({ canvas: { canvas_fingerprint_hash: CANVAS_HASH.toUpperCase(), canvas_data_url: null } });
      expect(out.canvas_fingerprint_hash).toBe(CANVAS_HASH.slice(0, 16));
    });
  });

  describe('the full mapping equals the expected table exactly (all 55)', () => {
    it.each(FIELD_NAMES)('%s lands with the expected value', (name) => {
      const out = toEventPayload(knownRaw);
      // The field must be present…
      expect(out).toHaveProperty(name);
      // …carrying the independently-authored expected value (caught: wrong
      // source field, rename, or lost hash truncation).
      expect(out[name]).toEqual(EXPECTED[name]);
    });

    it('emits exactly 55 fields for a fully-populated fixture (no extras, none dropped)', () => {
      const out = toEventPayload(knownRaw);
      expect(FIELD_NAMES.length).toBe(55);
      expect(new Set(FIELD_NAMES).size).toBe(FIELD_NAMES.length);
      expect(Object.keys(out).length).toBe(FIELD_NAMES.length);
    });

    it('the emitted key set equals the expected field set (drift guard)', () => {
      const out = toEventPayload(knownRaw);
      expect(new Set(Object.keys(out))).toEqual(new Set(FIELD_NAMES));
    });
  });
});

describe('toEventPayload — the canonical field table (drift guard)', () => {
  it('reads the field table export', () => {
    expect(FIELD_TABLE.contract).toBe('field-table');
    expect(FIELD_TABLE.version).toBe(1);
    expect(TABLE_NAMES.length).toBe(55);
    expect(new Set(TABLE_NAMES).size).toBe(TABLE_NAMES.length);
  });

  it('every emitted name is a row of the field table', () => {
    const out = toEventPayload(knownRaw);
    for (const name of Object.keys(out)) {
      expect(TABLE_BY_NAME.has(name), `${name} has no row in the field table`).toBe(true);
    }
  });

  it('every row of the field table is emitted by the mapper', () => {
    const out = toEventPayload(knownRaw);
    for (const name of TABLE_NAMES) {
      expect(out, `field-table row ${name} is not emitted`).toHaveProperty(name);
    }
    expect(new Set(Object.keys(out))).toEqual(new Set(TABLE_NAMES));
    expect(new Set(FIELD_NAMES)).toEqual(new Set(TABLE_NAMES));
  });

  it('every name literal the mapper source emits is a row (all branches)', () => {
    const literal = /\bput(?:Hash)?\(\s*'([^']*)'/g;
    const names = [...MAPPER_SOURCE.matchAll(literal)].map((m) => m[1]);
    expect(names.length).toBe(TABLE_NAMES.length);
    for (const name of names) {
      expect(TABLE_BY_NAME.has(name), `mapper name ${name} has no row in the field table`).toBe(true);
    }
    expect(new Set(names)).toEqual(new Set(TABLE_NAMES));
  });

  it("every emitted value has the row's type", () => {
    const out = toEventPayload(knownRaw);
    for (const [name, value] of Object.entries(out)) {
      const row = TABLE_BY_NAME.get(name);
      expect(row, name).toBeDefined();
      switch (row!.type) {
        case 'string':
          expect(typeof value, name).toBe('string');
          break;
        case 'int':
          expect(Number.isInteger(value), `${name} = ${String(value)} is an integer`).toBe(true);
          break;
        case 'float':
          expect(typeof value === 'number' && Number.isFinite(value), `${name} is a finite number`).toBe(true);
          break;
        case 'bool':
          expect(typeof value, name).toBe('boolean');
          break;
        case 'string_array':
          expect(Array.isArray(value), name).toBe(true);
          for (const el of value as unknown[]) expect(typeof el, name).toBe('string');
          break;
        default:
          throw new Error(`row ${name} has an unknown type ${String(row!.type)}`);
      }
    }
  });

  it('emits no request field (the server sets them from the request)', () => {
    expect(FIELD_TABLE.request_fields).toEqual(['ip', 'method', 'tenant_id', 'user_id']);
    const out = toEventPayload(knownRaw);
    for (const name of FIELD_TABLE.request_fields) {
      expect(out).not.toHaveProperty(name);
      expect(TABLE_BY_NAME.has(name)).toBe(false);
    }
  });
});

describe('FIELD_TYPES — the type table the collector seals by (drift guard)', () => {
  it('has exactly the rows of the field table, in its order, with their types', () => {
    expect(Object.keys(FIELD_TYPES)).toEqual(TABLE_NAMES);
    for (const row of FIELD_TABLE.fields) {
      expect(FIELD_TYPES[row.name], row.name).toBe(row.type);
    }
  });

  it('keeps every value the mapper emits for a fully populated fixture', () => {
    const out = toEventPayload(knownRaw);
    const { fields, dropped } = conformFields(out);
    expect(dropped).toBe(0);
    expect(fields).toEqual(out);
    // in field-table order
    expect(Object.keys(fields)).toEqual(TABLE_NAMES);
  });
});

// nextDouble returns the next double above x (x finite and positive), the
// smallest value a range check must refuse just past a bound.
function nextDouble(x: number): number {
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, x);
  view.setBigUint64(0, view.getBigUint64(0) + 1n);
  return view.getFloat64(0);
}

describe('FIELD_RANGES — the column bounds the collector seals by (drift guard)', () => {
  const ranged = FIELD_TABLE.fields.filter((row) => row.range !== undefined);

  it('has exactly the ranges of the field table, in its order: one for every int and float row', () => {
    expect(ranged.map((row) => row.name)).toEqual(
      FIELD_TABLE.fields.filter((row) => row.type === 'int' || row.type === 'float').map((row) => row.name),
    );
    expect(Object.keys(FIELD_RANGES)).toEqual(ranged.map((row) => row.name));
    for (const row of ranged) {
      expect({ min: FIELD_RANGES[row.name].min, max: FIELD_RANGES[row.name].max }, row.name).toEqual(row.range);
    }
  });

  it.each(ranged.map((row) => [row.name, row] as const))('"%s" keeps its bounds and drops values past them', (name, row) => {
    const { min, max } = row.range!;
    const keep = (v: number) => conformFields({ [name]: v }).fields[name];
    expect(keep(min)).toBe(min);
    expect(keep(max)).toBe(max);
    const below = row.type === 'int' ? min - 1 : -nextDouble(-min);
    const above = row.type === 'int' ? max + 1 : nextDouble(max);
    if (Number.isFinite(below)) {
      expect(inFieldRange(name, below)).toBe(false);
      expect(conformFields({ [name]: below })).toEqual({ fields: {}, dropped: 1 });
    }
    if (Number.isFinite(above)) {
      expect(inFieldRange(name, above)).toBe(false);
      expect(conformFields({ [name]: above })).toEqual({ fields: {}, dropped: 1 });
    }
  });

  it('drops only the out-of-range field of a fingerprint', () => {
    const out = toEventPayload(knownRaw);
    const { fields, dropped } = conformFields({
      ...out,
      screen_width: 70000,
      hardware_concurrency: -1,
      timezone_offset: 40000,
      device_memory: 1e39,
    });
    expect(dropped).toBe(4);
    const expected = { ...out };
    for (const name of ['screen_width', 'hardware_concurrency', 'timezone_offset', 'device_memory']) delete expected[name];
    expect(fields).toEqual(expected);
  });

  it('takes any value of a row without a range, and NaN never', () => {
    expect(inFieldRange('gpu_renderer', 1e300)).toBe(true);
    expect(inFieldRange('screen_width', Number.NaN)).toBe(false);
  });
});
