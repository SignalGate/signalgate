// The cross-language contract: envelopes this collector seals are opened
// by the server's Go opener.
//
// testdata/contract/envelope/collector.v1.json holds envelopes sealed by
// createCollector(...).collect() here, for the test-only key's config of the
// Go vectors, in both body encodings, at a fixed timestamp and nonce. The Go
// test internal/envelope TestCollectorVectors opens every one of them with
// the test-only private key and checks the fields. This file
//   - rewrites the fixture when SG_WRITE_COLLECTOR_VECTORS=1
//     (`npm run vectors`, or `make collector-vectors`); the envelopes then
//     change, since each seal draws a fresh AES key, IV and OAEP seed;
//   - always checks that the committed fixture opens to its inner text and
//     that the current collector, given the same inputs, seals that exact
//     inner text, so a collector change that the fixture does not reflect
//     fails here until the fixture is rewritten (and the Go test reruns).

import { existsSync, writeFileSync } from 'node:fs';
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { createCollector } from '../src/collector';
import type { CollectorOptions } from '../src/collector';
import { FIELD_TYPES } from '../src/fields';
import { COLLECTOR_VECTORS_PATH, goVectors, openEnvelope, readJSON } from './helpers/envelope';

const state = vi.hoisted(() => ({ nonce: '', raw: {} as Record<string, unknown> }));

vi.mock('../src/crypto/nonce', () => ({ generateNonce: () => state.nonce }));

vi.mock('../src/detectors', async () => {
  const { DETECTOR_NAMES: names } = await import('../src/detectors/names');
  return {
    getAllDetectors: () => names.map((name) => ({ collect: () => state.raw[name] ?? null })),
  };
});

interface CollectorVector {
  name: string;
  encoding: 'gzip' | 'raw';
  ts: number;
  nonce: string;
  inner: string;
  fields: Record<string, unknown>;
  envelope: string;
}

interface CollectorVectorFile {
  contract: string;
  version: number;
  description: string;
  kid: string;
  collector_id: string;
  config: string;
  now_ms: number;
  max_age_ms: number;
  clock_skew_ms: number;
  vectors: CollectorVector[];
}

interface Input {
  name: string;
  encoding: 'gzip' | 'raw';
  nonce: string;
  raw: () => Promise<Record<string, unknown>>;
  options?: Partial<CollectorOptions>;
}

const fullRaw = async () => (await import('./helpers/known-raw')).knownRaw as unknown as Record<string, unknown>;

// Every input names its own nonce, so the server's replay guard sees each
// envelope once.
const INPUTS: Input[] = [
  { name: 'gzip body, every field', encoding: 'gzip', nonce: 'CollectorVector1', raw: fullRaw },
  { name: 'raw body, every field', encoding: 'raw', nonce: 'CollectorVector2', raw: fullRaw },
  {
    name: 'gzip body, wrong-typed and out-of-range values left out',
    encoding: 'gzip',
    nonce: 'CollectorVector3',
    raw: async () => {
      const raw = { ...(await fullRaw()) };
      // a fraction in an int field, NaN, and values outside their
      // columns' ranges (UInt16, Int16, UInt8, Float32), which the server
      // would refuse as ENVELOPE_FIELD_INVALID
      raw.screen = { ...(raw.screen as object), screen_width: 1920.5, screen_height: 70000 };
      raw.battery = { charging: false, chargingTime: 0, dischargingTime: 0, level: Number.NaN };
      raw.timezone = { ...(raw.timezone as object), timezone_offset_jun: -40000 };
      raw.navigator = { ...(raw.navigator as object), hardware_concurrency: 256, device_memory: 1e39 };
      return raw;
    },
  },
  { name: 'raw body, no detectors', encoding: 'raw', nonce: 'CollectorVector4', raw: fullRaw, options: { detectors: [] } },
];

const go = goVectors();
const TS = go.now_ms - 1000;

async function seal(input: Input): Promise<string> {
  state.nonce = input.nonce;
  state.raw = await input.raw();
  if (input.encoding === 'raw') vi.stubGlobal('CompressionStream', undefined);
  try {
    return await createCollector({ config: go.config, cache: false, ...input.options }).collect();
  } finally {
    vi.unstubAllGlobals();
  }
}

beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(TS);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function writeFixture(): Promise<void> {
  const vectors: CollectorVector[] = [];
  for (const input of INPUTS) {
    const envelope = await seal(input);
    const opened = await openEnvelope(envelope);
    const inner = JSON.parse(opened.inner);
    vectors.push({
      name: input.name,
      encoding: input.encoding,
      ts: inner.ts,
      nonce: inner.nonce,
      inner: opened.inner,
      fields: inner.fp,
      envelope,
    });
  }
  const file: CollectorVectorFile = {
    contract: 'sgo1-collector-envelope',
    version: 1,
    description:
      'Envelopes sealed by the browser collector (collector/browser, createCollector().collect()) for the ' +
      'test-only key and collector_id of vectors.v1.json, opened by the Go test TestCollectorVectors in ' +
      'internal/envelope at now_ms. Rewritten by npm run vectors in collector/browser; each rewrite draws ' +
      'fresh AES keys, IVs and OAEP seeds, so only the envelopes change. Do not edit by hand.',
    kid: go.key.kid,
    collector_id: go.collector_id,
    config: go.config,
    now_ms: go.now_ms,
    max_age_ms: go.max_age_ms,
    clock_skew_ms: go.clock_skew_ms,
    vectors,
  };
  writeFileSync(COLLECTOR_VECTORS_PATH, JSON.stringify(file, null, 2) + '\n');
}

describe('the collector envelopes the Go opener reads', () => {
  // npm run vectors rewrites the fixture first; the tests then check it.
  beforeAll(async () => {
    if (process.env.SG_WRITE_COLLECTOR_VECTORS === '1') {
      vi.spyOn(Date, 'now').mockReturnValue(TS);
      await writeFixture();
      vi.restoreAllMocks();
    }
  });

  it('the committed fixture is for the Go vectors\' key, config and clock', () => {
    expect(existsSync(COLLECTOR_VECTORS_PATH), 'run npm run vectors').toBe(true);
    const f = readJSON<CollectorVectorFile>(COLLECTOR_VECTORS_PATH);
    expect(f.contract).toBe('sgo1-collector-envelope');
    expect(f.version).toBe(1);
    expect(f.kid).toBe(go.key.kid);
    expect(f.collector_id).toBe(go.collector_id);
    expect(f.config).toBe(go.config);
    expect([f.now_ms, f.max_age_ms, f.clock_skew_ms]).toEqual([go.now_ms, go.max_age_ms, go.clock_skew_ms]);
    expect(f.vectors.map((v) => v.name)).toEqual(INPUTS.map((i) => i.name));
    expect(new Set(f.vectors.map((v) => v.encoding))).toEqual(new Set(['gzip', 'raw']));
    // every field-table row is carried by some vector
    const carried = new Set(f.vectors.flatMap((v) => Object.keys(v.fields)));
    expect([...carried].sort()).toEqual(Object.keys(FIELD_TYPES).sort());
  });

  it.each(INPUTS.map((i) => [i.name, i] as const))('"%s": the fixture opens to what the collector seals now', async (_name, input) => {
    const f = readJSON<CollectorVectorFile>(COLLECTOR_VECTORS_PATH);
    const v = f.vectors.find((x) => x.name === input.name)!;
    expect(v, 'run npm run vectors').toBeDefined();

    // the committed envelope
    const committed = await openEnvelope(v.envelope);
    expect(committed.kid).toBe(f.kid);
    expect(committed.gzip).toBe(v.encoding === 'gzip');
    expect(committed.inner).toBe(v.inner);
    const inner = JSON.parse(v.inner);
    expect(Object.keys(inner)).toEqual(['cid', 'ts', 'nonce', 'fp']);
    expect(inner).toEqual({ cid: f.collector_id, ts: v.ts, nonce: v.nonce, fp: v.fields });
    expect(v.ts).toBe(TS);
    expect(v.nonce).toBe(input.nonce);

    // a fresh envelope from the same inputs carries the same inner text
    const fresh = await openEnvelope(await seal(input));
    expect(fresh.gzip).toBe(v.encoding === 'gzip');
    expect(fresh.inner, 'the collector changed: run npm run vectors, then go test ./internal/envelope').toBe(v.inner);
  });
});
