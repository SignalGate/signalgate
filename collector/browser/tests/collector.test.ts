import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createCollector, CACHE_KEY, DETECTOR_DEADLINE_MS, GZIP_DEADLINE_MS, WEBRTC_DEADLINE_MS } from '../src/collector';
import type { CollectorOptions } from '../src/collector';
import { ERROR_CODES, SignalGateOSSError } from '../src/errors';
import { DETECTOR_NAMES } from '../src/detectors/names';
import { toEventPayload } from '../src/event-mapper';
import { conformFields } from '../src/fields';
import { knownRaw } from './helpers/known-raw';
import { goVectors, openEnvelope } from './helpers/envelope';

// Fake detectors: by default each returns its part of the fully populated
// fixture; a test can give one detector another behaviour. The surface
// names come from src/detectors/names.ts, which this mock leaves alone.
const state = vi.hoisted(() => ({
  behaviours: {} as Record<string, () => unknown>,
  collects: {} as Record<string, number>,
  options: [] as unknown[],
}));

vi.mock('../src/detectors', async () => {
  const { DETECTOR_NAMES: names } = await import('../src/detectors/names');
  const { knownRaw: raw } = await import('./helpers/known-raw');
  return {
    getAllDetectors: (options: unknown) => {
      state.options.push(options);
      return names.map((name) => ({
        collect: () => {
          state.collects[name] = (state.collects[name] ?? 0) + 1;
          const behaviour = state.behaviours[name];
          return behaviour ? behaviour() : (raw as unknown as Record<string, unknown>)[name];
        },
      }));
    },
  };
});

const VECTORS = goVectors();
const CONFIG = VECTORS.config;
const CID = VECTORS.collector_id;
const KID = VECTORS.key.kid;

// The fields the fixture maps to, as the mapper and the type check make
// them (tests/event-fields.test.ts pins the mapping itself).
const ALL_FIELDS = conformFields(toEventPayload(knownRaw)).fields;

function fieldsOf(names: string[]): Record<string, unknown> {
  const raw = knownRaw as unknown as Record<string, unknown>;
  return conformFields(toEventPayload(Object.fromEntries(names.map((n) => [n, raw[n]])))).fields;
}

const without = (...names: string[]) => fieldsOf(DETECTOR_NAMES.filter((n) => !names.includes(n)));

const never = () => new Promise(() => {});
const after = <T>(ms: number, value: T) => () => new Promise<T>((resolve) => setTimeout(() => resolve(value), ms));

async function open(envelope: string) {
  expect(envelope.startsWith('sgo1.')).toBe(true);
  const opened = await openEnvelope(envelope);
  return { ...opened, parsed: JSON.parse(opened.inner) as { cid: string; ts: number; nonce: string; fp: Record<string, unknown> } };
}

const collector = (options: Partial<CollectorOptions> = {}) => createCollector({ config: CONFIG, ...options });

beforeEach(() => {
  sessionStorage.clear();
  state.behaviours = {};
  state.collects = {};
  state.options = [];
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('createCollector — options', () => {
  it('returns a frozen object with collect only', () => {
    const sg = collector();
    expect(Object.keys(sg)).toEqual(['collect']);
    expect(Object.isFrozen(sg)).toBe(true);
    // collect works unbound
    const { collect } = sg;
    expect(typeof collect).toBe('function');
  });

  it('accepts every documented option', () => {
    expect(() =>
      collector({
        stunServers: ['stun:stun.example.org:3478', 'stuns:stun.example.net:5349'],
        debug: true,
        cache: { ttlMs: 60_000 },
        detectors: ['canvas', 'screen'],
      }),
    ).not.toThrow();
    expect(() => collector({ cache: false, debug: false, stunServers: [], detectors: [] })).not.toThrow();
  });

  it('throws a TypeError on a malformed option', () => {
    const bad: unknown[] = [
      undefined,
      null,
      'sgc1_',
      { config: CONFIG, key: 'x' }, // an unknown option
      { config: CONFIG, debug: 'yes' },
      { config: CONFIG, cache: 'yes' },
      { config: CONFIG, cache: { ttlMs: 0 } },
      { config: CONFIG, cache: { ttlMs: -1 } },
      { config: CONFIG, cache: { ttlMs: Infinity } },
      { config: CONFIG, cache: null },
      { config: CONFIG, detectors: 'canvas' },
      { config: CONFIG, detectors: ['canvas', 'nope'] },
      { config: CONFIG, stunServers: 'stun:stun.example.org' },
      { config: CONFIG, stunServers: ['turn:turn.example.org'] },
      { config: CONFIG, stunServers: ['https://stun.example.org'] },
      { config: CONFIG, stunServers: ['stun:'] },
      { config: CONFIG + 'x' },
    ];
    for (const options of bad) {
      expect(() => createCollector(options as CollectorOptions), JSON.stringify(options)).toThrow(TypeError);
    }
  });

  it('needs neither WebCrypto nor the network', () => {
    vi.stubGlobal('crypto', undefined);
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    expect(() => collector()).not.toThrow();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe('collect() — the envelope', () => {
  it('seals {cid, ts, nonce, fp} for the config key', async () => {
    const before = Date.now();
    const envelope = await collector({ cache: false }).collect();
    const afterTs = Date.now();
    const o = await open(envelope);
    expect(o.kid).toBe(KID);
    expect(Object.keys(o.parsed)).toEqual(['cid', 'ts', 'nonce', 'fp']);
    expect(o.parsed.cid).toBe(CID);
    expect(Number.isSafeInteger(o.parsed.ts)).toBe(true);
    expect(o.parsed.ts).toBeGreaterThanOrEqual(before);
    expect(o.parsed.ts).toBeLessThanOrEqual(afterTs);
    expect(o.parsed.nonce).toMatch(/^[A-Za-z0-9]{16}$/);
    expect(o.parsed.fp).toEqual(ALL_FIELDS);
    // field-table names only, in the table's order
    expect(Object.keys(o.parsed.fp)).toEqual(Object.keys(ALL_FIELDS));
    expect(Object.keys(o.parsed.fp).length).toBe(55);
  });

  it('sends a gzip body when the browser has CompressionStream', async () => {
    const o = await open(await collector({ cache: false }).collect());
    expect(o.gzip).toBe(true);
  });

  it('sends the raw body when the browser has no CompressionStream', async () => {
    vi.stubGlobal('CompressionStream', undefined);
    const o = await open(await collector({ cache: false }).collect());
    expect(o.gzip).toBe(false);
    expect(o.parsed.fp).toEqual(ALL_FIELDS);
  });

  it('sends the raw body when CompressionStream fails', async () => {
    vi.stubGlobal(
      'CompressionStream',
      class {
        constructor() {
          throw new Error('no gzip here');
        }
      },
    );
    const o = await open(await collector({ cache: false }).collect());
    expect(o.gzip).toBe(false);
  });

  it('sends the raw body when gzip does not finish within its deadline', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    // a CompressionStream whose output never arrives
    vi.stubGlobal(
      'CompressionStream',
      class {
        writable = new WritableStream();
        readable = new ReadableStream();
      },
    );
    const done = vi.fn();
    const p = collector({ cache: false }).collect().then((e) => {
      done();
      return e;
    });
    await vi.advanceTimersByTimeAsync(GZIP_DEADLINE_MS - 1);
    expect(done).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    const o = await open(await p);
    expect(o.gzip).toBe(false);
    expect(o.parsed.fp).toEqual(ALL_FIELDS);
  });

  it('sends the raw body when CompressionStream gives something that is not gzip', async () => {
    // output without the gzip magic (1f 8b): the server would read it as a
    // raw body and refuse it
    vi.stubGlobal(
      'CompressionStream',
      class {
        writable = new WritableStream();
        readable = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('deflate, not gzip'));
            controller.close();
          },
        });
      },
    );
    const o = await open(await collector({ cache: false }).collect());
    expect(o.gzip).toBe(false);
    expect(o.parsed.cid).toBe(CID);
    expect(o.parsed.fp).toEqual(ALL_FIELDS);
  });

  it('seals a fresh envelope every call: new nonce, IV and AES key', async () => {
    const sg = collector();
    const a = await open(await sg.collect());
    const b = await open(await sg.collect());
    expect(a.parsed.nonce).not.toBe(b.parsed.nonce);
    expect(a.iv).not.toBe(b.iv);
    expect(a.wrapped).not.toBe(b.wrapped);
    expect(b.parsed.ts).toBeGreaterThanOrEqual(a.parsed.ts);
    expect(b.parsed.fp).toEqual(a.parsed.fp);
  });

  it('gives the WebRTC detector no STUN server unless configured', async () => {
    await collector({ cache: false }).collect();
    await collector({ cache: false, stunServers: ['stun:stun.example.org:3478'] }).collect();
    expect(state.options).toEqual([{ stunServers: [] }, { stunServers: ['stun:stun.example.org:3478'] }]);
  });

  it('runs only the selected detectors', async () => {
    const o = await open(await collector({ cache: false, detectors: ['screen', 'timezone'] }).collect());
    expect(Object.keys(state.collects).sort()).toEqual(['screen', 'timezone']);
    expect(o.parsed.fp).toEqual(fieldsOf(['screen', 'timezone']));
    const none = await open(await collector({ cache: false, detectors: [] }).collect());
    expect(none.parsed.fp).toEqual({});
  });

  it('leaves out values of the wrong type instead of failing the envelope', async () => {
    state.behaviours.battery = () => ({ charging: true, chargingTime: 0, dischargingTime: Infinity, level: NaN });
    state.behaviours.screen = () => ({ ...knownRaw.screen, screen_width: 1920.5, screen_height: Infinity });
    state.behaviours.connection = () => ({ effectiveType: '4g', downlink: Number.POSITIVE_INFINITY, rtt: 50 });
    const o = await open(await collector({ cache: false }).collect());
    expect(o.parsed.fp).not.toHaveProperty('battery_level');
    expect(o.parsed.fp).not.toHaveProperty('screen_width');
    expect(o.parsed.fp).not.toHaveProperty('screen_height');
    expect(o.parsed.fp).not.toHaveProperty('connection_downlink');
    expect(o.parsed.fp.battery_charging).toBe(true);
    expect(o.parsed.fp.screen_avail_height).toBe(1400);
    expect(o.parsed.fp.connection_rtt).toBe(50);
  });

  it('leaves out values outside their column range instead of failing the envelope', async () => {
    // UInt16, UInt32 and Int16 columns: the server refuses such an envelope
    // as ENVELOPE_FIELD_INVALID
    state.behaviours.screen = () => ({ ...knownRaw.screen, screen_width: 70000, screen_height: 65535 });
    state.behaviours.connection = () => ({ effectiveType: '4g', downlink: 10, rtt: -1 });
    state.behaviours.timezone = () => ({ ...knownRaw.timezone, timezone_offset: 32768, timezone_offset_jan: -32768 });
    const o = await open(await collector({ cache: false }).collect());
    expect(o.parsed.fp).not.toHaveProperty('screen_width');
    expect(o.parsed.fp).not.toHaveProperty('connection_rtt');
    expect(o.parsed.fp).not.toHaveProperty('timezone_offset');
    expect(o.parsed.fp.screen_height).toBe(65535);
    expect(o.parsed.fp.timezone_offset_jan).toBe(-32768);
    expect(o.parsed.fp.connection_downlink).toBe(10);
  });

  it('refuses with ENCRYPT_FAILED a fingerprint larger than the server opens', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    state.behaviours.navigator = () => ({ ...knownRaw.navigator, languages: Array.from({ length: 4000 }, (_, i) => `xx-${i}-language`) });
    const err = await collector({ cache: false }).collect().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignalGateOSSError);
    expect((err as SignalGateOSSError).code).toBe('ENCRYPT_FAILED');
    expect((err as Error).message).toMatch(/32768/);
  });

  it('makes no network call of its own', async () => {
    const fetchSpy = vi.fn();
    const beacon = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    Object.defineProperty(navigator, 'sendBeacon', { value: beacon, configurable: true });
    const xhrOpen = vi.spyOn(XMLHttpRequest.prototype, 'open');
    const ws = vi.fn();
    vi.stubGlobal('WebSocket', ws);
    await collector({ cache: false }).collect();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(beacon).not.toHaveBeenCalled();
    expect(xhrOpen).not.toHaveBeenCalled();
    expect(ws).not.toHaveBeenCalled();
    delete (navigator as unknown as Record<string, unknown>).sendBeacon;
  });
});

describe('collect() — never throw, never hang', () => {
  it('a detector that throws drops only its own fields', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    state.behaviours.gpu = () => {
      throw new Error('boom');
    };
    const o = await open(await collector({ cache: false }).collect());
    expect(o.parsed.fp).toEqual(without('gpu'));
    expect(o.parsed.fp).toHaveProperty('canvas_fingerprint_hash');
    expect(warn).not.toHaveBeenCalled(); // quiet unless debug
  });

  it('a detector that rejects drops only its own fields; debug names it', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(console, 'debug').mockImplementation(() => {});
    state.behaviours.audio = () => Promise.reject(new Error('audio blocked'));
    const o = await open(await collector({ cache: false, debug: true }).collect());
    expect(o.parsed.fp).toEqual(without('audio'));
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('detector "audio" failed'), expect.any(Error));
  });

  it('a detector that never settles is cut at its deadline', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    state.behaviours.audio = never;
    const done = vi.fn();
    const p = collector({ cache: false }).collect().then((e) => {
      done();
      return e;
    });
    await vi.advanceTimersByTimeAsync(DETECTOR_DEADLINE_MS - 1);
    expect(done).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    const o = await open(await p);
    expect(o.parsed.fp).toEqual(without('audio'));
  });

  it('a late result is ignored and a late rejection is handled', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    state.behaviours.canvas = after(DETECTOR_DEADLINE_MS + 500, knownRaw.canvas);
    state.behaviours.fonts = () =>
      new Promise((_, reject) => setTimeout(() => reject(new Error('late failure')), DETECTOR_DEADLINE_MS + 500));
    const p = collector({ cache: false }).collect();
    await vi.advanceTimersByTimeAsync(DETECTOR_DEADLINE_MS);
    const o = await open(await p);
    expect(o.parsed.fp).toEqual(without('canvas', 'fonts'));
    // the late rejection fires after collect() settled; vitest fails the run
    // on an unhandled rejection
    await vi.advanceTimersByTimeAsync(1000);
  });

  it('the WebRTC detector keeps its own 5 s cap', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    expect(WEBRTC_DEADLINE_MS).toBeGreaterThan(5000);
    state.behaviours.webrtc = after(5000, knownRaw.webrtc);
    const p = collector({ cache: false }).collect();
    await vi.advanceTimersByTimeAsync(5000);
    expect((await open(await p)).parsed.fp).toEqual(ALL_FIELDS);

    state.behaviours.webrtc = never;
    const q = collector({ cache: false }).collect();
    await vi.advanceTimersByTimeAsync(WEBRTC_DEADLINE_MS);
    expect((await open(await q)).parsed.fp).toEqual(without('webrtc'));
  });

  it('settles even when no detector ever does', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    for (const name of DETECTOR_NAMES) state.behaviours[name] = never;
    const p = collector().collect();
    await vi.advanceTimersByTimeAsync(WEBRTC_DEADLINE_MS);
    const o = await open(await p);
    expect(o.parsed.fp).toEqual({});
    expect(sessionStorage.getItem(CACHE_KEY)).toBeNull();
  });

  it('a detector output the mapper cannot read drops only that detector', async () => {
    state.behaviours.navigator = () => ({
      get platform(): string {
        throw new Error('getter throws');
      },
    });
    const o = await open(await collector({ cache: false }).collect());
    expect(o.parsed.fp).toEqual(without('navigator'));
  });

  it('a detector that returns null (unsupported) drops only its own fields', async () => {
    state.behaviours.user_agent_high_entropy = () => null;
    const o = await open(await collector().collect());
    expect(o.parsed.fp).toEqual(without('user_agent_high_entropy'));
    // a null result is a complete run: it is cached
    expect(sessionStorage.getItem(CACHE_KEY)).not.toBeNull();
  });
});

describe('collect() — the cache', () => {
  it('reuses the fields of a complete run and seals a fresh envelope each time', async () => {
    const sg = collector();
    const a = await open(await sg.collect());
    const b = await open(await sg.collect());
    for (const name of DETECTOR_NAMES) expect(state.collects[name], name).toBe(1);
    expect(b.parsed.fp).toEqual(a.parsed.fp);
    expect(b.parsed.nonce).not.toBe(a.parsed.nonce);

    // The entry holds the mapped fields only, never an envelope.
    const entry = JSON.parse(sessionStorage.getItem(CACHE_KEY)!);
    expect(Object.keys(entry).sort()).toEqual(['fp', 'selection', 'ts', 'v']);
    expect(entry.v).toBe(1);
    expect(entry.fp).toEqual(ALL_FIELDS);
    const text = sessionStorage.getItem(CACHE_KEY)!;
    expect(text).not.toContain('sgo1.');
    expect(text).not.toContain(a.parsed.nonce);
    expect(text).not.toContain(CID);
    expect(sessionStorage.length).toBe(1);
  });

  it('a new collector on the page reuses the cached fields', async () => {
    await collector().collect();
    await collector().collect();
    expect(state.collects.canvas).toBe(1);
  });

  it('does not cache a run where a detector failed or timed out', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    state.behaviours.gpu = () => {
      throw new Error('boom');
    };
    const sg = collector();
    await sg.collect();
    expect(sessionStorage.getItem(CACHE_KEY)).toBeNull();

    state.behaviours = { audio: never };
    const p = sg.collect();
    await vi.advanceTimersByTimeAsync(DETECTOR_DEADLINE_MS);
    await p;
    expect(sessionStorage.getItem(CACHE_KEY)).toBeNull();
    expect(state.collects.canvas).toBe(2);

    state.behaviours = {};
    await sg.collect();
    expect(sessionStorage.getItem(CACHE_KEY)).not.toBeNull();
    expect(state.collects.canvas).toBe(3);
  });

  it('cache: false stores nothing and runs the detectors every time', async () => {
    const sg = collector({ cache: false });
    await sg.collect();
    await sg.collect();
    expect(state.collects.canvas).toBe(2);
    expect(sessionStorage.length).toBe(0);
  });

  it('does not reuse an expired entry', async () => {
    const now = vi.spyOn(Date, 'now');
    now.mockReturnValue(1_000_000);
    const sg = collector({ cache: { ttlMs: 60_000 } });
    await sg.collect();
    now.mockReturnValue(1_000_000 + 59_999);
    await sg.collect();
    expect(state.collects.canvas).toBe(1);
    now.mockReturnValue(1_000_000 + 60_000);
    await sg.collect();
    expect(state.collects.canvas).toBe(2);
  });

  it('expires entries after 30 minutes by default and ignores one from the future', async () => {
    const now = vi.spyOn(Date, 'now');
    now.mockReturnValue(10_000_000);
    const sg = collector();
    await sg.collect();
    now.mockReturnValue(10_000_000 + 30 * 60 * 1000 - 1);
    await sg.collect();
    expect(state.collects.canvas).toBe(1);
    now.mockReturnValue(10_000_000 + 30 * 60 * 1000);
    await sg.collect();
    expect(state.collects.canvas).toBe(2);
    now.mockReturnValue(5_000_000); // the clock went back: the entry is from the future
    await sg.collect();
    expect(state.collects.canvas).toBe(3);
  });

  it('does not reuse fields collected with another detector selection or STUN list', async () => {
    await collector({ detectors: ['screen'] }).collect();
    const o = await open(await collector().collect());
    expect(o.parsed.fp).toEqual(ALL_FIELDS);
    await collector({ stunServers: ['stun:stun.example.org:3478'] }).collect();
    expect(state.collects.canvas).toBe(2);
  });

  it('re-checks the types of a cached entry and ignores a malformed or foreign one', async () => {
    const entry = (fp: unknown) => JSON.stringify({ v: 1, ts: Date.now(), selection: JSON.stringify({ detectors: DETECTOR_NAMES, stunServers: [] }), fp });
    sessionStorage.setItem(CACHE_KEY, entry({ screen_width: 'wide', screen_height: 1440, verdict: 'allow', ip: '198.51.100.1' }));
    const o = await open(await collector().collect());
    expect(o.parsed.fp).toEqual({ screen_height: 1440 });
    expect(state.collects.canvas).toBeUndefined();

    for (const bad of ['not json', '[]', 'null', JSON.stringify({ v: 2, ts: Date.now(), fp: {} })]) {
      sessionStorage.setItem(CACHE_KEY, bad);
      const p = await open(await collector().collect());
      expect(p.parsed.fp).toEqual(ALL_FIELDS);
    }

    // another script's entry is neither read, changed nor removed: only the
    // collector's own key is ever touched
    sessionStorage.clear();
    const foreign = JSON.stringify({ fields: { ...ALL_FIELDS, screen_width: 1 }, savedAt: Date.now() });
    sessionStorage.setItem('other.fingerprint.cache', foreign);
    const getItem = vi.spyOn(Storage.prototype, 'getItem');
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const removeItem = vi.spyOn(Storage.prototype, 'removeItem');
    const q = await open(await collector({ detectors: ['screen'] }).collect());
    expect(q.parsed.fp.screen_width).toBe(2560);
    const keys = (spy: typeof getItem | typeof setItem | typeof removeItem) => new Set(spy.mock.calls.map((c) => c[0]));
    expect(keys(getItem)).toEqual(new Set([CACHE_KEY]));
    expect(keys(setItem)).toEqual(new Set([CACHE_KEY]));
    expect([...keys(removeItem)].every((k) => k === CACHE_KEY)).toBe(true);
    vi.restoreAllMocks();
    expect(sessionStorage.getItem('other.fingerprint.cache')).toBe(foreign);
  });

  it('works when storage throws (private mode, quota)', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('denied');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('quota');
    });
    const sg = collector();
    expect((await open(await sg.collect())).parsed.fp).toEqual(ALL_FIELDS);
    expect((await open(await sg.collect())).parsed.fp).toEqual(ALL_FIELDS);
    expect(state.collects.canvas).toBe(2);
  });

  it('concurrent collect() calls share one detector run', async () => {
    const sg = collector({ cache: false });
    const [a, b, c] = await Promise.all([sg.collect(), sg.collect(), sg.collect()]);
    expect(state.collects.canvas).toBe(1);
    const nonces = new Set([(await open(a)).parsed.nonce, (await open(b)).parsed.nonce, (await open(c)).parsed.nonce]);
    expect(nonces.size).toBe(3);
  });
});

describe('collect() — errors', () => {
  it('has exactly two error codes', () => {
    expect(ERROR_CODES).toEqual(['CRYPTO_UNAVAILABLE', 'ENCRYPT_FAILED']);
    const e = new SignalGateOSSError('ENCRYPT_FAILED', 'x');
    expect(e).toBeInstanceOf(Error);
    expect(e.name).toBe('SignalGateOSSError');
    expect(e.code).toBe('ENCRYPT_FAILED');
  });

  it('rejects with CRYPTO_UNAVAILABLE without crypto.subtle, before running a detector', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubGlobal('crypto', { getRandomValues: (a: Uint8Array) => a });
    const sg = collector();
    for (let i = 0; i < 2; i++) {
      const err = await sg.collect().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(SignalGateOSSError);
      expect((err as SignalGateOSSError).code).toBe('CRYPTO_UNAVAILABLE');
      expect((err as Error).message).toMatch(/https/);
      expect((err as Error).message).toMatch(/localhost/);
    }
    expect(state.collects).toEqual({});
    // the cause is named in the console, once
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toMatch(/CRYPTO_UNAVAILABLE/);
  });

  it('rejects with CRYPTO_UNAVAILABLE without any crypto object', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubGlobal('crypto', undefined);
    const err = await collector().collect().catch((e: unknown) => e);
    expect((err as SignalGateOSSError).code).toBe('CRYPTO_UNAVAILABLE');
  });

  it('rejects with ENCRYPT_FAILED when WebCrypto fails, and recovers', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const subtle = globalThis.crypto.subtle;
    const encrypt = vi.spyOn(subtle, 'encrypt').mockRejectedValueOnce(new Error('crypto failure'));
    const sg = collector();
    const err = await sg.collect().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignalGateOSSError);
    expect((err as SignalGateOSSError).code).toBe('ENCRYPT_FAILED');
    expect((err as SignalGateOSSError).cause).toBeInstanceOf(Error);
    expect(encrypt).toHaveBeenCalled();
    expect((await open(await sg.collect())).parsed.cid).toBe(CID);
  });

  it('retries the key import after a failure', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const importKey = vi.spyOn(globalThis.crypto.subtle, 'importKey');
    importKey.mockRejectedValueOnce(new Error('import refused'));
    const sg = collector();
    const err = await sg.collect().catch((e: unknown) => e);
    expect((err as SignalGateOSSError).code).toBe('ENCRYPT_FAILED');
    expect((await open(await sg.collect())).kid).toBe(KID);
  });

  it('never rejects with anything but a SignalGateOSSError', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(() => {
      throw new TypeError('no randomness');
    });
    const err = await collector({ cache: false }).collect().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignalGateOSSError);
    expect((err as SignalGateOSSError).code).toBe('ENCRYPT_FAILED');
  });
});
