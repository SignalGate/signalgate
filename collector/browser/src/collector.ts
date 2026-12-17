import { getAllDetectors } from './detectors';
// DETECTOR_NAMES comes from its own module so that tests which mock
// './detectors' (for getAllDetectors) don't affect this positional table.
import { DETECTOR_NAMES } from './detectors/names';
import { toEventPayload } from './event-mapper';
import type { FlatEventPayload } from './event-mapper';
import { gzipString } from './crypto/gzip';
import { generateNonce } from './crypto/nonce';
import { importPublicKey, MAX_INNER_LENGTH, sealEnvelope } from './crypto/seal';
import { parseCollectorConfig } from './collector-config';
import type { CollectorConfig } from './collector-config';
import { conformFields } from './fields';
import { SignalGateOSSError } from './errors';
import type { SignalGateOSSErrorCode } from './errors';
import type { Detector, FingerprintData } from './types';

/**
 * The sessionStorage key of the cached fingerprint fields. It holds the
 * mapped detector output only, never an envelope: every collect() seals a
 * fresh envelope (new nonce, timestamp and AES key), so a cached
 * fingerprint never trips the server's replay guard.
 */
export const CACHE_KEY = 'sgoss:v1:fp';
/** How long cached fields are reused, unless `cache: { ttlMs }` says otherwise. */
export const DEFAULT_CACHE_TTL_MS = 30 * 60 * 1000;
/** Each detector's deadline in the collection loop. */
export const DETECTOR_DEADLINE_MS = 1000;
/**
 * The WebRTC detector ends its candidate gathering itself after 5 s; the
 * loop's deadline for it sits just above that cap, as a backstop.
 */
export const WEBRTC_DEADLINE_MS = 5500;
/** gzip gets this long before the raw body is sent instead. */
export const GZIP_DEADLINE_MS = 1000;

const NONCE_LENGTH = 16;
const STUN_URL = /^stuns?:[^\s]+$/;
const OPTION_NAMES = ['config', 'stunServers', 'debug', 'cache', 'detectors'];

/** The options of createCollector. */
export interface CollectorOptions {
  /** The collector config `sgc1_…` your server prints (required). */
  config: string;
  /**
   * STUN server URLs (`stun:host:port`) for the WebRTC detector's
   * server-reflexive address. Default `[]`: no third party is contacted.
   */
  stunServers?: readonly string[];
  /** Log detector failures and the collected fields to the console. */
  debug?: boolean;
  /**
   * Reuse the fields of the last complete run from sessionStorage
   * (default true, for 30 minutes); `{ ttlMs }` sets the reuse time.
   */
  cache?: boolean | { ttlMs: number };
  /** The detectors to run, by name (default: all of DETECTOR_NAMES). */
  detectors?: readonly string[];
}

/** A collector made by createCollector. */
export interface Collector {
  /**
   * Run the detectors (or reuse cached fields) and seal them into a fresh
   * `sgo1.…` envelope for your backend to forward unparsed. A detector that
   * fails or misses its deadline only drops its fields. Rejects only with a
   * SignalGateOSSError (`CRYPTO_UNAVAILABLE`, `ENCRYPT_FAILED`).
   */
  collect(): Promise<string>;
}

type Outcome =
  | { status: 'ok'; value: unknown }
  | { status: 'failed'; error: unknown }
  | { status: 'timeout' };

// runDetector settles with the detector's outcome within ms milliseconds,
// whatever the detector does: a throw, a rejection, or a promise that
// never settles. A late result or rejection is ignored (and handled).
function runDetector(detector: Detector, ms: number): Promise<Outcome> {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve({ status: 'timeout' });
      }
    }, ms);
    let pending: Promise<unknown>;
    try {
      pending = Promise.resolve(detector.collect());
    } catch (error) {
      pending = Promise.reject(error);
    }
    pending.then(
      (value) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ status: 'ok', value });
        }
      },
      (error) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ status: 'failed', error });
        }
      },
    );
  });
}

// within resolves with the promise's value, or with fallback when it
// rejects or has not settled after ms milliseconds.
function within<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      () => {
        clearTimeout(timer);
        resolve(fallback);
      },
    );
  });
}

// webCrypto returns the page's WebCrypto, or throws CRYPTO_UNAVAILABLE
// when the page has no crypto.subtle (it is not a secure context).
function webCrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (
    !c ||
    typeof c.getRandomValues !== 'function' ||
    !c.subtle ||
    typeof c.subtle.importKey !== 'function' ||
    typeof c.subtle.encrypt !== 'function'
  ) {
    throw new SignalGateOSSError(
      'CRYPTO_UNAVAILABLE',
      'crypto.subtle is not available, so no envelope can be sealed; serve the page over https ' +
        '(http://localhost also works) and send the request without an envelope until then',
    );
  }
  return c;
}

function storage(): Storage | null {
  try {
    return typeof sessionStorage === 'undefined' ? null : sessionStorage;
  } catch {
    return null; // a sandboxed frame throws on access
  }
}

interface CacheSettings {
  enabled: boolean;
  ttlMs: number;
}

function cacheSettings(cache: CollectorOptions['cache']): CacheSettings {
  if (cache === undefined || cache === true) return { enabled: true, ttlMs: DEFAULT_CACHE_TTL_MS };
  if (cache === false) return { enabled: false, ttlMs: 0 };
  if (
    cache !== null &&
    typeof cache === 'object' &&
    typeof cache.ttlMs === 'number' &&
    Number.isFinite(cache.ttlMs) &&
    cache.ttlMs > 0
  ) {
    return { enabled: true, ttlMs: cache.ttlMs };
  }
  throw new TypeError('[SignalGate OSS] cache must be a boolean or { ttlMs: <positive number of milliseconds> }');
}

function selectedDetectors(detectors: CollectorOptions['detectors']): string[] {
  if (detectors === undefined) return DETECTOR_NAMES.slice();
  if (!Array.isArray(detectors)) {
    throw new TypeError(`[SignalGate OSS] detectors must be an array of detector names (${DETECTOR_NAMES.join(', ')})`);
  }
  for (const name of detectors) {
    if (typeof name !== 'string' || !DETECTOR_NAMES.includes(name)) {
      throw new TypeError(`[SignalGate OSS] unknown detector; the detectors are ${DETECTOR_NAMES.join(', ')}`);
    }
  }
  return DETECTOR_NAMES.filter((name) => detectors.includes(name));
}

function stunList(stunServers: CollectorOptions['stunServers']): string[] {
  if (stunServers === undefined) return [];
  if (!Array.isArray(stunServers) || !stunServers.every((s) => typeof s === 'string' && STUN_URL.test(s))) {
    throw new TypeError('[SignalGate OSS] stunServers must be an array of STUN URLs such as stun:stun.example.org:3478');
  }
  return stunServers.slice();
}

class SignalGateOSSCollector implements Collector {
  private readonly config: CollectorConfig;
  private readonly stunServers: string[];
  private readonly debug: boolean;
  private readonly cache: CacheSettings;
  private readonly detectors: string[];
  // The selection a cache entry was collected with; another one is not reused.
  private readonly selection: string;
  private publicKey: Promise<CryptoKey> | null = null;
  private inflight: Promise<FlatEventPayload> | null = null;
  private readonly reported = new Set<SignalGateOSSErrorCode>();

  constructor(options: CollectorOptions) {
    this.config = parseCollectorConfig(options.config);
    this.stunServers = stunList(options.stunServers);
    if (options.debug !== undefined && typeof options.debug !== 'boolean') {
      throw new TypeError('[SignalGate OSS] debug must be a boolean');
    }
    this.debug = options.debug === true;
    this.cache = cacheSettings(options.cache);
    this.detectors = selectedDetectors(options.detectors);
    this.selection = JSON.stringify({ detectors: this.detectors, stunServers: this.stunServers });
  }

  async collect(): Promise<string> {
    try {
      const crypto = webCrypto();
      const fp = await this.fields();
      const inner = JSON.stringify({
        cid: this.config.cid,
        ts: Date.now(),
        // the WebCrypto just checked, not window.crypto: a context without
        // window (a worker) seals too
        nonce: generateNonce(NONCE_LENGTH, crypto),
        fp,
      });
      const raw = new TextEncoder().encode(inner);
      if (raw.length > MAX_INNER_LENGTH) {
        throw new SignalGateOSSError(
          'ENCRYPT_FAILED',
          `the fingerprint is ${raw.length} bytes of JSON; the server opens at most ${MAX_INNER_LENGTH}`,
        );
      }
      // gzip when the browser can (CompressionStream), else the raw body.
      const body = await within(gzipString(inner), GZIP_DEADLINE_MS, raw);
      const key = await this.importKey(crypto.subtle);
      return await sealEnvelope(crypto, key, this.config.kid, body);
    } catch (err) {
      const error =
        err instanceof SignalGateOSSError
          ? err
          : new SignalGateOSSError('ENCRYPT_FAILED', 'WebCrypto could not seal the envelope', err);
      this.report(error);
      throw error;
    }
  }

  // importKey imports the config's public key once; a failure is retried
  // on the next collect().
  private importKey(subtle: SubtleCrypto): Promise<CryptoKey> {
    if (!this.publicKey) {
      const p = importPublicKey(subtle, this.config.spki);
      this.publicKey = p;
      p.catch(() => {
        if (this.publicKey === p) this.publicKey = null;
      });
    }
    return this.publicKey;
  }

  // fields returns the fingerprint fields: the cached ones, or one
  // detector run shared by every collect() that asks while it runs.
  private fields(): Promise<FlatEventPayload> {
    if (!this.inflight) {
      const p = this.gather();
      this.inflight = p;
      const clear = () => {
        if (this.inflight === p) this.inflight = null;
      };
      p.then(clear, clear);
    }
    return this.inflight;
  }

  private async gather(): Promise<FlatEventPayload> {
    const cached = this.readCache();
    if (cached) {
      if (this.debug) console.debug('[SignalGate OSS] reusing cached fields (fresh envelope)', cached);
      return cached;
    }

    const all = getAllDetectors({ stunServers: this.stunServers });
    const runs = this.detectors.map((name) => {
      const detector = all[DETECTOR_NAMES.indexOf(name)];
      const ms = name === 'webrtc' ? WEBRTC_DEADLINE_MS : DETECTOR_DEADLINE_MS;
      return runDetector(detector, ms).then((outcome) => ({ name, ms, outcome }));
    });
    const results = await Promise.all(runs);

    // Map each detector's output on its own, so a shape the mapper cannot
    // read also drops only that detector's fields.
    let complete = true;
    const mapped: FlatEventPayload = {};
    for (const { name, ms, outcome } of results) {
      if (outcome.status === 'timeout') {
        complete = false;
        if (this.debug) console.warn(`[SignalGate OSS] detector "${name}" missed its ${ms} ms deadline; its fields are left out`);
        continue;
      }
      if (outcome.status === 'failed') {
        complete = false;
        if (this.debug) console.warn(`[SignalGate OSS] detector "${name}" failed; its fields are left out:`, outcome.error);
        continue;
      }
      try {
        Object.assign(mapped, toEventPayload({ [name]: outcome.value } as Partial<FingerprintData>));
      } catch (error) {
        complete = false;
        if (this.debug) console.warn(`[SignalGate OSS] detector "${name}" returned data the mapper cannot read:`, error);
      }
    }
    const { fields, dropped } = conformFields(mapped);
    if (this.debug) {
      if (dropped > 0) {
        console.warn(`[SignalGate OSS] ${dropped} field(s) with a value of the wrong type or out of range left out`);
      }
      console.debug('[SignalGate OSS] collected fields', fields);
    }
    // A run where a detector failed or timed out is not cached, so the
    // next collect() tries that detector again.
    if (complete) this.writeCache(fields);
    return fields;
  }

  private readCache(): FlatEventPayload | null {
    if (!this.cache.enabled) return null;
    const store = storage();
    if (!store) return null;
    try {
      const raw = store.getItem(CACHE_KEY);
      if (!raw) return null;
      const entry = JSON.parse(raw);
      const now = Date.now();
      if (
        entry === null ||
        typeof entry !== 'object' ||
        entry.v !== 1 ||
        typeof entry.ts !== 'number' ||
        entry.ts > now ||
        now - entry.ts >= this.cache.ttlMs ||
        entry.fp === null ||
        typeof entry.fp !== 'object'
      ) {
        store.removeItem(CACHE_KEY);
        return null;
      }
      if (entry.selection !== this.selection) return null;
      // Re-check the types: the entry is page-writable storage.
      return conformFields(entry.fp).fields;
    } catch {
      return null; // private mode, quota, a malformed entry: collect afresh
    }
  }

  private writeCache(fields: FlatEventPayload): void {
    if (!this.cache.enabled) return;
    const store = storage();
    if (!store) return;
    try {
      store.setItem(CACHE_KEY, JSON.stringify({ v: 1, ts: Date.now(), selection: this.selection, fp: fields }));
    } catch {
      /* private mode or quota: no cache */
    }
  }

  // report names the cause of a failed collect() in the console, once per
  // code, so a page without an envelope says why.
  private report(error: SignalGateOSSError): void {
    if (this.reported.has(error.code)) return;
    this.reported.add(error.code);
    console.warn(error.message, error.cause ?? '');
  }
}

/**
 * Create a collector for a collector config (`sgc1_…`).
 *
 * Throws a TypeError (a CollectorConfigError for the config) when an option
 * is malformed: the config's key id must be the first 8 bytes of SHA-256
 * over its RSA-2048 key. It never touches the network.
 */
export function createCollector(options: CollectorOptions): Collector {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('[SignalGate OSS] createCollector({ config }) takes an options object');
  }
  for (const name of Object.keys(options)) {
    if (!OPTION_NAMES.includes(name)) {
      throw new TypeError(`[SignalGate OSS] unknown option "${name}"; the options are ${OPTION_NAMES.join(', ')}`);
    }
  }
  const collector = new SignalGateOSSCollector(options);
  return Object.freeze({ collect: () => collector.collect() });
}
