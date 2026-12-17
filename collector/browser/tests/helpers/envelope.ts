// Test helpers around the sgo1 envelope: the repository's shared fixtures
// (read by relative path; the Go tests read the same files) and a reference
// opener written from the envelope layout alone, independently of the
// collector's sealer.
//
// The opener uses the test-only private key of testdata/keys. That key is
// public test data: the server's keyring refuses it, so it never opens a
// real deployment's envelopes.

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const HERE = dirname(fileURLToPath(import.meta.url));

/** The repository root, seen from collector/browser/tests/helpers. */
export const REPO_ROOT = resolve(HERE, '../../../..');

export function repoFile(path: string): string {
  return resolve(REPO_ROOT, path);
}

/** The golden envelope vectors the Go sealer writes (internal/envelope). */
export const GO_VECTORS_PATH = repoFile('testdata/contract/envelope/vectors.v1.json');
/** The envelopes this collector seals, opened by a Go test. */
export const COLLECTOR_VECTORS_PATH = repoFile('testdata/contract/envelope/collector.v1.json');
/** The collector config vectors of internal/core/collectorconfig. */
export const CONFIG_VECTORS_PATH = repoFile('internal/core/collectorconfig/testdata/vectors.v1.json');

export interface GoVectors {
  contract: string;
  version: number;
  key: { kid: string; spki: string; file: string };
  collector_id: string;
  config: string;
  now_ms: number;
  max_age_ms: number;
  clock_skew_ms: number;
  valid: { name: string; encoding: 'gzip' | 'raw'; inner: string; fields: Record<string, unknown>; envelope: string }[];
  invalid: { name: string; code: string; public: string; envelope: string }[];
}

export interface ConfigVectors {
  keys: Record<string, string>;
  valid: { name: string; config: string; kid: string; spki: string; cid: string }[];
  invalid: { name: string; reason: string; config: string }[];
}

export function readJSON<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

export const goVectors = (): GoVectors => readJSON<GoVectors>(GO_VECTORS_PATH);
export const configVectors = (): ConfigVectors => readJSON<ConfigVectors>(CONFIG_VECTORS_PATH);

function b64urlToBytes(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not unpadded base64url');
  const bytes = Buffer.from(s, 'base64url');
  // Buffer ignores stray bits; one spelling per byte string, like the server.
  if (bytes.toString('base64url') !== s) throw new Error('base64url with stray bits');
  return new Uint8Array(bytes);
}

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

let privateKey: Promise<CryptoKey> | null = null;

/**
 * The test-only RSA private key (PKCS#8 PEM in testdata/keys/<kid>.pem,
 * where kid is the Go vectors' key id), imported for RSA-OAEP-SHA256.
 */
export function testPrivateKey(): Promise<CryptoKey> {
  if (!privateKey) {
    const file = repoFile(`testdata/keys/${goVectors().key.kid}.pem`);
    const body = readFileSync(file, 'utf8')
      .split('\n')
      .filter((line) => line.trim() !== '' && !line.startsWith('-----'))
      .join('');
    const der = Buffer.from(body, 'base64');
    privateKey = globalThis.crypto.subtle.importKey(
      'pkcs8',
      der,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt'],
    );
  }
  return privateKey;
}

export interface Opened {
  /** The kid header, 16 hex characters. */
  kid: string;
  /** The IV, 24 hex characters. */
  iv: string;
  /** The wrapped AES key, base64url. */
  wrapped: string;
  /** Whether the body was gzip (the 1f 8b magic). */
  gzip: boolean;
  /** The inner JSON text. */
  inner: string;
}

/**
 * openEnvelope opens an sgo1 envelope with the test-only key, by the
 * layout alone: `sgo1.` + base64url(kid 8 ‖ IV 12 ‖ RSA-OAEP-SHA256(AES-256
 * key) 256 ‖ AES-256-GCM(body) ‖ tag 16), AAD = `sgo1` ‖ kid, body gzip or
 * raw UTF-8. It throws on anything else.
 */
export async function openEnvelope(envelope: string): Promise<Opened> {
  if (!envelope.startsWith('sgo1.')) throw new Error('no sgo1. tag');
  if (envelope.length > 48 * 1024) throw new Error('longer than 48 KiB');
  const blob = b64urlToBytes(envelope.slice(5));
  if (blob.length < 8 + 12 + 256 + 16) throw new Error('blob shorter than 292 bytes');
  const kid = blob.slice(0, 8);
  const iv = blob.slice(8, 20);
  const wrapped = blob.slice(20, 276);
  const sealed = blob.slice(276);
  const subtle = globalThis.crypto.subtle;
  const aesRaw = new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, await testPrivateKey(), wrapped));
  if (aesRaw.length !== 32) throw new Error(`the wrapped key is ${aesRaw.length} bytes, not an AES-256 key`);
  const aesKey = await subtle.importKey('raw', aesRaw, { name: 'AES-GCM' }, false, ['decrypt']);
  const aad = new Uint8Array([...Buffer.from('sgo1', 'ascii'), ...kid]);
  const body = new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, aesKey, sealed),
  );
  const gzip = body.length >= 2 && body[0] === 0x1f && body[1] === 0x8b;
  const innerBytes = gzip ? new Uint8Array(gunzipSync(body)) : body;
  if (innerBytes.length > 32 * 1024) throw new Error('inner JSON longer than 32 KiB');
  const inner = new TextDecoder('utf-8', { fatal: true }).decode(innerBytes);
  return { kid: hex(kid), iv: hex(iv), wrapped: Buffer.from(wrapped).toString('base64url'), gzip, inner };
}
