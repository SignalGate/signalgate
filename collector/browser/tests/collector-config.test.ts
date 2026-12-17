// The collector config check of createCollector against the shared vector
// file of the server's decoder (internal/core/collectorconfig/testdata/
// vectors.v1.json, read by relative path): every valid config decodes to its
// kid, key and collector_id, and every invalid one is refused for the
// vector's reason, the refusal the server's decoder gives it, before any
// WebCrypto call.

import { describe, it, expect } from 'vitest';
import { CollectorConfigError, kidOf, parseCollectorConfig, validCollectorID } from '../src/collector-config';
import { createCollector } from '../src/collector';
import { encodeBase64url } from '../src/crypto/base64url';
import { configVectors, goVectors, hex } from './helpers/envelope';

const vectors = configVectors();

describe('parseCollectorConfig — the shared config vectors', () => {
  it('reads the vector file', () => {
    expect(vectors.valid.length).toBe(3);
    expect(vectors.invalid.length).toBe(56);
  });

  it.each(vectors.valid.map((v) => [v.name, v] as const))('accepts the valid config "%s"', (_name, v) => {
    const c = parseCollectorConfig(v.config);
    expect(c.kidHex).toBe(v.kid);
    expect(hex(c.kid)).toBe(v.kid);
    expect(encodeBase64url(c.spki)).toBe(v.spki);
    expect(c.cid).toBe(v.cid);
    expect(() => createCollector({ config: v.config })).not.toThrow();
  });

  it.each(vectors.invalid.map((v) => [v.reason, v.name, v] as const))('refuses (%s) "%s"', (_reason, _name, v) => {
    expect(() => parseCollectorConfig(v.config)).toThrow(CollectorConfigError);
    expect(() => createCollector({ config: v.config })).toThrow(TypeError);
  });

  // The collector's wording of each refusal class of the vector file (the
  // server's test maps the same reasons to its own errors).
  const REASONS: Record<string, RegExp> = {
    prefix: /config: it must start with sgc1_$/,
    length: /config: longer than 2048 characters$/,
    base64: /config: the part after sgc1_ is not unpadded base64url$/,
    json: /config: (?:not the JSON object \{v, kid, spki, cid\}|(?:v|kid|spki|cid) is missing)$/,
    version: /config: unsupported version: this collector reads v 1$/,
    kid: /config: kid must be 16 lower-case hex characters$/,
    kid_mismatch: /config: kid does not match its key$/,
    spki: /config: spki is /,
    cid: /config: cid must be a 22-character collector_id$/,
    not_canonical: /config: not in canonical form/,
  };

  it.each(vectors.invalid.map((v) => [v.reason, v.name, v] as const))(
    'gives "%s" the refusal of its reason: "%s"',
    (reason, _name, v) => {
      expect(REASONS, `unknown reason ${reason}`).toHaveProperty(reason);
      expect(() => parseCollectorConfig(v.config)).toThrow(REASONS[reason]);
    },
  );

  it('has a vector for every refusal class', () => {
    expect([...new Set(vectors.invalid.map((v) => v.reason))].sort()).toEqual(Object.keys(REASONS).sort());
  });

  it('names an unusable RSA exponent', () => {
    for (const v of vectors.invalid.filter((x) => /exponent/.test(x.name))) {
      expect(() => parseCollectorConfig(v.config), v.name).toThrow(/spki is not (?:usable|an RSA public key)/);
    }
    const byName = new Map(vectors.invalid.map((v) => [v.name, v.config]));
    for (const name of ['spki with exponent 1', 'spki with an even exponent', 'spki with an exponent above 2^31-1']) {
      expect(() => parseCollectorConfig(byName.get(name)), name).toThrow(/exponent must be odd, at least 3 and at most 2\^31-1/);
    }
  });

  it('never repeats the config, its key or its collector_id in the error', () => {
    for (const v of vectors.invalid) {
      let message = '';
      try {
        parseCollectorConfig(v.config);
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toMatch(/^\[SignalGate OSS\] config: /);
      if (v.config.length > 8) expect(message).not.toContain(v.config.slice(5, 30));
      for (const valid of vectors.valid) {
        expect(message).not.toContain(valid.cid);
        expect(message).not.toContain(valid.spki.slice(0, 24));
      }
    }
  });

  it('names the problem of the key-id checks', () => {
    const byName = new Map(vectors.invalid.map((v) => [v.name, v.config]));
    expect(() => parseCollectorConfig(byName.get('kid of another key'))).toThrow(/kid does not match its key/);
    expect(() => parseCollectorConfig(byName.get('spki an RSA-1024 key'))).toThrow(/not an RSA-2048 key/);
    expect(() => parseCollectorConfig(byName.get('spki a P-256 key'))).toThrow(/not an RSA key/);
    expect(() => parseCollectorConfig(byName.get('spki with a trailing byte'))).toThrow(/spki is not/);
    expect(() => parseCollectorConfig(byName.get('members reordered'))).toThrow(/canonical/);
  });

  it('refuses a config that is not a string, and none at all', () => {
    for (const bad of [undefined, null, 1, {}, ['sgc1_'], new String(vectors.valid[0].config)]) {
      expect(() => parseCollectorConfig(bad)).toThrow(/required/);
    }
    expect(() => createCollector({} as never)).toThrow(/config: required/);
  });

  it('accepts the config of the test-only envelope key (the Go vectors)', () => {
    const go = goVectors();
    const c = parseCollectorConfig(go.config);
    expect(c.kidHex).toBe(go.key.kid);
    expect(c.cid).toBe(go.collector_id);
    expect(encodeBase64url(c.spki)).toBe(go.key.spki);
  });
});

describe('kidOf and validCollectorID', () => {
  it('kidOf is the first 8 bytes of SHA-256 over the key', () => {
    const go = goVectors();
    const c = parseCollectorConfig(go.config);
    expect(hex(kidOf(c.spki))).toBe(go.key.kid);
    expect(kidOf(c.spki).length).toBe(8);
  });

  it('validCollectorID takes exactly 16 bytes in base64url', () => {
    expect(validCollectorID('AAECAwQFBgcICQoLDA0ODw')).toBe(true);
    expect(validCollectorID('8PHy8_T19vf4-fr7_P3-_w')).toBe(true);
    expect(validCollectorID('AAECAwQFBgcICQoLDA0ODx')).toBe(false); // stray bits
    expect(validCollectorID('AAECAwQFBgcICQoLDA0OD')).toBe(false); // 21 characters
    expect(validCollectorID('AAECAwQFBgcICQoLDA0ODw=')).toBe(false);
    expect(validCollectorID('AAECAwQFBgcICQoLDA0OD/')).toBe(false);
    expect(validCollectorID(22)).toBe(false);
  });
});
