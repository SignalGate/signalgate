// The reference opener of tests/helpers/envelope.ts against the golden
// vectors the Go sealer writes (testdata/contract/envelope/vectors.v1.json):
// it opens every valid vector to its exact inner text and refuses the
// vectors whose header, AAD or ciphertext was changed. The collector tests
// then use this opener on the collector's own envelopes, so the collector
// and the server agree on the layout through a reader checked against both.

import { describe, it, expect } from 'vitest';
import { goVectors, openEnvelope } from './helpers/envelope';

const vectors = goVectors();

describe('the reference opener against the Go golden vectors', () => {
  it('reads the vector file', () => {
    expect(vectors.contract).toBe('sgo1-envelope');
    expect(vectors.version).toBe(1);
    expect(vectors.key.kid).toMatch(/^[0-9a-f]{16}$/);
    expect(new Set(vectors.valid.map((v) => v.encoding))).toEqual(new Set(['gzip', 'raw']));
  });

  it.each(vectors.valid.map((v) => [v.name, v] as const))('opens the valid vector "%s"', async (_name, v) => {
    const opened = await openEnvelope(v.envelope);
    expect(opened.kid).toBe(vectors.key.kid);
    expect(opened.gzip).toBe(v.encoding === 'gzip');
    expect(opened.inner).toBe(v.inner);
  });

  // The vectors no key of the test ring could open: a foreign shape, bad
  // base64url, a short blob, another key, a changed kid (it is in the AAD),
  // a wrong RSA layer, and every change GCM catches (AAD, IV, ciphertext,
  // tag), plus the inner size bound.
  const refusedCodes = [
    'ENVELOPE_MISSING',
    'ENVELOPE_FORMAT_UNSUPPORTED',
    'ENVELOPE_BASE64_INVALID',
    'ENVELOPE_TOO_SHORT',
    'ENVELOPE_KEY_UNKNOWN',
    'ENVELOPE_UNWRAP_FAILED',
    'ENVELOPE_DECRYPT_FAILED',
    'ENVELOPE_INNER_TOO_LARGE',
  ];
  const refused = vectors.invalid.filter((v) => refusedCodes.includes(v.code));

  it('has refusal vectors for each of those codes', () => {
    expect(new Set(refused.map((v) => v.code))).toEqual(new Set(refusedCodes));
    const names = refused.map((v) => v.name);
    expect(names).toContain('AAD without sgo1');
    expect(names).toContain('no AAD');
    expect(names).toContain('kid changed');
  });

  it.each(refused.map((v) => [v.name, v.code, v] as const))('refuses "%s" (%s on the server)', async (_name, _code, v) => {
    await expect(openEnvelope(v.envelope)).rejects.toThrow();
  });
});
