// The synchronous primitives behind the config check: SHA-256, strict
// unpadded base64url and the RSA-2048 SPKI check, each against Node's own
// implementation.

import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { beforeAll, describe, it, expect } from 'vitest';
import { sha256 } from '../../src/crypto/sha256';
import { decodeBase64url, encodeBase64url } from '../../src/crypto/base64url';
import { checkRSA2048SPKI } from '../../src/crypto/spki';

const nodeSHA256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString('hex');

describe('sha256', () => {
  it('matches the FIPS 180-4 examples', () => {
    expect(hexOf(sha256(new Uint8Array(0)))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(hexOf(sha256(new TextEncoder().encode('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(hexOf(sha256(new TextEncoder().encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
  });

  it('matches node:crypto for every length across the block and padding boundaries', () => {
    for (let n = 0; n <= 200; n++) {
      const b = new Uint8Array(randomBytes(n));
      expect(hexOf(sha256(b)), `length ${n}`).toBe(nodeSHA256(b));
    }
  });

  it('matches node:crypto for larger inputs', () => {
    for (const n of [294, 1000, 4096, 65537]) {
      const b = new Uint8Array(randomBytes(n));
      expect(hexOf(sha256(b)), `length ${n}`).toBe(nodeSHA256(b));
    }
  });
});

describe('base64url', () => {
  it('round-trips and matches Buffer for every length up to 100', () => {
    for (let n = 0; n <= 100; n++) {
      const b = new Uint8Array(randomBytes(n));
      const s = encodeBase64url(b);
      expect(s).toBe(Buffer.from(b).toString('base64url'));
      expect(Array.from(decodeBase64url(s)!)).toEqual(Array.from(b));
    }
  });

  it('refuses padding, the standard alphabet, whitespace, impossible lengths and stray bits', () => {
    for (const bad of ['AA==', 'AAA=', 'A+8', 'A/8', 'AA AA', 'AA\nAA', 'A', 'AAAAA', 'AB', 'AAB', 'é']) {
      expect(decodeBase64url(bad), JSON.stringify(bad)).toBeNull();
    }
    expect(Array.from(decodeBase64url('AA')!)).toEqual([0]);
    expect(Array.from(decodeBase64url('AAA')!)).toEqual([0, 0]);
    expect(Array.from(decodeBase64url('')!)).toEqual([]);
  });
});

describe('checkRSA2048SPKI', () => {
  // RSA key generation is slow and its run time heavy-tailed on a loaded
  // machine, so every key is drawn once, in a hook with a generous timeout,
  // and the tests below reuse them (each takes a copy before changing one).
  let rsa2048: Uint8Array;
  let rsa2048e3: Uint8Array;
  let rsa1024: Uint8Array;
  let rsa3072: Uint8Array;
  let ecP256: Uint8Array;

  const spkiOf = (modulusLength: number, publicExponent = 65537): Uint8Array =>
    new Uint8Array(
      generateKeyPairSync('rsa', { modulusLength, publicExponent }).publicKey.export({ type: 'spki', format: 'der' }),
    );

  beforeAll(() => {
    rsa2048 = spkiOf(2048);
    rsa2048e3 = spkiOf(2048, 3);
    rsa1024 = spkiOf(1024);
    rsa3072 = spkiOf(3072);
    ecP256 = new Uint8Array(
      generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }),
    );
  }, 60_000);

  it('accepts RSA-2048 keys', () => {
    expect(checkRSA2048SPKI(rsa2048)).toBeNull();
    expect(checkRSA2048SPKI(rsa2048e3)).toBeNull();
  });

  it('refuses other sizes and other key types', () => {
    expect(checkRSA2048SPKI(rsa1024)).toMatch(/RSA-2048/);
    expect(checkRSA2048SPKI(rsa3072)).toMatch(/RSA-2048/);
    expect(checkRSA2048SPKI(ecP256)).toMatch(/not an RSA key/);
  });

  it('refuses anything but the canonical DER', () => {
    const der = rsa2048.slice();
    expect(checkRSA2048SPKI(new Uint8Array([...der, 0]))).not.toBeNull(); // trailing byte
    expect(checkRSA2048SPKI(der.slice(0, der.length - 1))).not.toBeNull(); // truncated
    expect(checkRSA2048SPKI(new Uint8Array(0))).not.toBeNull();
    // the outer length in a longer form than needed
    const long = new Uint8Array([0x30, 0x83, 0x00, der[2], der[3], ...der.slice(4)]);
    expect(checkRSA2048SPKI(long)).not.toBeNull();
    // a modulus of more than 2048 bits (its leading zero byte set to 1)
    const nAt = der.indexOf(0x02, 24); // the modulus INTEGER inside the bit string
    expect(der[nAt + 4]).toBe(0x00);
    const flipped = der.slice();
    flipped[nAt + 4] = 0x01;
    expect(checkRSA2048SPKI(flipped)).not.toBeNull();
    // not DER at all
    expect(checkRSA2048SPKI(new Uint8Array(randomBytes(294)))).not.toBeNull();
  });
});
