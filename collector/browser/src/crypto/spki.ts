// The RSA-2048 public key of a collector config: a SubjectPublicKeyInfo in
// DER (RFC 5280), read synchronously so createCollector can refuse a bad
// key before it returns.
//
// The server accepts only the canonical DER of an RSA-2048 key (re-encoding
// the parsed key must give the input back), so a key has exactly one
// spelling and therefore one key id. checkRSA2048SPKI applies the same rule:
// it reads the modulus and the exponent, re-encodes them and compares. Like
// the server, it also refuses a public exponent below 3, an even one and one
// above 2^31-1.

// rsaEncryption, 1.2.840.113549.1.1.1.
const RSA_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

interface TLV {
  tag: number;
  start: number; // first content byte
  end: number; // one past the last content byte
}

// readTLV reads one DER element at off, or returns null when it does not fit
// inside limit or its length is not a DER length.
function readTLV(b: Uint8Array, off: number, limit: number): TLV | null {
  if (off + 2 > limit) return null;
  const tag = b[off];
  let len = b[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 3 || start + n > limit) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[start + i];
    start += n;
  }
  if (start + len > limit) return null;
  return { tag, start, end: start + len };
}

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const out: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) out.unshift(v & 255);
  return [0x80 | out.length, ...out];
}

function tlv(tag: number, content: number[]): number[] {
  return [tag, ...derLength(content.length), ...content];
}

// derInteger encodes a non-negative magnitude (big-endian, no sign) as a
// minimal DER INTEGER.
function derInteger(magnitude: Uint8Array): number[] {
  let i = 0;
  while (i < magnitude.length - 1 && magnitude[i] === 0) i++;
  const m = Array.from(magnitude.subarray(i));
  return tlv(0x02, m[0] & 0x80 ? [0, ...m] : m);
}

// positiveMagnitude returns the magnitude of a DER INTEGER's content, or null
// when the integer is zero or negative.
function positiveMagnitude(content: Uint8Array): Uint8Array | null {
  if (content.length === 0 || content[0] & 0x80) return null;
  let i = 0;
  while (i < content.length && content[i] === 0) i++;
  return i === content.length ? null : content.subarray(i);
}

/**
 * checkRSA2048SPKI returns null when der is the canonical SPKI DER of an
 * RSA-2048 public key, or the reason it is not.
 */
export function checkRSA2048SPKI(der: Uint8Array): string | null {
  const outer = readTLV(der, 0, der.length);
  if (!outer || outer.tag !== 0x30 || outer.end !== der.length) return 'not a SubjectPublicKeyInfo';
  const alg = readTLV(der, outer.start, outer.end);
  if (!alg || alg.tag !== 0x30) return 'not a SubjectPublicKeyInfo';
  const oid = readTLV(der, alg.start, alg.end);
  if (!oid || oid.tag !== 0x06) return 'not a SubjectPublicKeyInfo';
  const oidBytes = der.subarray(oid.start, oid.end);
  if (oidBytes.length !== RSA_OID.length || RSA_OID.some((v, i) => oidBytes[i] !== v)) {
    return 'not an RSA key';
  }
  const bits = readTLV(der, alg.end, outer.end);
  if (!bits || bits.tag !== 0x03 || bits.end !== outer.end || bits.start >= bits.end || der[bits.start] !== 0) {
    return 'not a SubjectPublicKeyInfo';
  }
  const key = readTLV(der, bits.start + 1, bits.end);
  if (!key || key.tag !== 0x30 || key.end !== bits.end) return 'not an RSA public key';
  const n = readTLV(der, key.start, key.end);
  if (!n || n.tag !== 0x02) return 'not an RSA public key';
  const e = readTLV(der, n.end, key.end);
  if (!e || e.tag !== 0x02 || e.end !== key.end) return 'not an RSA public key';
  const modulus = positiveMagnitude(der.subarray(n.start, n.end));
  const exponent = positiveMagnitude(der.subarray(e.start, e.end));
  // The server reads the exponent into a signed 64-bit integer.
  if (!modulus || !exponent || exponent.length > 8 || (exponent.length === 8 && exponent[0] & 0x80)) {
    return 'not an RSA public key';
  }
  if (modulus.length !== 256 || !(modulus[0] & 0x80)) return 'not an RSA-2048 key';
  // An exponent below 3, an even one or one above 2^31-1 cannot seal
  // (RSA-OAEP with it fails on the server), so the server refuses such a
  // config.
  const last = exponent[exponent.length - 1];
  const tooSmall = exponent.length === 1 && last < 3;
  const tooLarge = exponent.length > 4 || (exponent.length === 4 && (exponent[0] & 0x80) !== 0);
  if (tooSmall || tooLarge || (last & 1) === 0) {
    return 'not usable: its RSA public exponent must be odd, at least 3 and at most 2^31-1';
  }

  const canonical = tlv(0x30, [
    ...tlv(0x30, [...tlv(0x06, RSA_OID), 0x05, 0x00]),
    ...tlv(0x03, [0x00, ...tlv(0x30, [...derInteger(modulus), ...derInteger(exponent)])]),
  ]);
  if (canonical.length !== der.length || canonical.some((v, i) => der[i] !== v)) {
    return 'not the canonical DER of its key';
  }
  return null;
}
