import { encodeBase64url } from './base64url';

/**
 * Seal an sgo1 envelope with WebCrypto.
 *
 * Envelope = `sgo1.` + unpadded base64url of the blob
 *
 *   kid(8B) || IV(12B) || RSA_OAEP_SHA256(fresh 32B AES key)(256B)
 *           || AES256GCM(body)(ct + 16B tag)
 *
 * Where:
 *   - kid  = the first 8 bytes of SHA-256 over the public key's SPKI DER
 *            (the collector config's kid)
 *   - AAD  = the ASCII bytes `sgo1` followed by the 8 kid bytes, so the
 *            cleartext header cannot be swapped
 *   - body = gzip of the inner JSON {cid, ts, nonce, fp}, or its raw UTF-8
 *
 * A fresh AES key and IV come from crypto.getRandomValues on every call.
 * The public key comes from the collector config; nothing here is a secret.
 */

export const ENVELOPE_TAG = 'sgo1.';
export const KID_LENGTH = 8;
export const IV_LENGTH = 12;
export const WRAPPED_KEY_LENGTH = 256;
export const GCM_TAG_LENGTH = 16;
/** The longest inner JSON the server opens (inflated or raw), 32 KiB. */
export const MAX_INNER_LENGTH = 32 << 10;
/** The longest envelope string the server opens, 48 KiB. */
export const MAX_ENVELOPE_LENGTH = 48 << 10;

const AES_KEY_LENGTH = 32;
const AAD_PREFIX = [0x73, 0x67, 0x6f, 0x31]; // "sgo1"

/** envelopeAAD returns the GCM additional data of a kid: `sgo1` || kid. */
export function envelopeAAD(kid: Uint8Array): Uint8Array {
  const aad = new Uint8Array(AAD_PREFIX.length + kid.length);
  aad.set(AAD_PREFIX, 0);
  aad.set(kid, AAD_PREFIX.length);
  return aad;
}

/**
 * Import the collector config's RSA-2048 public key (SPKI DER) for
 * RSA-OAEP with SHA-256.
 */
export function importPublicKey(subtle: SubtleCrypto, spki: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey('spki', spki as BufferSource, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
}

/**
 * Encrypt body for the public key named by kid and produce the envelope
 * string.
 *
 * @param crypto    - WebCrypto (getRandomValues and subtle).
 * @param publicKey - The imported RSA-OAEP key of the collector config.
 * @param kid       - The config's 8-byte key id.
 * @param body      - The gzip or raw inner JSON.
 */
export async function sealEnvelope(
  crypto: Crypto,
  publicKey: CryptoKey,
  kid: Uint8Array,
  body: Uint8Array,
): Promise<string> {
  if (kid.length !== KID_LENGTH) throw new Error(`the kid is ${kid.length} bytes, want ${KID_LENGTH}`);
  const subtle = crypto.subtle;

  // Fresh AES-256-GCM key and IV.
  const rawKey = crypto.getRandomValues(new Uint8Array(AES_KEY_LENGTH));
  try {
    const aesKey = await subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    // Encrypt the body under the AES key, bound to the cleartext header.
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: envelopeAAD(kid) as BufferSource, tagLength: GCM_TAG_LENGTH * 8 },
      aesKey,
      body as BufferSource,
    );

    // RSA-OAEP-encrypt the AES key with the config's public key.
    const wrapped = await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawKey);
    // The wrapped key is always 256 bytes for RSA-2048.
    if (wrapped.byteLength !== WRAPPED_KEY_LENGTH) {
      throw new Error(`the wrapped key is ${wrapped.byteLength} bytes, want ${WRAPPED_KEY_LENGTH}`);
    }

    // Pack: [8B kid][12B IV][256B wrapped key][ct + 16B tag]
    const blob = new Uint8Array(KID_LENGTH + IV_LENGTH + WRAPPED_KEY_LENGTH + ct.byteLength);
    blob.set(kid, 0);
    blob.set(iv, KID_LENGTH);
    blob.set(new Uint8Array(wrapped), KID_LENGTH + IV_LENGTH);
    blob.set(new Uint8Array(ct), KID_LENGTH + IV_LENGTH + WRAPPED_KEY_LENGTH);

    const envelope = ENVELOPE_TAG + encodeBase64url(blob);
    if (envelope.length > MAX_ENVELOPE_LENGTH) {
      throw new Error(`the envelope is ${envelope.length} characters, the server opens at most ${MAX_ENVELOPE_LENGTH}`);
    }
    return envelope;
  } finally {
    rawKey.fill(0);
  }
}
