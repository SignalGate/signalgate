const CHARSET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/**
 * Return a random nonce of `length` alphanumeric characters drawn from
 * `crypto.getRandomValues`. The collector passes the WebCrypto object it has
 * just checked, so a context without `window` (a Web Worker, a test harness)
 * draws from the same object; the default is `globalThis.crypto`.
 */
export function generateNonce(
  length = 16,
  crypto: Pick<Crypto, 'getRandomValues'> = (globalThis as { crypto: Crypto }).crypto,
): string {
  const values = new Uint8Array(length);
  crypto.getRandomValues(values);
  let result = '';
  for (let i = 0; i < length; i++) {
    result += CHARSET[values[i] % CHARSET.length];
  }
  return result;
}
