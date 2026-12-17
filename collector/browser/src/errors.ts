/**
 * The two reasons collect() can fail. Everything else a detector or the
 * browser does wrong only drops fields.
 *
 * - `CRYPTO_UNAVAILABLE`: the page has no `crypto.subtle`, which browsers
 *   give only to secure contexts (`https:` pages and `http://localhost`).
 * - `ENCRYPT_FAILED`: WebCrypto refused the collector config's key or the
 *   encryption failed.
 */
export type SignalGateOSSErrorCode = 'CRYPTO_UNAVAILABLE' | 'ENCRYPT_FAILED';

/** The codes collect() rejects with, in a fixed order. */
export const ERROR_CODES: readonly SignalGateOSSErrorCode[] = ['CRYPTO_UNAVAILABLE', 'ENCRYPT_FAILED'];

/**
 * The only error collect() rejects with. Send the request without an
 * envelope when you catch it: the server answers its own verdict for a
 * missing envelope.
 */
export class SignalGateOSSError extends Error {
  readonly code: SignalGateOSSErrorCode;
  readonly cause?: unknown;

  constructor(code: SignalGateOSSErrorCode, message: string, cause?: unknown) {
    super(`[SignalGate OSS] ${code}: ${message}`);
    this.name = 'SignalGateOSSError';
    this.code = code;
    if (cause !== undefined) this.cause = cause;
  }
}
