/**
 * Runtime constants, the same values as the Go and Python clients.
 *
 * There is no default host and no environment variable: the server URL is the
 * required `baseUrl` constructor option (see `baseurl.ts`).
 */

/** The data-plane version this client speaks: it calls `/v1/check` and `/v1/log` only. */
export const API_VERSION = "v1";

export const DEFAULT_CHECK_TIMEOUT_MS = 3000;
export const DEFAULT_LOG_TIMEOUT_MS = 1000;
export const DEFAULT_LOG_QUEUE_CAPACITY = 10000;
export const DEFAULT_LOG_MAX_RETRIES = 3;
export const DEFAULT_LOG_RETRY_BASE_MS = 200;
export const DEFAULT_FAIL_OPEN = true;

/**
 * Added to every error for a 401, a 404 or a refused redirect: such an answer
 * usually means `baseUrl` points at something other than a SignalGate Open
 * Source server of this version.
 */
export const BASE_URL_HINT = "is base_url your SignalGate Open Source server?";

/**
 * The most of an answer body the client reads (64 KiB). A 2xx answer that is
 * longer is malformed (`check()` fails open); a longer 5xx fails open
 * (`check()`) or is retried (`log()`) like any 5xx; only a longer 3xx or 4xx
 * answer gives a `ServerError` with an empty `code`.
 */
export const MAX_ANSWER_BYTES = 64 * 1024;

/**
 * The longest envelope sent as given (48 KiB, the server's bound), measured
 * as `JSON.stringify` writes the string's content into the body: escapes
 * included, quotes excluded, in UTF-8 bytes.
 */
export const MAX_ENVELOPE_BYTES = 48 * 1024;

/**
 * Sent in place of a longer envelope: `sgo1.` followed by `A`s, one byte over
 * the bound. The server answers it as an envelope too long to open
 * (`ENVELOPE_TOO_LARGE`, public `INVALID_PAYLOAD`): a verdict on `check()` and
 * a stored event on `log()`, where the original could have made the body pass
 * the server's 64 KiB cap and get a 413, so the event would escape both its
 * verdict and its cohort.
 */
export const OVERSIZED_ENVELOPE = `sgo1.${"A".repeat(MAX_ENVELOPE_BYTES + 1 - "sgo1.".length)}`;

/**
 * The longest delay `setTimeout` keeps: a larger one fires at once. Every
 * timeout option and the drain deadline of `close()` stay within it.
 */
export const MAX_TIMER_MS = 2147483647;

/** The longest wait between two log attempts, whatever the retry count and base. */
export const MAX_BACKOFF_MS = 60_000;

/**
 * How long `close()` waits, after its deadline cancelled the work in flight,
 * for the log worker to finish the event in flight.
 */
export const CLOSE_GRACE_MS = 100;

/**
 * The most distinct `envelope_error` codes and unknown actions a client
 * remembers for its once-only warnings; past that no warning is written.
 */
export const MAX_DISTINCT = 32;
