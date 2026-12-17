/**
 * Public data shapes and seam interfaces.
 *
 * Public members are camelCase; the wire body uses the data plane's
 * snake_case names (`user_id`, `ip`, `method`, `timestamp`, `envelope`,
 * `custom`), and the client does the mapping.
 */

import type { NetworkError, TimeoutError } from "./errors.js";

/**
 * The input of both `check()` and `log()`: one request of an end user at one
 * step of your funnel.
 */
export interface Event {
  /** Your user's id (required; the server takes at most 128 characters). */
  readonly userId: string;
  /** The client IP, from your framework's trusted-proxy setting (required; the server validates it). */
  readonly ip: string;
  /** The funnel step, e.g. `signup` (required; at most 128 characters). */
  readonly method: string;
  /**
   * Optional. Absent or null is now, taken when `check()` is called or when
   * `log()` enqueues the event (a retried log resends the same value). A
   * `Date` is sent as UTC RFC 3339 with milliseconds (`toISOString()`); a
   * string is sent as given.
   */
  readonly timestamp?: string | Date | null;
  /**
   * The opaque `sgo1.…` string from the browser collector, forwarded
   * verbatim. Absent, null or empty is left out of the body (the server then
   * answers with `envelopeError` `ENVELOPE_MISSING`).
   */
  readonly envelope?: string | null;
  /**
   * Optional JSON object of your own (the server takes at most 16 keys and
   * 1 KiB). Absent or null is left out; `{}` is sent. It is encoded when
   * `check()` or `log()` is called, so it may be changed as soon as the call
   * returns. A `bigint` is sent digit for digit; a member whose value is
   * `undefined` is left out, as `JSON.stringify` does. A value JSON cannot hold
   * (a function, a symbol, `undefined` in an array, NaN or Infinity, a Map, a
   * Set or another class instance without `toJSON()`, a cycle, a lone
   * surrogate) makes the event a bad one.
   */
  readonly custom?: Readonly<Record<string, unknown>> | null;
}

/** A header lookup of an answer, case-insensitive (the `Headers` of `fetch` is one). */
export interface ResponseHeaders {
  get(name: string): string | null;
}

/**
 * One answer, whatever its status. `body` holds at most `MAX_ANSWER_BYTES`;
 * `truncated` reports a longer answer, whose `body` is then empty.
 * `bodyError` is set when the status and headers arrived but reading the body
 * failed (the client then decides on the status alone).
 */
export interface HttpResponse {
  readonly statusCode: number;
  readonly headers: ResponseHeaders;
  readonly body: Uint8Array;
  readonly truncated: boolean;
  readonly bodyError?: TimeoutError | NetworkError;
}

/** The per-attempt values the client hands the transport. */
export interface PostOptions {
  /** The fresh `X-Request-Id` of this attempt. */
  readonly requestId: string;
  /** The deadline of the attempt, reading the answer's body included. */
  readonly timeoutMs: number;
  /** Aborted by `close()` at its deadline, to end a log attempt in flight. */
  readonly signal?: AbortSignal;
}

/**
 * The injectable HTTP seam. `post` makes one POST attempt with `body` (the
 * JSON text the client encoded) within `opts.timeoutMs`, and resolves with
 * the answer whatever its status; with no answer at all it rejects with a
 * `TimeoutError` or a `NetworkError` (also when `opts.signal` aborts).
 */
export interface Transport {
  post(url: string, body: string, opts: PostOptions): Promise<HttpResponse>;
  close(): Promise<void> | void;
}

/** Structured fields attached to a log line. */
export type LogFields = Record<string, unknown>;

/**
 * The logging seam. The default is a console adapter with debug off
 * (`ConsoleLogger`); pass `new NoopLogger()` to silence the client.
 */
export interface Logger {
  debug(msg: string, fields?: LogFields): void;
  info(msg: string, fields?: LogFields): void;
  warn(msg: string, fields?: LogFields): void;
  error(msg: string, fields?: LogFields): void;
}
