/**
 * The production transport: the global `fetch` with one abort timer per
 * attempt that covers the connection, the headers and the body read. No
 * retries live here: the retry policy belongs to the log worker, and
 * `check()` makes one attempt.
 */

import { originOfString } from "./baseurl.js";
import { MAX_ANSWER_BYTES } from "./constants.js";
import { NetworkError, TimeoutError } from "./errors.js";
import type { HttpResponse, PostOptions, ResponseHeaders, Transport } from "./types.js";

/** Undici's own timeouts, which end an attempt the way the abort timer does. */
const TIMEOUT_CODES = new Set([
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "ETIMEDOUT",
]);

const EMPTY = new Uint8Array(0);

type Why = "timeout" | "cancelled" | undefined;

/** The innermost cause of a fetch failure, with its code when it has one. */
function rootCause(err: unknown): { code?: string; message: string } {
  let e: unknown = err;
  for (let i = 0; i < 8; i += 1) {
    const cause = (e as { cause?: unknown } | null)?.cause;
    if (cause === undefined || cause === null || cause === e) break;
    e = cause;
  }
  const code = (e as { code?: unknown } | null)?.code;
  const message = e instanceof Error ? e.message : String(e);
  return { code: typeof code === "string" ? code : undefined, message };
}

/**
 * One pooled HTTP client (the process's `fetch`) that follows no redirect (a
 * 3xx is returned as the answer, so the API key never reaches another host),
 * asks for an uncompressed answer and reads at most `MAX_ANSWER_BYTES` of it.
 * Error messages name the server by `scheme://host:port` only. It never logs.
 */
export class HttpTransport implements Transport {
  readonly #apiKey: string;
  readonly #userAgent: string;

  constructor(apiKey: string, userAgent: string) {
    this.#apiKey = apiKey;
    this.#userAgent = userAgent;
  }

  async post(url: string, body: string, opts: PostOptions): Promise<HttpResponse> {
    const server = originOfString(url);
    const controller = new AbortController();
    let why: Why;
    const timer = setTimeout(() => {
      why ??= "timeout";
      controller.abort();
    }, opts.timeoutMs);
    const onHalt = (): void => {
      why ??= "cancelled";
      controller.abort();
    };
    const halt = opts.signal;
    if (halt) {
      if (halt.aborted) onHalt();
      else halt.addEventListener("abort", onHalt, { once: true });
    }
    try {
      let response: Response;
      try {
        response = await fetch(url, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${this.#apiKey}`,
            "Content-Type": "application/json",
            Accept: "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": this.#userAgent,
            "X-Request-Id": opts.requestId,
          },
          body,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (err) {
        throw classify(err, why, `calling ${server}`);
      }
      const read = await readCapped(response, () => why, server);
      return {
        statusCode: response.status,
        headers: response.headers as ResponseHeaders,
        ...read,
      };
    } finally {
      // Every attempt leaves no timer and no listener behind.
      clearTimeout(timer);
      halt?.removeEventListener("abort", onHalt);
    }
  }

  close(): void {
    // The pool of the global fetch is process-wide, not owned by a client;
    // its idle connections do not keep the process alive.
  }
}

/**
 * Read at most MAX_ANSWER_BYTES of the body: a longer one is reported as
 * truncated (and the rest is not read); a failure while reading (the abort
 * timer included) is the answer's `bodyError`.
 */
async function readCapped(
  response: Response,
  why: () => Why,
  server: string,
): Promise<{ body: Uint8Array; truncated: boolean; bodyError?: TimeoutError | NetworkError }> {
  const stream = response.body;
  if (!stream) return { body: EMPTY, truncated: false };
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_ANSWER_BYTES) {
        reader.cancel().catch(() => undefined);
        return { body: EMPTY, truncated: true };
      }
      chunks.push(value);
    }
  } catch (err) {
    reader.cancel().catch(() => undefined);
    return { body: EMPTY, truncated: false, bodyError: classify(err, why(), `reading the answer of ${server}`) };
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return { body: out, truncated: false };
}

/** Turn a fetch failure into a TimeoutError or a NetworkError naming only the server's origin. */
function classify(err: unknown, why: Why, what: string): TimeoutError | NetworkError {
  if (why === "timeout") return new TimeoutError(`timed out ${what}`);
  if (why === "cancelled") return new NetworkError(`cancelled ${what}: the client was closed`);
  const cause = rootCause(err);
  if (cause.code !== undefined && TIMEOUT_CODES.has(cause.code)) {
    return new TimeoutError(`timed out ${what}`, { cause: err });
  }
  // A cause that quotes a URL is not repeated (none should: the base URL was
  // validated before any request).
  const text = cause.message.includes("://") ? "the request failed" : cause.message;
  return new NetworkError(`network error ${what}: ${text}`, { cause: err });
}
