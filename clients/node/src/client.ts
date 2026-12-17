import { randomUUID } from "node:crypto";

import { parseBaseUrl } from "./baseurl.js";
import {
  DEFAULT_CHECK_TIMEOUT_MS,
  DEFAULT_FAIL_OPEN,
  DEFAULT_LOG_MAX_RETRIES,
  DEFAULT_LOG_QUEUE_CAPACITY,
  DEFAULT_LOG_RETRY_BASE_MS,
  DEFAULT_LOG_TIMEOUT_MS,
  MAX_ENVELOPE_BYTES,
  MAX_TIMER_MS,
} from "./constants.js";
import { ConfigError, NetworkError, ServerError, TimeoutError } from "./errors.js";
import { HttpTransport } from "./httpTransport.js";
import { ConsoleLogger, OnceSet, SafeLog } from "./logger.js";
import { LogWorker } from "./logWorker.js";
import { Metrics } from "./metrics.js";
import { ACTION_ALLOW, CheckResult, isKnownAction } from "./result.js";
import type { Event, HttpResponse, Logger, Transport } from "./types.js";
import { SDK_VERSION, userAgent } from "./useragent.js";
import { encodeEvent, header, parseVerdict, serverError } from "./wire.js";

/**
 * Constructor options. `baseUrl` and `apiKey` are required; the defaults are
 * checkTimeoutMs 3000, logTimeoutMs 1000, logQueueCapacity 10000,
 * logMaxRetries 3, logRetryBaseMs 200 and failOpen true.
 */
export interface ClientOptions {
  /**
   * The SignalGate Open Source server, e.g. `http://localhost:8080`: an
   * absolute http or https URL without user info, query or fragment (a path
   * prefix is kept). Required: there is no default host and the client reads
   * no environment variable. An "@" anywhere is refused; write an "@" of a
   * path as %40.
   */
  readonly baseUrl: string;
  /** The server's API key for your tenant, sent as `Authorization: Bearer`: non-empty visible ASCII. */
  readonly apiKey: string;
  /** The deadline of one `check()`, the answer's body included (at least 1). */
  readonly checkTimeoutMs?: number;
  /** The deadline of each log delivery attempt, the answer's body included (at least 1). */
  readonly logTimeoutMs?: number;
  /** The bounded log-queue size (at least 1). */
  readonly logQueueCapacity?: number;
  /** The retries after the first log attempt (at least 0; 3 means 4 attempts). */
  readonly logMaxRetries?: number;
  /** The base of the exponential backoff between log attempts, in ms (at least 0). */
  readonly logRetryBaseMs?: number;
  /** With false, `check()` throws instead of failing open. */
  readonly failOpen?: boolean;
  /** An injected HTTP seam (real HTTP by default). The client does not close an injected transport. */
  readonly transport?: Transport;
  /** The logger (default: a `ConsoleLogger` with debug off). */
  readonly logger?: Logger;
}

function intOption(
  options: Readonly<Record<string, unknown>>,
  name: string,
  fallback: number,
  min: number,
  max = Number.MAX_SAFE_INTEGER,
): number {
  const value = options[name];
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new ConfigError(`${name} must be an integer, got ${typeof value === "number" ? String(value) : typeof value}`);
  }
  if (value < min) throw new ConfigError(`${name} must be at least ${min}, got ${value}`);
  if (value > max) throw new ConfigError(`${name} must be at most ${max}, got ${value}`);
  return value;
}

function hasMethods(value: unknown, names: readonly string[]): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    names.every((n) => typeof (value as Record<string, unknown>)[n] === "function")
  );
}

/**
 * Calls one SignalGate Open Source server. Build one per process, share it,
 * and `close()` it at shutdown to drain the queued `log()` events.
 *
 * The constructor logs the server's `scheme://host:port` once at INFO.
 */
export class Client {
  readonly #checkUrl: string;
  readonly #origin: string;
  readonly #checkTimeoutMs: number;
  readonly #logTimeoutMs: number;
  readonly #failOpen: boolean;
  readonly #log: SafeLog;
  readonly #metrics = new Metrics();
  readonly #transport: Transport;
  readonly #ownsTransport: boolean;
  readonly #worker: LogWorker;
  readonly #envelopeWarned = new OnceSet();
  readonly #actionWarned = new OnceSet();
  #replaceWarned = false;
  #closing: Promise<void> | undefined;

  constructor(options: ClientOptions) {
    if (typeof options !== "object" || options === null) {
      throw new ConfigError("the Client takes an options object: new Client({ baseUrl, apiKey })");
    }
    const opts = options as unknown as Readonly<Record<string, unknown>>;
    if (opts.baseUrl === undefined && (opts.baseURL !== undefined || opts.base_url !== undefined)) {
      throw new ConfigError("baseUrl is required (the option is spelled baseUrl)");
    }
    const ep = parseBaseUrl(opts.baseUrl);
    const apiKey = opts.apiKey;
    if (typeof apiKey !== "string" || apiKey === "") {
      throw new ConfigError("apiKey must be a non-empty string");
    }
    if (!/^[\x21-\x7e]+$/.test(apiKey)) {
      throw new ConfigError("apiKey must be visible ASCII, with no space or control character");
    }

    const checkTimeoutMs = intOption(opts, "checkTimeoutMs", DEFAULT_CHECK_TIMEOUT_MS, 1, MAX_TIMER_MS);
    const logTimeoutMs = intOption(opts, "logTimeoutMs", DEFAULT_LOG_TIMEOUT_MS, 1, MAX_TIMER_MS);
    const logQueueCapacity = intOption(opts, "logQueueCapacity", DEFAULT_LOG_QUEUE_CAPACITY, 1);
    const logMaxRetries = intOption(opts, "logMaxRetries", DEFAULT_LOG_MAX_RETRIES, 0);
    const logRetryBaseMs = intOption(opts, "logRetryBaseMs", DEFAULT_LOG_RETRY_BASE_MS, 0, MAX_TIMER_MS);
    // Only an absent option takes the default: null is a value of the wrong type.
    const failOpen = opts.failOpen === undefined ? DEFAULT_FAIL_OPEN : opts.failOpen;
    if (typeof failOpen !== "boolean") throw new ConfigError("failOpen must be a boolean");
    if (opts.transport !== undefined && !hasMethods(opts.transport, ["post", "close"])) {
      throw new ConfigError("transport must be an object with post() and close()");
    }
    if (opts.logger !== undefined && !hasMethods(opts.logger, ["debug", "info", "warn", "error"])) {
      throw new ConfigError("logger must be an object with debug(), info(), warn() and error()");
    }

    this.#checkUrl = ep.checkUrl;
    this.#origin = ep.origin;
    this.#checkTimeoutMs = checkTimeoutMs;
    this.#logTimeoutMs = logTimeoutMs;
    this.#failOpen = failOpen;
    this.#log = new SafeLog((opts.logger as Logger | undefined) ?? new ConsoleLogger());
    this.#ownsTransport = opts.transport === undefined;
    this.#transport = (opts.transport as Transport | undefined) ?? new HttpTransport(apiKey, userAgent());
    this.#worker = new LogWorker({
      transport: this.#transport,
      logUrl: ep.logUrl,
      origin: ep.origin,
      metrics: this.#metrics,
      capacity: logQueueCapacity,
      maxRetries: logMaxRetries,
      retryBaseMs: logRetryBaseMs,
      logTimeoutMs,
      log: this.#log,
    });
    this.#log.info("signalgate-oss: client ready", { server: ep.origin, version: SDK_VERSION });
  }

  /**
   * The gate: call it before the action you are protecting and act on the
   * verdict (only `isBlock()` blocks). One attempt, never retried, within
   * `checkTimeoutMs` (reading the answer included). The event is encoded
   * before this method first yields, so it may be changed once the call
   * returns its promise.
   *
   * With fail-open on (the default), a timeout, no connection, a 5xx or a
   * malformed 2xx resolves to an allow with `failedOpen` set, so an outage
   * cannot block your traffic. A 3xx (never followed) or a 4xx rejects with
   * a `ServerError`: the request is wrong (a bad API key, a base URL that is
   * not this server, a bad event); do not treat it as an allow. An event that
   * cannot be sent (or read) rejects with a `ConfigError` without a request.
   * An envelope longer than the server accepts is replaced by a fixed
   * oversized one, which the server answers as an invalid envelope.
   */
  async check(event: Event): Promise<CheckResult> {
    if (this.#closing) throw new ConfigError("client is closed");
    const encoded = encodeEvent(event, new Date());
    this.#warnReplaced(encoded.envelopeReplaced);

    // Only the transport call sits in the try: #failOpenOn throws when
    // fail-open is off, and a throw from inside the try would be taken for the
    // transport's.
    let resp: HttpResponse;
    try {
      resp = await this.#transport.post(this.#checkUrl, encoded.body, {
        requestId: randomUUID(),
        timeoutMs: this.#checkTimeoutMs,
      });
    } catch (err) {
      if (err instanceof TimeoutError) return this.#failOpenOn("TimeoutError", err, undefined);
      if (err instanceof NetworkError) return this.#failOpenOn("NetworkError", err, undefined);
      // Only an injected transport throws anything else.
      this.#log.error("signalgate-oss: the check transport threw an unexpected error", {
        server: this.#origin,
        error: err instanceof Error ? err.name : typeof err,
      });
      return this.#failOpenOn(
        "NetworkError",
        new NetworkError("the injected transport threw an unexpected error", { cause: err }),
        undefined,
      );
    }

    const answerId = header(resp, "X-Request-Id");
    const status = resp.statusCode;
    if (status >= 500) return this.#failOpenOn("ServerError", serverError(resp), answerId);
    // A 3xx (never followed) or a 4xx.
    if (status >= 300) throw serverError(resp);
    if (resp.bodyError) {
      const type = resp.bodyError instanceof TimeoutError ? "TimeoutError" : "NetworkError";
      return this.#failOpenOn(type, resp.bodyError, answerId);
    }
    const result = parseVerdict(resp);
    if (!result) {
      return this.#failOpenOn(
        "MalformedResponse",
        new ServerError({
          statusCode: status,
          code: "MALFORMED_RESPONSE",
          serverMessage: "the answer has no string action and check_id, or is longer than 64 KiB",
          requestId: answerId,
        }),
        answerId,
      );
    }
    const code = result.envelopeError;
    if (code !== undefined && this.#envelopeWarned.first(code)) {
      this.#log.warn(
        "signalgate-oss: check answered with an envelope_error; the verdict is the tenant's " +
          "invalid_envelope_action or a stricter one from a rule on request fields (warned once per code)",
        { server: this.#origin, envelope_error: code, request_id: answerId },
      );
    }
    if (!isKnownAction(result.action) && this.#actionWarned.first(result.action)) {
      this.#log.warn(
        "signalgate-oss: check answered with an unknown action; it is passed through and does not block " +
          "(warned once per action)",
        { server: this.#origin, action: result.action, request_id: answerId },
      );
    }
    return result;
  }

  /**
   * Warn the first time encodeEvent replaced an envelope; the line never
   * carries any part of the envelope.
   */
  #warnReplaced(replaced: boolean): void {
    if (!replaced || this.#replaceWarned) return;
    this.#replaceWarned = true;
    this.#log.warn(
      "signalgate-oss: an envelope longer than the server accepts was replaced by a fixed oversized one, " +
        "which the server answers as an invalid envelope (warned once)",
      { server: this.#origin, max_bytes: MAX_ENVELOPE_BYTES },
    );
  }

  /**
   * With fail-open off, throw `err`; otherwise count a failed-open check and
   * make up the allow (keeping the answer's request id).
   */
  #failOpenOn(type: string, err: Error, answerId: string | undefined): CheckResult {
    if (!this.#failOpen) throw err;
    this.#metrics.inc("check_failed_open_total");
    this.#log.debug("signalgate-oss: check failed open", {
      server: this.#origin,
      error_type: type,
      error: err.message,
    });
    return new CheckResult({ action: ACTION_ALLOW, requestId: answerId, failedOpen: true });
  }

  /**
   * Fire-and-forget telemetry: call it after the action completes. It encodes
   * the event on the caller's tick, enqueues it and returns at once; it never
   * blocks and never throws. A drop is counted in `metrics()` as
   * `log_dropped_total{reason}` (`queue_full`, `closed`, `retry_exhausted`,
   * `rejected`, `invalid_event`); a refused or unencodable event is also
   * logged at WARN.
   */
  log(event: Event): void {
    try {
      if (this.#closing) {
        this.#worker.drop("closed");
        return;
      }
      let encoded: { body: string; envelopeReplaced: boolean };
      try {
        encoded = encodeEvent(event, new Date());
      } catch (err) {
        this.#metrics.inc("log_dropped_total", { reason: "invalid_event" });
        this.#log.warn("signalgate-oss: log dropped: the event cannot be sent", {
          server: this.#origin,
          error: err instanceof Error ? err.message : typeof err,
        });
        return;
      }
      this.#warnReplaced(encoded.envelopeReplaced);
      this.#worker.enqueue(encoded.body);
    } catch {
      // log() never throws; every drop above is counted where it happens.
    }
  }

  /**
   * Shut the client down: `log()` stops accepting events, the queued ones are
   * delivered (retries included) until the queue is empty or `timeoutS`
   * seconds have passed, and then the attempt or backoff in flight is
   * interrupted and every event left is counted as
   * `log_dropped_total{reason="closed"}`. It resolves within the timeout plus
   * about 100 ms and leaves no timer of its own running. A missing or
   * non-positive timeout means five times `logTimeoutMs`. Idempotent: a
   * second call resolves with the first. After `close()`, `check()` rejects
   * with a `ConfigError`.
   */
  close(timeoutS?: number): Promise<void> {
    if (this.#closing) return this.#closing;
    let deadlineMs = 5 * this.#logTimeoutMs;
    if (typeof timeoutS === "number" && Number.isFinite(timeoutS) && timeoutS > 0) {
      deadlineMs = timeoutS * 1000;
    }
    deadlineMs = Math.min(deadlineMs, MAX_TIMER_MS);
    this.#closing = (async () => {
      await this.#worker.stop(deadlineMs);
      if (this.#ownsTransport) await this.#transport.close();
    })();
    return this.#closing;
  }

  /** The client's counters, read through `get()`, `snapshot()` or `snapshotFlat()`. */
  metrics(): Metrics {
    return this.#metrics;
  }
}
