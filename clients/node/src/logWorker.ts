/**
 * The log delivery worker: one drain loop over a bounded in-memory queue,
 * with the retry ladder. Node has one event loop, so "one background worker"
 * is one drain loop running at a time: `#ensureDraining` never starts a
 * second one while one is in flight.
 *
 * Every accepted event ends exactly once by the time `stop()` has returned:
 * it is sent, or it is dropped and counted in
 * `log_dropped_total{reason=retry_exhausted|rejected|closed}`.
 */

import { randomUUID } from "node:crypto";

import { CLOSE_GRACE_MS, MAX_BACKOFF_MS } from "./constants.js";
import { NetworkError, TimeoutError } from "./errors.js";
import type { SafeLog } from "./logger.js";
import type { Metrics } from "./metrics.js";
import type { HttpResponse, Transport } from "./types.js";
import { header, serverError } from "./wire.js";

export interface LogWorkerOptions {
  readonly transport: Transport;
  readonly logUrl: string;
  readonly origin: string;
  readonly metrics: Metrics;
  readonly capacity: number;
  readonly maxRetries: number;
  readonly retryBaseMs: number;
  readonly logTimeoutMs: number;
  readonly log: SafeLog;
}

/** `base × 2^attempt`, capped at MAX_BACKOFF_MS. */
export function backoffMs(base: number, attempt: number): number {
  let d = base;
  for (let i = 0; i < attempt && d < MAX_BACKOFF_MS; i += 1) d *= 2;
  return Math.min(d, MAX_BACKOFF_MS);
}

/** Resolves true once `p` settles, false when `ms` passed first; the timer is cleared either way. */
function settledWithin(p: Promise<unknown>, ms: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    const done = (): void => {
      clearTimeout(timer);
      resolve(true);
    };
    p.then(done, done);
  });
}

export class LogWorker {
  readonly #o: LogWorkerOptions;
  readonly #queue: string[] = [];
  // Ended by stop() at its deadline: it aborts the attempt in flight and
  // interrupts a backoff wait.
  readonly #halt = new AbortController();
  #stopped = false;
  #draining: Promise<void> | null = null;
  #queueFullWarned = false;

  constructor(options: LogWorkerOptions) {
    this.#o = options;
  }

  /** The non-blocking enqueue behind `Client.log()`: a full queue or a stopped worker drops at once. */
  enqueue(body: string): void {
    if (this.#stopped) {
      this.drop("closed");
      return;
    }
    if (this.#queue.length >= this.#o.capacity) {
      this.#o.metrics.inc("log_dropped_total", { reason: "queue_full" });
      if (!this.#queueFullWarned) {
        this.#queueFullWarned = true;
        this.#o.log.warn(
          "signalgate-oss: log dropped: the queue is full (warned once; every drop is counted in log_dropped_total)",
          { server: this.#o.origin, capacity: this.#o.capacity },
        );
      }
      return;
    }
    this.#queue.push(body);
    this.#ensureDraining();
  }

  /** Count a drop for `reason` and log it at DEBUG. */
  drop(reason: "closed" | "retry_exhausted"): void {
    this.#o.metrics.inc("log_dropped_total", { reason });
    this.#o.log.debug("signalgate-oss: log dropped", { server: this.#o.origin, reason });
  }

  #ensureDraining(): void {
    if (this.#draining) return;
    // The drain starts after the caller's code has run, so log() never pays
    // for the first request.
    this.#draining = Promise.resolve().then(() => this.#drain());
  }

  async #drain(): Promise<void> {
    try {
      for (;;) {
        const body = this.#queue.shift();
        if (body === undefined) return;
        if (this.#halt.signal.aborted) {
          this.drop("closed");
          continue;
        }
        try {
          await this.#deliver(body);
        } catch (err) {
          // One failing event never ends the drain loop.
          this.#o.metrics.inc("log_dropped_total", { reason: "retry_exhausted" });
          this.#o.log.error("signalgate-oss: log delivery failed unexpectedly", {
            server: this.#o.origin,
            error: err instanceof Error ? err.name : typeof err,
          });
        }
      }
    } finally {
      // Cleared at the very return, in the same tick as the last empty
      // shift(), so an event enqueued after it always starts a new drain.
      this.#draining = null;
    }
  }

  /**
   * The attempts for one event: up to maxRetries + 1, each with a fresh
   * X-Request-Id and its own deadline, with an exponential backoff between
   * them. Only network errors and 5xx answers are retried; a 3xx or 4xx is
   * dropped at once as `rejected`, with a WARN.
   */
  async #deliver(body: string): Promise<void> {
    const o = this.#o;
    for (let attempt = 0; ; attempt += 1) {
      const requestId = randomUUID();
      let resp: HttpResponse | undefined;
      try {
        resp = await o.transport.post(o.logUrl, body, {
          requestId,
          timeoutMs: o.logTimeoutMs,
          signal: this.#halt.signal,
        });
      } catch (err) {
        if (this.#halt.signal.aborted) {
          this.drop("closed");
          return;
        }
        if (!(err instanceof TimeoutError) && !(err instanceof NetworkError)) {
          // Only an injected transport throws anything else: the event is
          // not retried, and the worker lives on.
          o.metrics.inc("log_dropped_total", { reason: "retry_exhausted" });
          o.log.error("signalgate-oss: the log transport threw an unexpected error", {
            server: o.origin,
            error: err instanceof Error ? err.name : typeof err,
          });
          return;
        }
      }
      if (resp !== undefined) {
        const status = resp.statusCode;
        if (status >= 200 && status < 300) return;
        if (status < 500) {
          o.metrics.inc("log_dropped_total", { reason: "rejected" });
          const se = serverError(resp);
          o.log.warn("signalgate-oss: log dropped: the server refused it", {
            server: o.origin,
            status,
            code: se.code,
            error: se.message,
            request_id: se.requestId ?? header(resp, "X-Request-Id"),
          });
          return;
        }
      }
      if (attempt >= o.maxRetries) {
        this.drop("retry_exhausted");
        return;
      }
      o.log.debug("signalgate-oss: log attempt failed; retrying", {
        server: o.origin,
        attempt: attempt + 1,
        request_id: requestId,
      });
      if (!(await this.#wait(backoffMs(o.retryBaseMs, attempt)))) {
        this.drop("closed");
        return;
      }
    }
  }

  /** Wait `ms`; resolves false (and clears the timer) as soon as the worker is halted. */
  #wait(ms: number): Promise<boolean> {
    const signal = this.#halt.signal;
    if (signal.aborted) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      const onHalt = (): void => {
        clearTimeout(timer);
        resolve(false);
      };
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", onHalt);
        resolve(true);
      }, ms);
      signal.addEventListener("abort", onHalt, { once: true });
    });
  }

  /**
   * The idempotent shutdown behind `Client.close()`: no new event is
   * accepted; the worker keeps delivering (retries and backoff included)
   * until the queue is empty or `deadlineMs` has passed; then the attempt or
   * backoff in flight is interrupted and every event left is counted as
   * `closed`. It returns within the deadline plus CLOSE_GRACE_MS and leaves no
   * timer running.
   */
  async stop(deadlineMs: number): Promise<void> {
    if (this.#stopped) return;
    this.#stopped = true;
    const draining = this.#draining;
    if (draining && !(await settledWithin(draining, deadlineMs))) {
      this.#halt.abort();
      const left = this.#queue.splice(0).length;
      for (let i = 0; i < left; i += 1) this.drop("closed");
      await settledWithin(draining, CLOSE_GRACE_MS);
    }
    this.#halt.abort();
  }
}
