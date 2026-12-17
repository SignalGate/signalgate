/**
 * Logging. The client writes, through the `logger` option (default: a
 * `ConsoleLogger` with debug off, which writes to standard error):
 * - INFO once, from the constructor: the server it calls (`scheme://host:port` only);
 * - WARN once per distinct `envelope_error` code and once per distinct unknown
 *   action a check answer carries;
 * - WARN for every log event the server refuses (a 3xx or 4xx) and every
 *   event `log()` cannot encode, once for the first queue-full drop and once
 *   for the first envelope replaced for its length;
 * - DEBUG for what an outage causes (a failed-open check, a retried or
 *   exhausted log, a drop at close); the counters of `metrics()` count each
 *   failed-open check and each drop;
 * - ERROR only for an injected transport that throws something other than a
 *   `TimeoutError` or `NetworkError`, or that answers a log request with a
 *   value delivery cannot read (such as `null`).
 *
 * No line carries the API key, a request body, an event value or a URL other
 * than the server's `scheme://host:port`. A logger that throws never reaches
 * the caller.
 */

import { MAX_DISTINCT } from "./constants.js";
import type { LogFields, Logger } from "./types.js";

type Level = "debug" | "info" | "warn" | "error";

/** The console methods `ConsoleLogger` writes to. */
export type ConsoleLike = Pick<Console, Level>;

export interface ConsoleLoggerOptions {
  /** Write DEBUG lines too (default false). */
  readonly debug?: boolean;
  /**
   * The console to write to, through its method of each line's level
   * (default: none, every line goes to the process's standard error).
   */
  readonly console?: ConsoleLike;
}

/** The level word that starts a line written to standard error. */
const LEVEL_WORD: Readonly<Record<Level, string>> = { debug: "DEBUG", info: "INFO", warn: "WARN", error: "ERROR" };

/**
 * The default logger: one line per call, `<msg> key=value …`, and DEBUG
 * only with `{ debug: true }`. Without a `console` every level goes to the
 * process's standard error as `<LEVEL> <msg> key=value …`, as Go's
 * `slog.Default()` and Python's `logging` write theirs, so the client's lines
 * never reach the standard output a program may use for its data (and no
 * console method a crash reporter may watch, such as `console.error`, is
 * called). With a `console` each line goes to that console's method of its
 * level.
 */
export class ConsoleLogger implements Logger {
  readonly #debug: boolean;
  readonly #console: ConsoleLike | undefined;

  constructor(options: ConsoleLoggerOptions = {}) {
    this.#debug = options.debug === true;
    this.#console = options.console;
  }

  debug(msg: string, fields?: LogFields): void {
    if (this.#debug) this.#write("debug", msg, fields);
  }
  info(msg: string, fields?: LogFields): void {
    this.#write("info", msg, fields);
  }
  warn(msg: string, fields?: LogFields): void {
    this.#write("warn", msg, fields);
  }
  error(msg: string, fields?: LogFields): void {
    this.#write("error", msg, fields);
  }

  #write(level: Level, msg: string, fields?: LogFields): void {
    const line = formatLine(msg, fields);
    if (this.#console) {
      this.#console[level](line);
      return;
    }
    // The stream is read at each line, so a later replacement of it (or of
    // its write method) is followed.
    process.stderr.write(`${LEVEL_WORD[level]} ${line}\n`);
  }
}

/** A logger that discards everything. */
export class NoopLogger implements Logger {
  debug(_msg: string, _fields?: LogFields): void {}
  info(_msg: string, _fields?: LogFields): void {}
  warn(_msg: string, _fields?: LogFields): void {}
  error(_msg: string, _fields?: LogFields): void {}
}

/** `msg key=value key="value with spaces"`. */
export function formatLine(msg: string, fields?: LogFields): string {
  if (!fields) return msg;
  let line = msg;
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    const text = typeof v === "string" ? v : JSON.stringify(v) ?? String(v);
    line += ` ${k}=${/^[^\s"=]+$/.test(text) ? text : JSON.stringify(text)}`;
  }
  return line;
}

/** Calls the logger, never letting it throw into the client. */
export class SafeLog {
  readonly #logger: Logger;

  constructor(logger: Logger) {
    this.#logger = logger;
  }

  debug(msg: string, fields?: LogFields): void {
    this.#call("debug", msg, fields);
  }
  info(msg: string, fields?: LogFields): void {
    this.#call("info", msg, fields);
  }
  warn(msg: string, fields?: LogFields): void {
    this.#call("warn", msg, fields);
  }
  error(msg: string, fields?: LogFields): void {
    this.#call("error", msg, fields);
  }

  #call(level: Level, msg: string, fields?: LogFields): void {
    try {
      this.#logger[level](msg, fields);
    } catch {
      // A failing logger must never reach the caller or the log worker.
    }
  }
}

/** Remembers up to MAX_DISTINCT values, for the once-only warnings. */
export class OnceSet {
  readonly #seen = new Set<string>();

  /** Whether `v` is new (and remembers it); a value past the bound is never new. */
  first(v: string): boolean {
    if (this.#seen.has(v) || this.#seen.size >= MAX_DISTINCT) return false;
    this.#seen.add(v);
    return true;
  }
}
