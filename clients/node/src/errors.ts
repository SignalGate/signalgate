/**
 * The client's errors, under one root class:
 *
 *   SignalGateError
 *   ├── ConfigError
 *   ├── TimeoutError
 *   ├── NetworkError
 *   └── ServerError
 */

export class SignalGateError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "SignalGateError";
    // Keep the prototype chain across down-level transpilation so that
    // `instanceof` works for every subtype.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * An invalid constructor option, an event that cannot be sent (a missing
 * `userId`, `ip` or `method`, a value that is not JSON) or a `check()` on a
 * closed client. Its message never repeats the base URL, the API key or an
 * event value.
 */
export class ConfigError extends SignalGateError {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

/** A request exceeded its deadline (thrown only with `failOpen: false`). */
export class TimeoutError extends SignalGateError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TimeoutError";
  }
}

/**
 * No answer arrived: a DNS, connection, TLS or I/O failure, or an attempt
 * cancelled by `close()` (thrown only with `failOpen: false`).
 */
export class NetworkError extends SignalGateError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "NetworkError";
  }
}

/** One entry of a server error's details, e.g. `{ field: "ip", issue: "invalid" }`. */
export interface Detail {
  readonly field: string;
  readonly issue: string;
  readonly message?: string;
}

export interface ServerErrorInit {
  readonly statusCode: number;
  readonly code?: string;
  /** The server's message, verbatim. */
  readonly serverMessage?: string;
  readonly requestId?: string;
  readonly details?: readonly Detail[];
  readonly hint?: string;
}

/**
 * An answer that refuses the request: a 3xx (a redirect is never followed), a
 * 4xx and, with `failOpen: false`, a 5xx or a malformed 2xx. A 4xx is a bug in
 * the integration (a bad API key, a base URL that is not this server, a bad
 * event); a bad envelope never gives one (it is a 200 verdict with an
 * `envelopeError`).
 *
 * `message` renders `[<status>] <code>: <server message>; <hint>`, leaving
 * out the parts the answer did not carry.
 */
export class ServerError extends SignalGateError {
  /** The HTTP status of the answer. */
  readonly statusCode: number;
  /**
   * The error code of the answer's body (e.g. `UNAUTHORIZED`),
   * `REDIRECT_REFUSED` for a 3xx, `MALFORMED_RESPONSE` for a malformed 2xx,
   * and `""` when the answer carries no SignalGate error (another kind of
   * server, or a body over 64 KiB).
   */
  readonly code: string;
  /** The server's message, verbatim (`""` when none). */
  readonly serverMessage: string;
  /** The error body's `request_id`, else the answer's `X-Request-Id` header. */
  readonly requestId: string | undefined;
  /** The body's `error.details` (empty when it has none). */
  readonly details: readonly Detail[];
  /** `BASE_URL_HINT` for a 401, a 404 or a refused redirect; `message` ends with it. */
  readonly hint: string | undefined;

  constructor(init: ServerErrorInit) {
    super(renderServerError(init));
    this.name = "ServerError";
    this.statusCode = init.statusCode;
    this.code = init.code ?? "";
    this.serverMessage = init.serverMessage ?? "";
    this.requestId = init.requestId === "" ? undefined : init.requestId;
    this.details = Object.freeze([...(init.details ?? [])]);
    this.hint = init.hint === "" ? undefined : init.hint;
  }
}

function renderServerError(init: ServerErrorInit): string {
  const code = init.code ?? "";
  const message = init.serverMessage ?? "";
  let s = `[${init.statusCode}]`;
  if (code !== "") s += ` ${code}`;
  if (message !== "" && code !== "") s += `: ${message}`;
  else if (message !== "") s += ` ${message}`;
  else if (code === "") s += " the answer carries no SignalGate Open Source error";
  if (init.hint) s += `; ${init.hint}`;
  return s;
}
