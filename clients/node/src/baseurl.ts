/**
 * The `baseUrl` rule: the only two URLs a client calls, derived from the base
 * URL passed to the constructor, plus the server's origin, the only form of
 * the URL that log lines and error messages carry.
 */

import { API_VERSION } from "./constants.js";
import { ConfigError } from "./errors.js";

export interface Endpoints {
  readonly checkUrl: string;
  readonly logUrl: string;
  /** `scheme://host:port`, the scheme's default port filled in. */
  readonly origin: string;
}

const NOT_PRINTED = "the URL is not printed, since it may hold a password";

/**
 * Validate `baseUrl` and derive `<baseUrl>/v1/check` and `<baseUrl>/v1/log`.
 *
 * `baseUrl` must be an absolute http or https URL with a host and without
 * user info, a query or a fragment. A path prefix is kept (a server behind a
 * reverse proxy at a sub-path); trailing slashes are stripped.
 *
 * No error message repeats the URL or any part of it, the scheme included, so
 * a password written into it is never printed:
 * - A URL that holds an "@" anywhere is refused before it is parsed. Either it
 *   carries user info, or a password's unescaped "/", "?" or "#" ended the
 *   authority early: `http://admin:2024/secret@localhost:8080` parses as host
 *   `admin`, port `2024` (the head of the password) and a path, with no user
 *   info, so a check of the parsed URL alone would accept it, log
 *   `http://admin:2024` and send the API key there. An "@" of a path is
 *   written %40.
 * - A space, a control character or a backslash is refused: the URL parser
 *   drops a tab or a newline anywhere and reads a backslash as a slash, so the
 *   host it finds is not the one written.
 * - The text must start with `http://` or `https://`: the parser reads
 *   `localhost:8080` and `user:secret@host` as an opaque URL whose scheme is
 *   the host or the user name (which may be a token), and `http:host` as
 *   `http://host/`.
 * - The parser's own error is never passed on.
 */
export function parseBaseUrl(baseUrl: unknown): Endpoints {
  if (typeof baseUrl !== "string" || baseUrl.trim() === "") {
    throw new ConfigError("baseUrl must be a non-empty string");
  }
  const raw = baseUrl.trim();
  if (raw.includes("@")) {
    throw new ConfigError(
      'baseUrl holds an "@", the mark of user info (user:password@), which is not allowed: ' +
        'the apiKey option is the only credential. Write an "@" of a path as %40. ' +
        `The URL is not printed, since it may hold a password.`,
    );
  }
  if (/[\u0000- \u007f\\]/.test(raw)) {
    throw new ConfigError(
      `baseUrl holds a space, a control character or a backslash, which is not allowed; ${NOT_PRINTED}`,
    );
  }
  if (!/^https?:\/\//i.test(raw)) {
    throw new ConfigError(
      "baseUrl must be an absolute http or https URL: http://<host>[:<port>] or " +
        "https://<host>[:<port>], with an optional path",
    );
  }
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ConfigError(`baseUrl is not a valid URL; ${NOT_PRINTED}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    // Unreachable after the prefix check; kept as a second guard.
    throw new ConfigError("baseUrl must be an absolute http or https URL");
  }
  if (u.username !== "" || u.password !== "") {
    // Unreachable after the "@" refusal; kept as a second guard.
    throw new ConfigError(
      "baseUrl must not carry user info (user:password@); the apiKey option is the only credential",
    );
  }
  if (u.hostname === "") {
    throw new ConfigError("baseUrl must include a host");
  }
  if (u.search !== "" || u.hash !== "" || raw.includes("?") || raw.includes("#")) {
    throw new ConfigError("baseUrl must not carry a query or fragment");
  }
  const base = raw.replace(/\/+$/, "");
  return {
    checkUrl: `${base}/${API_VERSION}/check`,
    logUrl: `${base}/${API_VERSION}/log`,
    origin: originOf(u),
  };
}

/** `scheme://host:port` of a parsed URL: no user info, path, query or fragment. */
export function originOf(u: URL): string {
  const port = u.port !== "" ? u.port : u.protocol === "https:" ? "443" : "80";
  // `hostname` keeps the brackets of an IPv6 literal.
  return `${u.protocol}//${u.hostname}:${port}`;
}

/** `originOf` for a URL string; a string that does not parse gives a placeholder. */
export function originOfString(raw: string): string {
  try {
    const u = new URL(raw);
    return u.hostname === "" ? "the server" : originOf(u);
  } catch {
    return "the server";
  }
}
