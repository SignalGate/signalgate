/**
 * The data plane's wire: the request body and the two kinds of answer.
 */

import { BASE_URL_HINT, MAX_ENVELOPE_BYTES, OVERSIZED_ENVELOPE } from "./constants.js";
import { ConfigError, ServerError } from "./errors.js";
import type { Detail } from "./errors.js";
import { CheckResult } from "./result.js";
import type { HttpResponse } from "./types.js";

/** A lone surrogate: text that is not valid Unicode and has no UTF-8 form. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function typeName(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "an array";
  if (typeof v === "object") {
    const ctor = (v as { constructor?: { name?: unknown } }).constructor;
    return typeof ctor?.name === "string" && ctor.name !== "" ? `a ${ctor.name}` : "an object";
  }
  return typeof v;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function requireText(name: string, value: unknown): string {
  if (typeof value !== "string") {
    if (value === undefined || value === null) throw new ConfigError(`event.${name} is required`);
    throw new ConfigError(`event.${name} must be a string, got ${typeName(value)}`);
  }
  if (value === "") throw new ConfigError(`event.${name} is required`);
  if (LONE_SURROGATE.test(value)) {
    throw new ConfigError(`event.${name} is not valid Unicode text (it holds a lone surrogate)`);
  }
  return value;
}

/** UTC RFC 3339 with exactly three fractional digits and Z, for years 1 to 9999. */
function formatDate(d: Date): string {
  const t = d.getTime();
  if (Number.isNaN(t)) throw new ConfigError("event.timestamp is an invalid Date");
  const y = d.getUTCFullYear();
  if (y < 1 || y > 9999) throw new ConfigError("event.timestamp is outside the years 1 to 9999 in UTC");
  return d.toISOString();
}

function timestampOf(value: unknown, now: Date): string {
  if (value === undefined || value === null) return formatDate(now);
  if (value instanceof Date) return formatDate(value);
  if (typeof value === "string") {
    if (value === "") throw new ConfigError("event.timestamp is empty; leave it out (or null) for now");
    if (LONE_SURROGATE.test(value)) {
      throw new ConfigError("event.timestamp is not valid Unicode text (it holds a lone surrogate)");
    }
    return value;
  }
  throw new ConfigError(
    `event.timestamp must be a Date, an RFC 3339 string, null or absent, got ${typeName(value)}`,
  );
}

/**
 * The JSON text of a `custom` value. Strings, finite numbers, bigints (as
 * their digits), booleans, null, arrays and plain objects are encoded; a value
 * with `toJSON()` is encoded as its result (a `Date` becomes its ISO string),
 * as `JSON.stringify` does; an object member whose value is `undefined` is
 * left out. Anything else throws a ConfigError that names the kind of value,
 * never the value.
 */
function encodeValue(value: unknown, key: string, stack: unknown[], depth: number): string {
  let v = value;
  if (typeof v === "object" && v !== null && typeof (v as { toJSON?: unknown }).toJSON === "function") {
    v = (v as { toJSON(key: string): unknown }).toJSON(key);
  }
  switch (typeof v) {
    case "string":
      if (LONE_SURROGATE.test(v)) {
        throw new ConfigError("event.custom holds text that is not valid Unicode (a lone surrogate)");
      }
      return JSON.stringify(v);
    case "number":
      if (!Number.isFinite(v)) {
        throw new ConfigError("event.custom holds a number that is not finite (NaN or Infinity is not JSON)");
      }
      return JSON.stringify(v);
    case "bigint":
      return v.toString();
    case "boolean":
      return v ? "true" : "false";
    case "undefined":
      throw new ConfigError("event.custom holds undefined (in an array, or from toJSON()), which JSON cannot hold");
    case "function":
    case "symbol":
      throw new ConfigError(`event.custom holds a ${typeof v}, which JSON cannot hold`);
    default:
      break;
  }
  if (v === null) return "null";
  if (depth > 1000) throw new ConfigError("event.custom is nested too deeply to be sent as JSON");
  if (stack.includes(v)) throw new ConfigError("event.custom holds a cycle, which JSON cannot hold");
  stack.push(v);
  try {
    if (Array.isArray(v)) {
      const parts: string[] = [];
      for (let i = 0; i < v.length; i += 1) {
        parts.push(encodeValue(v[i], String(i), stack, depth + 1));
      }
      return `[${parts.join(",")}]`;
    }
    if (!isPlainObject(v)) {
      throw new ConfigError(
        `event.custom holds ${typeName(v)}, which JSON cannot hold (custom takes plain objects, arrays, ` +
          "strings, finite numbers, bigints, booleans and null)",
      );
    }
    const parts: string[] = [];
    for (const k of Object.keys(v)) {
      const member = v[k];
      if (member === undefined) continue;
      if (LONE_SURROGATE.test(k)) {
        throw new ConfigError("event.custom holds a key that is not valid Unicode (a lone surrogate)");
      }
      parts.push(`${JSON.stringify(k)}:${encodeValue(member, k, stack, depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  } finally {
    stack.pop();
  }
}

/** An encoded event: the body every attempt sends, and whether its envelope was replaced. */
export interface Encoded {
  readonly body: string;
  /** The envelope was longer than MAX_ENVELOPE_BYTES as encoded: the body carries OVERSIZED_ENVELOPE. */
  readonly envelopeReplaced: boolean;
}

/**
 * The JSON text of an envelope in the body: `JSON.stringify` of it, or of
 * OVERSIZED_ENVELOPE when the string's content as written (escapes included,
 * quotes excluded, in UTF-8 bytes) is longer than MAX_ENVELOPE_BYTES. The
 * encoded form is measured because the body, which the server caps at
 * 64 KiB, carries it encoded (a NUL is written \u0000, six bytes); the
 * decoded string the server's own bound counts is never longer.
 */
function envelopeText(envelope: string): { text: string; replaced: boolean } {
  const text = JSON.stringify(envelope);
  if (Buffer.byteLength(text, "utf8") - 2 > MAX_ENVELOPE_BYTES) {
    return { text: JSON.stringify(OVERSIZED_ENVELOPE), replaced: true };
  }
  return { text, replaced: false };
}

/**
 * Validate `event` and encode it once, on the caller's tick, into the JSON
 * text every attempt sends. A missing timestamp is `now`. An envelope longer
 * than the server accepts is replaced by OVERSIZED_ENVELOPE. `custom` is read
 * only here, so a later change to it cannot reach the log worker. Any failure,
 * an event that cannot be read included (a revoked Proxy, a getter that
 * throws), is a ConfigError whose message names the member and the kind of
 * value, never the value itself.
 */
export function encodeEvent(event: unknown, now: Date): Encoded {
  try {
    if (typeof event !== "object" || event === null || Array.isArray(event)) {
      throw new ConfigError(`the event must be an object, got ${typeName(event)}`);
    }
    const ev = event as Record<string, unknown>;
    let body =
      `{"user_id":${JSON.stringify(requireText("userId", ev.userId))}` +
      `,"ip":${JSON.stringify(requireText("ip", ev.ip))}` +
      `,"method":${JSON.stringify(requireText("method", ev.method))}` +
      `,"timestamp":${JSON.stringify(timestampOf(ev.timestamp, now))}`;
    let envelopeReplaced = false;
    const envelope = ev.envelope;
    if (envelope !== undefined && envelope !== null) {
      if (typeof envelope !== "string") {
        throw new ConfigError(`event.envelope must be a string, null or absent, got ${typeName(envelope)}`);
      }
      if (LONE_SURROGATE.test(envelope)) {
        throw new ConfigError("event.envelope is not valid Unicode text (it holds a lone surrogate)");
      }
      if (envelope !== "") {
        const e = envelopeText(envelope);
        body += `,"envelope":${e.text}`;
        envelopeReplaced = e.replaced;
      }
    }
    const custom = ev.custom;
    if (custom !== undefined && custom !== null) {
      if (!isPlainObject(custom)) {
        throw new ConfigError(`event.custom must be a plain object, null or absent, got ${typeName(custom)}`);
      }
      body += `,"custom":${encodeValue(custom, "custom", [], 0)}`;
    }
    return { body: `${body}}`, envelopeReplaced };
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    if (err instanceof RangeError) {
      throw new ConfigError("event.custom is nested too deeply to be sent as JSON");
    }
    // Raised by the caller's own value (a getter, a toJSON or a proxy that throws).
    const name = err instanceof Error ? err.name : typeof err;
    throw new ConfigError(`the event cannot be read: reading it raised ${name}`);
  }
}

/** The answer's header `name`; undefined when absent or empty. */
export function header(resp: HttpResponse, name: string): string | undefined {
  try {
    const v = resp.headers.get(name);
    return typeof v === "string" && v !== "" ? v : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Exactly one JSON value in strict UTF-8: a byte-order mark, invalid UTF-8,
 * NaN, Infinity and data after the value are refused (undefined).
 */
function strictJSON(body: Uint8Array): unknown {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Read a 2xx check answer: `{"data": {"check_id", "action",
 * "processing_time_us"?, "envelope_error"?}}` with unknown members ignored.
 * Undefined (malformed) when it is not one JSON object, has no `data` object,
 * lacks a string `action` or `check_id`, or was longer than the cap.
 */
export function parseVerdict(resp: HttpResponse): CheckResult | undefined {
  if (resp.truncated || resp.bodyError) return undefined;
  const top = strictJSON(resp.body);
  if (!isPlainObject(top)) return undefined;
  const data = top.data;
  if (!isPlainObject(data)) return undefined;
  const { action, check_id: checkId, processing_time_us: ptu, envelope_error: env } = data;
  if (typeof action !== "string" || typeof checkId !== "string") return undefined;
  return new CheckResult({
    checkId,
    action,
    // CheckResult reads an empty envelope_error as absent (no warning).
    envelopeError: typeof env === "string" ? env : undefined,
    processingTimeUs: typeof ptu === "number" && Number.isSafeInteger(ptu) ? ptu : undefined,
    requestId: header(resp, "X-Request-Id"),
    failedOpen: false,
  });
}

/** A text member of an error body: absent or null is "", any other non-string is a mismatch. */
function textMember(v: unknown): string | undefined {
  if (v === undefined || v === null) return "";
  return typeof v === "string" ? v : undefined;
}

interface ErrorBody {
  code: string;
  message: string;
  requestId: string;
  details: Detail[];
}

/**
 * The `error` of a SignalGate error answer, with typed members; undefined
 * when the body is not such an answer (or any member has the wrong type).
 */
function errorBody(body: Uint8Array): ErrorBody | undefined {
  const top = strictJSON(body);
  if (!isPlainObject(top) || !isPlainObject(top.error)) return undefined;
  const err = top.error;
  const code = textMember(err.code);
  const message = textMember(err.message);
  const requestId = textMember(err.request_id);
  if (code === undefined || message === undefined || requestId === undefined) return undefined;
  const details: Detail[] = [];
  if (err.details !== undefined && err.details !== null) {
    if (!Array.isArray(err.details)) return undefined;
    for (const d of err.details as unknown[]) {
      if (d === null) {
        details.push({ field: "", issue: "" });
        continue;
      }
      if (!isPlainObject(d)) return undefined;
      const field = textMember(d.field);
      const issue = textMember(d.issue);
      const m = d.message;
      if (field === undefined || issue === undefined || (m !== undefined && m !== null && typeof m !== "string")) {
        return undefined;
      }
      details.push(typeof m === "string" ? { field, issue, message: m } : { field, issue });
    }
  }
  return { code, message, requestId, details };
}

/**
 * The ServerError of a non-2xx answer. A 3xx is `REDIRECT_REFUSED`. A body
 * that is not a SignalGate error (another kind of server, an unreadable body
 * or one over the cap) gives an empty code. A 401, a 404 and a 3xx carry the
 * base_url hint.
 */
export function serverError(resp: HttpResponse): ServerError {
  const status = resp.statusCode;
  const redirect = status >= 300 && status < 400;
  let code = "";
  let serverMessage = "";
  let requestId = header(resp, "X-Request-Id");
  let details: Detail[] = [];
  if (redirect) {
    code = "REDIRECT_REFUSED";
    serverMessage =
      `the server answered ${status}, a redirect, which this client never follows ` +
      "(the API key is not sent to another URL)";
  } else if (!resp.bodyError && !resp.truncated) {
    const parsed = errorBody(resp.body);
    if (parsed) {
      code = parsed.code;
      serverMessage = parsed.message;
      details = parsed.details;
      if (parsed.requestId !== "") requestId = parsed.requestId;
    }
  }
  const hint = status === 401 || status === 404 || redirect ? BASE_URL_HINT : undefined;
  return new ServerError({ statusCode: status, code, serverMessage, requestId, details, hint });
}
