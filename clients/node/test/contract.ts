/**
 * The shared contract fixtures of testdata/contract, read in place.
 *
 * The repository root is found from this file's `import.meta.url` by walking
 * up to the go.mod that declares the repository's module. A missing
 * directory or file fails the test file; nothing is skipped. Every loader is
 * strict: an unknown member, a missing one or data after the value fails.
 * Bodies are compared as `JSON.parse` reads them, so a number is compared as
 * the same double.
 */

import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { CheckResult, ServerError } from "../src/index.js";
import type { Event, Metrics } from "../src/index.js";

export const ROOT_MODULE = "github.com/SignalGate/signalgate";

export const CLIENT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
export const UUIDV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const REQUEST_ID = /^[A-Za-z0-9._-]{1,64}$/;
export const DROP_REASONS = ["queue_full", "closed", "retry_exhausted", "rejected", "invalid_event"] as const;

type Obj = Record<string, unknown>;

/** The repository root: the nearest directory above this file whose go.mod declares ROOT_MODULE. */
export function repoRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const gomod = path.join(dir, "go.mod");
    let text: string | undefined;
    try {
      text = readFileSync(gomod, "utf8");
    } catch {
      text = undefined;
    }
    const m = text?.match(/^module\s+(\S+)/m);
    if (m && m[1].replace(/"/g, "") === ROOT_MODULE) return dir;
    const up = path.dirname(dir);
    if (up === dir) {
      throw new Error(`no go.mod declaring ${ROOT_MODULE} above ${fileURLToPath(import.meta.url)}`);
    }
    dir = up;
  }
}

export function contractDir(sub: string): string {
  const d = path.join(repoRoot(), "testdata", "contract", sub);
  let ok = false;
  try {
    ok = statSync(d).isDirectory();
  } catch {
    ok = false;
  }
  if (!ok) throw new Error(`contract fixture directory ${d} is missing`);
  return d;
}

function show(v: unknown): string {
  return JSON.stringify(v) ?? String(v);
}

function loadStrict(file: string): unknown {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (err) {
    throw new Error(`read fixture ${file}: ${String(err)}`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (err) {
    throw new Error(`${file}: ${String(err)}`);
  }
}

/** `obj` must be an object with every `required` member and none outside `required` and `optional`. */
export function members(obj: unknown, where: string, required: readonly string[], optional: readonly string[] = []): Obj {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) throw new Error(`${where}: want an object`);
  const o = obj as Obj;
  const missing = required.filter((k) => !(k in o));
  const unknown = Object.keys(o).filter((k) => !required.includes(k) && !optional.includes(k));
  if (missing.length) throw new Error(`${where}: missing members ${missing.join(", ")}`);
  if (unknown.length) throw new Error(`${where}: unknown members ${unknown.join(", ")}`);
  return o;
}

const EXPECT = ["result", "raises", "log", "reason", "attempts", "warn"];
const RESULT = ["action", "is_block", "check_id", "envelope_error", "processing_time_us", "request_id", "failed_open"];
const RAISES = ["class", "status", "code", "message_contains", "hint", "details", "request_id"];

function checkExpect(x: unknown, where: string): void {
  const e = members(x, where, [], EXPECT);
  if ("result" in e) members(e.result, `${where}.result`, [], RESULT);
  if ("raises" in e) {
    const r = members(e.raises, `${where}.raises`, ["class"], RAISES);
    ((r.details as unknown[] | undefined) ?? []).forEach((d, k) =>
      members(d, `${where}.raises.details[${k}]`, ["field", "issue"], ["message"]),
    );
  }
}

export interface Expect {
  result?: Obj;
  raises?: Obj;
  log?: string;
  reason?: string;
  attempts?: number;
  warn?: string;
}

export interface RequestCase {
  name: string;
  description: string;
  event: Obj;
  wire: Obj;
  stored_ip?: string;
  stored_envelope_error?: string;
}

export interface Requests {
  paths: { check: string; log: string };
  headers: Record<string, string>;
  forbidden_headers: string[];
  cases: RequestCase[];
}

export interface ResponseCase {
  name: string;
  route: "check" | "log";
  path?: string;
  status: number;
  headers: Record<string, string>;
  body?: unknown;
  raw_body?: string;
  body_bytes?: number;
  documented: boolean;
  expect: Expect;
}

export interface Responses {
  hint: string;
  max_answer_bytes: number;
  cases: ResponseCase[];
}

export interface Scenario {
  name: string;
  base_url: string;
  api_key: string;
  call: "check" | "log";
  calls?: number;
  event: Obj;
  expect: Expect;
  stored: Obj;
}

export interface T1 {
  setup: Obj;
  scenarios: Scenario[];
}

function header(f: Obj, file: string, contract: string, list: string): void {
  if (f.contract !== contract || f.version !== 1 || !Array.isArray(f[list]) || (f[list] as unknown[]).length === 0) {
    throw new Error(`${file}: contract ${show(f.contract)} version ${show(f.version)}`);
  }
}

export function loadRequests(): Requests {
  const file = path.join(contractDir("clients"), "requests.v1.json");
  const f = members(loadStrict(file), "requests.v1.json", [
    "contract",
    "version",
    "description",
    "directives",
    "paths",
    "headers",
    "forbidden_headers",
    "cases",
  ]);
  header(f, file, "client-request", "cases");
  members(f.paths, "paths", ["check", "log"]);
  (f.cases as unknown[]).forEach((c, k) => {
    const o = members(c, `cases[${k}]`, ["name", "description", "event", "wire"], ["stored_ip", "stored_envelope_error"]);
    members(o.event, `cases[${k}].event`, ["user_id", "ip", "method"], ["timestamp", "envelope", "custom"]);
  });
  return f as unknown as Requests;
}

export function loadResponses(): Responses {
  const file = path.join(contractDir("clients"), "responses.v1.json");
  const f = members(loadStrict(file), "responses.v1.json", [
    "contract",
    "version",
    "description",
    "directives",
    "expectations",
    "hint",
    "max_answer_bytes",
    "cases",
  ]);
  header(f, file, "client-response", "cases");
  (f.cases as unknown[]).forEach((c, k) => {
    const o = members(
      c,
      `cases[${k}]`,
      ["name", "description", "route", "status", "headers", "documented", "expect"],
      ["path", "body", "raw_body", "body_bytes"],
    );
    if ("body" in o === "raw_body" in o) throw new Error(`cases[${k}] ${String(o.name)}: exactly one of body and raw_body`);
    checkExpect(o.expect, `cases[${k}].expect`);
  });
  return f as unknown as Responses;
}

export function loadT1(): T1 {
  const file = path.join(contractDir("clients"), "t1-scenarios.v1.json");
  const f = members(loadStrict(file), "t1-scenarios.v1.json", [
    "contract",
    "version",
    "description",
    "directives",
    "expectations",
    "setup",
    "scenarios",
  ]);
  header(f, file, "client-t1", "scenarios");
  (f.scenarios as unknown[]).forEach((s, k) => {
    const o = members(
      s,
      `scenarios[${k}]`,
      ["name", "description", "base_url", "api_key", "call", "event", "expect", "stored"],
      ["calls"],
    );
    members(o.event, `scenarios[${k}].event`, ["user_id", "ip", "method"], ["timestamp", "envelope", "custom"]);
    checkExpect(o.expect, `scenarios[${k}].expect`);
  });
  return f as unknown as T1;
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

export type TimestampForm = "text" | "date";

/** The client form of a time: UTC RFC 3339 with milliseconds and Z. */
export function clientTime(d: Date): string {
  return d.toISOString();
}

/** The start of a sized string of requests.v1.json. */
export const FILL = "$fill:";

/**
 * The string a `"$fill:<length>:<prefix>:<char>"` directive stands for
 * (prefix followed by char repeated, length characters in all), or `s`
 * itself when it is no directive; a malformed one throws.
 */
export function resolveFill(s: string): string {
  if (!s.startsWith(FILL)) return s;
  const rest = s.slice(FILL.length);
  const a = rest.indexOf(":");
  const b = a < 0 ? -1 : rest.indexOf(":", a + 1);
  const n = Number(rest.slice(0, a));
  const prefix = rest.slice(a + 1, b);
  const char = rest.slice(b + 1);
  if (a < 0 || b < 0 || !/^[0-9]+$/.test(rest.slice(0, a)) || [...char].length !== 1 || n < [...prefix].length) {
    throw new Error(`${JSON.stringify(s.slice(0, 40))} is not $fill:<length>:<prefix>:<char>`);
  }
  return prefix + char.repeat(n - [...prefix].length);
}

/**
 * An Event from a fixture event (the shared member names mapped to the
 * client's camelCase ones; absent and null kept as they are). `"$now"` is
 * `now`, passed as the client-form string (form `text`) or as a Date (form
 * `date`); `resolve` maps the other strings (a `$fill:` directive).
 */
export function fixtureEvent(
  raw: Obj,
  now: Date,
  resolve: (s: string) => string = (s) => s,
  form: TimestampForm = "text",
): Event {
  const text = (name: string): unknown => {
    const v = raw[name];
    return typeof v === "string" ? resolve(v) : v;
  };
  let ts: unknown = raw.timestamp;
  if (ts === "$now") {
    ts = form === "text" ? clientTime(now) : now;
  }
  const ev: Record<string, unknown> = { userId: text("user_id"), ip: text("ip"), method: text("method") };
  if ("timestamp" in raw) ev.timestamp = ts;
  if ("envelope" in raw) ev.envelope = text("envelope");
  if ("custom" in raw) ev.custom = raw.custom;
  return ev as unknown as Event;
}

/**
 * Compare a request body with the fixture's wire: `"$now"` is `nowText`,
 * `"$client_now"` the client's own clock between `before` and `after` (within
 * 5 s), in the client form.
 */
export function checkWire(wire: Obj, body: string, nowText: string, before: Date, after: Date): string[] {
  const want = structuredClone(wire);
  let got: unknown;
  try {
    got = JSON.parse(body) as unknown;
  } catch (err) {
    return [`the body is not one JSON value: ${String(err)}: ${body}`];
  }
  if (typeof got !== "object" || got === null || Array.isArray(got)) return [`the body is not an object: ${body}`];
  const g = got as Obj;
  const errs: string[] = [];
  if (typeof want.envelope === "string") want.envelope = resolveFill(want.envelope);
  if (want.timestamp === "$now") {
    want.timestamp = nowText;
  } else if (want.timestamp === "$client_now") {
    const s = g.timestamp;
    if (typeof s !== "string" || !CLIENT_TIME.test(s)) {
      errs.push(`timestamp ${show(s)} is not UTC RFC 3339 with three fractional digits and Z`);
    } else {
      const t = Date.parse(s);
      if (t < before.getTime() - 5000 || t > after.getTime() + 5000) {
        errs.push(`timestamp ${s} is not the client's now (${before.toISOString()} to ${after.toISOString()})`);
      }
    }
    want.timestamp = s;
  }
  if (!isDeepStrictEqual(want, g)) errs.push(`body: want ${show(want).slice(0, 600)}; got ${body.slice(0, 600)}`);
  return errs;
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

/** The exact body the stub writes for a responses.v1.json case. */
export function answerBody(c: ResponseCase): Buffer {
  if (c.raw_body === undefined) return Buffer.from(JSON.stringify(c.body), "utf8");
  let s = c.raw_body;
  if (c.body_bytes) {
    if (s.split("$pad").length !== 2) throw new Error(`${c.name}: body_bytes needs exactly one $pad`);
    const fill = c.body_bytes - (Buffer.byteLength(s, "utf8") - "$pad".length);
    if (fill < 0) throw new Error(`${c.name}: body_bytes ${c.body_bytes} is shorter than the raw body`);
    s = s.replace("$pad", "x".repeat(fill));
  }
  return Buffer.from(s, "utf8");
}

/** The base path a case's client is built with: its path minus the route's own /v1/<route>. */
export function basePrefix(c: ResponseCase): string {
  const route = `/v1/${c.route}`;
  if (!c.path) return "";
  if (!c.path.endsWith(route)) throw new Error(`${c.name}: path ${c.path} does not end in ${route}`);
  return c.path.slice(0, -route.length);
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------

function optText(errs: string[], name: string, x: Obj, key: string, got: string | undefined): void {
  if (!(key in x)) return;
  const want = x[key];
  if (want === null) {
    if (got !== undefined && got !== "") errs.push(`${name} = ${show(got)}, want empty`);
  } else if (want === "$uuidv7") {
    if (typeof got !== "string" || !UUIDV7.test(got)) errs.push(`${name} = ${show(got)}, want a UUIDv7`);
  } else if (got !== want) {
    errs.push(`${name} = ${show(got)}, want ${show(want)}`);
  }
}

/** Compare a check() outcome with the fixture's result or raises. */
export function checkOutcome(expect: Expect, hint: string, result: unknown, error: unknown): string[] {
  const errs: string[] = [];
  if (expect.result) {
    if (error !== undefined) return [`check() rejected with ${String(error)}, want a result`];
    if (!(result instanceof CheckResult)) return [`check() resolved with ${show(result)}, want a CheckResult`];
    const r = expect.result;
    optText(errs, "action", r, "action", result.action);
    if ("is_block" in r && result.isBlock() !== r.is_block) {
      errs.push(`isBlock() = ${result.isBlock()}, want ${String(r.is_block)}`);
    }
    optText(errs, "checkId", r, "check_id", result.checkId);
    optText(errs, "envelopeError", r, "envelope_error", result.envelopeError);
    if ("processing_time_us" in r) {
      const want = r.processing_time_us === null ? undefined : r.processing_time_us;
      if (result.processingTimeUs !== want) {
        errs.push(`processingTimeUs = ${show(result.processingTimeUs)}, want ${show(want)}`);
      }
    }
    optText(errs, "requestId", r, "request_id", result.requestId);
    if ("failed_open" in r && result.failedOpen !== r.failed_open) {
      errs.push(`failedOpen = ${result.failedOpen}, want ${String(r.failed_open)}`);
    }
    return errs;
  }
  if (expect.raises) {
    const x = expect.raises;
    if (x.class !== "ServerError") return [`unknown error class ${show(x.class)} in the fixture`];
    if (!(error instanceof ServerError)) {
      return [`check() = (${show(result)}, ${String(error)}), want a ServerError`];
    }
    if ("status" in x && error.statusCode !== x.status) errs.push(`statusCode = ${error.statusCode}, want ${show(x.status)}`);
    if ("code" in x && error.code !== ((x.code as string | null) ?? "")) {
      errs.push(`code = ${show(error.code)}, want ${show(x.code)}`);
    }
    for (const sub of (x.message_contains as string[] | undefined) ?? []) {
      if (!error.serverMessage.includes(sub) || !error.message.includes(sub)) {
        errs.push(`serverMessage ${show(error.serverMessage)} / message ${show(error.message)} lacks ${show(sub)}`);
      }
    }
    if ("hint" in x) {
      const has = error.hint === hint && error.message.endsWith(`; ${hint}`);
      if (x.hint !== has || (!x.hint && error.hint !== undefined)) {
        errs.push(`hint = ${show(error.hint)} in ${show(error.message)}, want the hint ${String(x.hint)}`);
      }
    }
    if ("details" in x) {
      const want = x.details as Array<{ field: string; issue: string; message?: string }>;
      if (error.details.length !== want.length) {
        errs.push(`details = ${show(error.details)}, want ${show(want)}`);
      } else {
        want.forEach((d, k) => {
          const g = error.details[k];
          if (g.field !== d.field || g.issue !== d.issue || ("message" in d && g.message !== d.message)) {
            errs.push(`details[${k}] = ${show(g)}, want ${show(d)}`);
          }
        });
      }
    }
    optText(errs, "requestId", x, "request_id", error.requestId);
    return errs;
  }
  return ["the fixture expects neither a result nor an error for a check"];
}

/**
 * Compare the client's two counters with what the fixture's expect implies
 * for `calls` calls of `route`. After a check, check_failed_open_total is one
 * per call when result.failed_open is true and 0 otherwise (raises
 * included). After a log and close(), log_dropped_total is one per call under
 * the reason of a dropped log and 0 under every other reason; a sent log has
 * no drop under any reason (every queued event has ended by then, so no drop
 * means it was sent; the stub's requests show the send itself).
 */
export function counterOutcome(route: "check" | "log", expect: Expect, metrics: Metrics, calls = 1): string[] {
  if (route === "check") {
    const want = expect.result?.failed_open === true ? calls : 0;
    const got = metrics.get("check_failed_open_total");
    return got === want ? [] : [`check_failed_open_total = ${got}, want ${want}`];
  }
  if (expect.log !== "sent" && expect.log !== "dropped") return [`unknown log outcome ${show(expect.log)} in the fixture`];
  if (expect.log === "dropped" && !(DROP_REASONS as readonly unknown[]).includes(expect.reason)) {
    return [`unknown drop reason ${show(expect.reason)} in the fixture`];
  }
  const errs: string[] = [];
  for (const reason of DROP_REASONS) {
    const want = expect.log === "dropped" && reason === expect.reason ? calls : 0;
    const got = metrics.get("log_dropped_total", { reason });
    if (got !== want) errs.push(`log_dropped_total{reason=${show(reason)}} = ${got}, want ${want}`);
  }
  return errs;
}

/** Compare the WARN count after the first call (`first`) and after every call (`final`) with the fixture's warn. */
export function warnOutcome(want: string | undefined, first: number, final: number): string[] {
  if (want === undefined) return [];
  if (want === "none") return final === 0 ? [] : [`${final} WARN lines, want none`];
  if (want === "once") {
    return first === 1 && final === 1
      ? []
      : [`${first} WARN lines after the first call and ${final} after the last, want exactly one`];
  }
  if (want === "yes") return final >= 1 ? [] : ["no WARN line, want one"];
  return [`unknown warn expectation ${show(want)}`];
}

/** The number of log events dropped, summed over the five reasons. */
export function dropped(metrics: Metrics): number {
  return DROP_REASONS.reduce((n, reason) => n + metrics.get("log_dropped_total", { reason }), 0);
}
