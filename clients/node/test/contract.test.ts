/**
 * The shared contract fixtures, fed through the real HTTP transport: every
 * answer comes from a local node:http stub.
 */

import { describe, expect, it } from "vitest";

import { BASE_URL_HINT, MAX_ANSWER_BYTES, SDK_VERSION, ServerError } from "../src/index.js";
import {
  REQUEST_ID,
  answerBody,
  basePrefix,
  checkOutcome,
  checkWire,
  clientTime,
  counterOutcome,
  dropped,
  fixtureEvent,
  loadRequests,
  loadResponses,
  resolveFill,
  warnOutcome,
} from "./contract.js";
import type { TimestampForm } from "./contract.js";
import type { StubRequest } from "./helpers.js";
import {
  TEST_API_KEY,
  TEST_CHECK_ID,
  accepted,
  answer,
  errorAnswer,
  newClient,
  outcome,
  sampleEvent,
  stub,
  verdict,
  waitFor,
} from "./helpers.js";

const REQUESTS = loadRequests();

/** The server's bound on a data-plane request body (64 KiB). */
const SERVER_BODY_CAP = 64 * 1024;
const RESPONSES = loadResponses();

it("the fixture constants match the client", () => {
  expect(REQUESTS.paths).toEqual({ check: "/v1/check", log: "/v1/log" });
  expect(RESPONSES.hint).toBe(BASE_URL_HINT);
  expect(RESPONSES.max_answer_bytes).toBe(MAX_ANSWER_BYTES);
});

function checkHeaders(r: StubRequest): string[] {
  const errs: string[] = [];
  for (const [name, want] of Object.entries(REQUESTS.headers)) {
    const got = r.headers[name.toLowerCase()];
    if (name === "Authorization") {
      if (want !== "Bearer $api_key" || got !== `Bearer ${TEST_API_KEY}`) {
        errs.push(`Authorization = ${String(got)}, want ${want} with the client's key`);
      }
    } else if (name === "Content-Type") {
      const media = (got ?? "").split(";")[0].trim().toLowerCase();
      if (media !== want) errs.push(`Content-Type = ${String(got)}, want the media type ${want}`);
    } else if (name === "User-Agent") {
      // The fixture's value is the first product of the header; a comment
      // ("(node/<version>; <os>)") may follow it.
      const product = want.replace("$lang", "node").replace("$version", SDK_VERSION);
      if (got !== product && !(got ?? "").startsWith(`${product} `)) {
        errs.push(`User-Agent = ${String(got)}, want the product ${product} first`);
      }
    } else if (name === "X-Request-Id") {
      if (want !== "$request_id" || !REQUEST_ID.test(got ?? "")) {
        errs.push(`X-Request-Id = ${String(got)}, want a fresh 1 to 64 characters of [A-Za-z0-9._-]`);
      }
    } else {
      errs.push(`header ${name}: no rule in this test for the fixture's value ${want}`);
    }
  }
  const sent = new Set(r.headerNames.map((n) => n.toLowerCase()));
  for (const name of REQUESTS.forbidden_headers) {
    if (sent.has(name.toLowerCase())) errs.push(`forbidden header ${name} sent`);
  }
  return errs;
}

const REQUEST_RUNS = REQUESTS.cases.flatMap((c) =>
  (["check", "log"] as const).flatMap((route) =>
    (["text", "date"] as TimestampForm[]).map((form) => ({ name: `${c.name} / ${route} / ${form}`, c, route, form })),
  ),
);

describe("requests.v1.json", () => {
  /**
   * Every event, given to check() and to log() (with an explicit timestamp
   * as text and as a Date), reaches the stub as exactly the fixture's wire
   * body, at the fixture's path, with the fixture's headers on every attempt
   * and none of the forbidden ones. The log side answers 503 first, so the
   * retry is seen to resend the same bytes (the defaulted timestamp included)
   * with a fresh X-Request-Id. The stub refuses a body over the server's
   * 64 KiB cap with its 413, so an envelope sent as given where the fixture
   * replaces it fails here as it would against the server; the replacement
   * is warned for the case whose wire envelope is not the event's.
   */
  it.each(REQUEST_RUNS)("$name", async ({ c, route, form }) => {
    const now = new Date(Math.floor((Date.now() - 60_000) / 1000) * 1000 + 678);
    const s = await stub((res, req, n) => {
      if (req.body.length > SERVER_BODY_CAP) {
        errorAnswer(res, req, 413, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB");
      } else if (route === "check") verdict(res, req, "allow");
      else if (n === 1) errorAnswer(res, req, 503, "INTERNAL_ERROR", "try again");
      else accepted(res, req);
    });
    const { client, logs } = newClient(s.url, { logRetryBaseMs: 1 });
    const ev = fixtureEvent(c.event, now, resolveFill, form);
    const before = new Date();
    let wantAttempts: number;
    if (route === "check") {
      const res = await client.check(ev);
      expect(res.failedOpen).toBe(false);
      expect(res.checkId).toBe(TEST_CHECK_ID);
      wantAttempts = 1;
    } else {
      client.log(ev);
      expect(await waitFor(() => s.count() === 2, 5000)).toBe(true);
      await client.close(2);
      wantAttempts = 2;
    }
    const after = new Date();

    const reqs = s.requests();
    expect(reqs).toHaveLength(wantAttempts);
    const want = REQUESTS.paths[route];
    const errs: string[] = [];
    reqs.forEach((r, k) => {
      if (r.method !== "POST" || r.path !== want) errs.push(`attempt ${k + 1}: ${r.method} ${r.path}, want POST ${want}`);
      errs.push(...checkHeaders(r));
      errs.push(...checkWire(c.wire, r.text, clientTime(now), before, after));
    });
    const wireEnvelope = c.wire.envelope;
    const replaced = typeof wireEnvelope === "string" && resolveFill(wireEnvelope) !== ev.envelope ? 1 : 0;
    const warned = logs.entries.filter((e) => e.level === "warn" && e.msg.includes("replaced by a fixed oversized one"));
    if (warned.length !== replaced) errs.push(`${warned.length} replacement warnings, want ${replaced}`);
    if (route === "log") {
      if (dropped(client.metrics()) !== 0) errs.push("the event was dropped, want it sent");
      if (!reqs[0].body.equals(reqs[1].body)) errs.push(`the retry sent another body:\n${reqs[0].text}\n${reqs[1].text}`);
      if (reqs[0].headers["x-request-id"] === reqs[1].headers["x-request-id"]) errs.push("the retry reused X-Request-Id");
    }
    expect(errs).toEqual([]);
  });
});

describe("responses.v1.json", () => {
  /**
   * Every answer, served by the stub, gives the fixture's outcome: the result
   * or the error of check() (twice, so a "once" warning is seen not to
   * repeat), or the fate of a log() after close(), with the attempts, the WARN
   * lines and the two counters that follow from the expectation. The log
   * retry base is 1 ms (the attempt count is the default 3 retries); every
   * other option is the default.
   */
  it.each(RESPONSES.cases.map((c) => ({ name: c.name, c })))("$name", async ({ c }) => {
    const body = answerBody(c);
    if (c.body_bytes) expect(body.length).toBe(c.body_bytes);
    const wantPath = c.path ?? `/v1/${c.route}`;
    const s = await stub((res) => answer(res, c.status, c.headers, body));
    const { client, logs } = newClient(s.url + basePrefix(c), { logRetryBaseMs: 1 });
    const x = c.expect;
    const errs: string[] = [];
    if (c.route === "check") {
      let first = 0;
      for (const call of [1, 2]) {
        const o = await outcome(() => client.check(sampleEvent()));
        if (o.error !== undefined && !(o.error instanceof ServerError)) throw o.error;
        const prefix = call === 1 ? "" : "second call: ";
        errs.push(...checkOutcome(x, RESPONSES.hint, o.value, o.error).map((e) => prefix + e));
        if (call === 1) {
          errs.push(...counterOutcome("check", x, client.metrics()));
          if (x.attempts && s.count() !== x.attempts) errs.push(`${s.count()} requests, want ${x.attempts}`);
          first = logs.count("warn");
        }
      }
      errs.push(...warnOutcome(x.warn, first, logs.count("warn")));
    } else {
      client.log(sampleEvent());
      // A sent event shows first at the stub, a dropped one in its drop.
      const ended = (): boolean => (x.log === "sent" ? s.count() >= 1 : dropped(client.metrics()) >= 1);
      expect(await waitFor(ended, 10_000)).toBe(true);
      await client.close(2);
      errs.push(...counterOutcome("log", x, client.metrics()));
      if (x.attempts && s.count() !== x.attempts) errs.push(`${s.count()} requests, want ${x.attempts}`);
      const n = logs.count("warn");
      errs.push(...warnOutcome(x.warn, n, n));
    }
    for (const r of s.requests()) if (r.path !== wantPath) errs.push(`request to ${r.path}, want ${wantPath}`);
    expect([...errs, ...(errs.length ? logs.lines() : [])]).toEqual([]);
  });
});

it("an explicit timestamp as text and as a Date sends the same text", async () => {
  const s = await stub((res, req) => verdict(res, req, "allow"));
  const { client } = newClient(s.url);
  const when = new Date(Date.UTC(2026, 3, 1, 13, 8, 50, 123));
  for (const ts of ["2026-04-01T13:08:50.123Z", when, new Date(when.getTime())]) {
    await client.check(sampleEvent({ timestamp: ts }));
  }
  const stamps = s.requests().map((r) => (JSON.parse(r.text) as { timestamp: string }).timestamp);
  expect(stamps).toEqual(Array(3).fill("2026-04-01T13:08:50.123Z"));
});
