import { describe, expect, it } from "vitest";

import {
  ACTION_ALLOW,
  ACTION_BLOCK,
  ACTION_DRY_RUN_BLOCK,
  BASE_URL_HINT,
  CheckResult,
  ConfigError,
  NetworkError,
  ServerError,
  TimeoutError,
} from "../src/index.js";
import {
  TEST_CHECK_ID,
  answer,
  closedPortUrl,
  errorAnswer,
  newClient,
  outcome,
  sampleEvent,
  stub,
  verdict,
} from "./helpers.js";

/** The gate, black-box through the public API against a local stub. */
describe("check()", () => {
  it("happy path returns the parsed verdict", async () => {
    const s = await stub((res, req) => verdict(res, req, "allow"));
    const { client } = newClient(s.url);
    const result = await client.check(sampleEvent());

    expect(result).toBeInstanceOf(CheckResult);
    expect(result.checkId).toBe(TEST_CHECK_ID);
    expect(result.action).toBe("allow");
    expect(result.isBlock()).toBe(false);
    expect(result.envelopeError).toBeUndefined();
    expect(result.processingTimeUs).toBe(812);
    expect(result.requestId).toBe(s.requests()[0].headers["x-request-id"]);
    expect(result.failedOpen).toBe(false);
    expect(Object.isFrozen(result)).toBe(true);
    expect(client.metrics().get("check_failed_open_total")).toBe(0);
    expect(s.requests().map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/check"]);
  });

  it("isBlock() is true for block only", () => {
    expect(ACTION_ALLOW).toBe("allow");
    expect(ACTION_DRY_RUN_BLOCK).toBe("dry_run_block");
    expect(ACTION_BLOCK).toBe("block");
    for (const [action, blocks] of [
      ["allow", false],
      ["dry_run_block", false],
      ["block", true],
      ["notify", false],
      ["BLOCK", false],
      ["", false],
    ] as const) {
      expect(new CheckResult({ action, checkId: TEST_CHECK_ID }).isBlock(), action).toBe(blocks);
    }
  });

  it("fails open on a timeout (default failOpen true)", async () => {
    const s = await stub((res, req) => {
      setTimeout(() => verdict(res, req, "block"), 500);
    });
    const { client, logs } = newClient(s.url, { checkTimeoutMs: 50 });
    const result = await client.check(sampleEvent());

    expect(result.failedOpen).toBe(true);
    expect(result.action).toBe("allow");
    expect(result.checkId).toBeUndefined();
    expect(result.requestId).toBeUndefined();
    expect(client.metrics().get("check_failed_open_total")).toBe(1);
    expect(logs.failedOpenTypes()).toEqual(["TimeoutError"]);
  });

  it("fails open on a 5xx, keeping the answer's request id", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 502, "BAD_GATEWAY", "upstream"));
    const { client, logs } = newClient(s.url);
    const result = await client.check(sampleEvent());

    expect(result.failedOpen).toBe(true);
    expect(result.action).toBe("allow");
    expect(result.requestId).toBe(s.requests()[0].headers["x-request-id"]);
    expect(client.metrics().get("check_failed_open_total")).toBe(1);
    expect(logs.failedOpenTypes()).toEqual(["ServerError"]);
  });

  it("propagates a 4xx as a ServerError with the hint on a 401", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 401, "UNAUTHORIZED", "bad api key"));
    const { client } = newClient(s.url);
    const { error } = await outcome(() => client.check(sampleEvent()));

    expect(error).toBeInstanceOf(ServerError);
    const se = error as ServerError;
    expect(se.statusCode).toBe(401);
    expect(se.code).toBe("UNAUTHORIZED");
    expect(se.serverMessage).toBe("bad api key");
    expect(se.hint).toBe(BASE_URL_HINT);
    expect(se.requestId).toBe(s.requests()[0].headers["x-request-id"]);
    expect(se.message).toBe(`[401] UNAUTHORIZED: bad api key; ${BASE_URL_HINT}`);
    expect(client.metrics().get("check_failed_open_total")).toBe(0);
  });

  it("a 400 carries the server's details and no hint", async () => {
    const s = await stub((res, req) =>
      errorAnswer(res, req, 400, "VALIDATION_FAILED", "the request body breaks the data-plane schema", [
        { field: "ip", issue: "invalid", message: "ip must be one IPv4 or IPv6 literal" },
        { field: "custom", issue: "out_of_range" },
      ]),
    );
    const { client } = newClient(s.url);
    const { error } = await outcome(() => client.check(sampleEvent()));
    const se = error as ServerError;
    expect(se).toBeInstanceOf(ServerError);
    expect(se.details).toEqual([
      { field: "ip", issue: "invalid", message: "ip must be one IPv4 or IPv6 literal" },
      { field: "custom", issue: "out_of_range" },
    ]);
    expect(se.hint).toBeUndefined();
    expect(se.message).toBe("[400] VALIDATION_FAILED: the request body breaks the data-plane schema");
  });

  it("with failOpen false, throws what would have failed open", async () => {
    const slow = await stub((res, req) => {
      setTimeout(() => verdict(res, req, "allow"), 500);
    });
    const down = await stub((res, req) => errorAnswer(res, req, 503, "UNAVAILABLE", "down"));
    const odd = await stub((res, req) => answer(res, 200, { "X-Request-Id": "req-odd" }, '{"ok":true}'));
    const closed = await closedPortUrl();
    // Only the slow stub's case is about the deadline: the others get a
    // generous one, so a busy host cannot turn their answer into a timeout.
    const cases: Array<[string, (e: unknown) => boolean, string, number]> = [
      [slow.url, (e) => e instanceof TimeoutError, "TimeoutError", 100],
      [down.url, (e) => e instanceof ServerError && e.statusCode === 503, "ServerError", 5000],
      [
        odd.url,
        (e) => e instanceof ServerError && e.code === "MALFORMED_RESPONSE" && e.requestId === "req-odd",
        "MalformedResponse",
        5000,
      ],
      [closed, (e) => e instanceof NetworkError, "NetworkError", 5000],
    ];
    for (const [url, isWanted, type, checkTimeoutMs] of cases) {
      const { client } = newClient(url, { failOpen: false, checkTimeoutMs });
      const { error } = await outcome(() => client.check(sampleEvent()));
      expect(isWanted(error), `${type}: ${String(error)}`).toBe(true);
      expect(client.metrics().get("check_failed_open_total")).toBe(0);
    }
  });

  it("makes one attempt, never retried", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 503, "UNAVAILABLE", "down"));
    const { client } = newClient(s.url);
    await client.check(sampleEvent());
    expect(s.count()).toBe(1);
  });

  it("a malformed 2xx fails open as MalformedResponse", async () => {
    for (const body of [
      '{"ok":true}',
      '{"ok":true,"data":"not-an-object"}',
      '{"ok":true,"data":{"check_id":"x"}}',
      '{"ok":true,"data":{"action":"block"}}',
      '{"ok":true,"data":{"action":"block","check_id":null}}',
      '{"ok":true,"data":{"action":"block","check_id":"x"}} {}',
      '﻿{"ok":true,"data":{"action":"block","check_id":"x"}}',
      '{"ok":true,"data":{"action":"block","check_id":"x","processing_time_us":NaN}}',
      "",
    ]) {
      const s = await stub((res) => answer(res, 200, { "Content-Type": "application/json" }, body));
      const { client, logs } = newClient(s.url);
      const result = await client.check(sampleEvent());
      expect(result.failedOpen, body).toBe(true);
      expect(result.action).toBe("allow");
      expect(client.metrics().get("check_failed_open_total")).toBe(1);
      expect(logs.failedOpenTypes()).toEqual(["MalformedResponse"]);
      expect(s.count()).toBe(1);
    }
  });

  it("reads only typed members: a non-integer processing time and a non-string envelope_error are dropped", async () => {
    const s = await stub((res) =>
      answer(
        res,
        200,
        { "Content-Type": "application/json" },
        '{"ok":true,"data":{"action":"block","check_id":"","processing_time_us":"12","envelope_error":7}}',
      ),
    );
    const { client } = newClient(s.url);
    const result = await client.check(sampleEvent());
    expect(result.failedOpen).toBe(false);
    expect(result.isBlock()).toBe(true);
    expect(result.checkId).toBe("");
    expect(result.processingTimeUs).toBeUndefined();
    expect(result.envelopeError).toBeUndefined();
  });

  it("reads an integer processing time, and leaves out a fractional one and an empty envelope_error", async () => {
    for (const [data, ptu] of [
      ['"processing_time_us":12.5,"envelope_error":""', undefined],
      ['"processing_time_us":12,"envelope_error":""', 12],
      ['"processing_time_us":9007199254740993', undefined],
    ] as const) {
      const s = await stub((res) =>
        answer(res, 200, { "Content-Type": "application/json" }, `{"ok":true,"data":{"action":"allow","check_id":"c",${data}}}`),
      );
      const { client, logs } = newClient(s.url);
      const result = await client.check(sampleEvent());
      expect(result.failedOpen, data).toBe(false);
      expect(result.processingTimeUs, data).toBe(ptu);
      expect(result.envelopeError, data).toBeUndefined();
      expect(logs.count("warn"), data).toBe(0);
    }
  });

  it("warns once per distinct envelope_error code and unknown action", async () => {
    let n = 0;
    const s = await stub((res, req) => {
      n += 1;
      const plan = [
        ["dry_run_block", "ENVELOPE_MISSING"],
        ["dry_run_block", "ENVELOPE_MISSING"],
        ["dry_run_block", "ENVELOPE_KEY_UNKNOWN"],
        ["notify", undefined],
        ["notify", undefined],
        ["block", undefined],
      ][(n - 1) % 6];
      verdict(res, req, plan[0] as string, plan[1]);
    });
    const { client, logs } = newClient(s.url);
    for (let i = 0; i < 6; i += 1) await client.check(sampleEvent());
    const warns = logs.entries.filter((e) => e.level === "warn");
    expect(warns.map((w) => w.fields.envelope_error ?? w.fields.action)).toEqual([
      "ENVELOPE_MISSING",
      "ENVELOPE_KEY_UNKNOWN",
      "notify",
    ]);
    expect(client.metrics().get("check_failed_open_total")).toBe(0);
  });

  it("remembers at most 32 distinct codes: past that no warning", async () => {
    let n = 0;
    const s = await stub((res, req) => {
      n += 1;
      verdict(res, req, "dry_run_block", `CODE_${n}`);
    });
    const { client, logs } = newClient(s.url);
    for (let i = 0; i < 40; i += 1) await client.check(sampleEvent());
    expect(logs.count("warn")).toBe(32);
  });

  it("a closed port fails open as a NetworkError", async () => {
    const { client, logs } = newClient(await closedPortUrl());
    const result = await client.check(sampleEvent());
    expect(result.failedOpen).toBe(true);
    expect(logs.failedOpenTypes()).toEqual(["NetworkError"]);
    expect(client.metrics().get("check_failed_open_total")).toBe(1);
  });

  it("check() after close() rejects with a ConfigError and sends nothing", async () => {
    const s = await stub((res, req) => verdict(res, req, "allow"));
    const { client } = newClient(s.url);
    await client.close();
    const { error } = await outcome(() => client.check(sampleEvent()));
    expect(error).toBeInstanceOf(ConfigError);
    expect(s.count()).toBe(0);
  });
});
