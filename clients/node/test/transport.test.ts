/**
 * The injectable transport seam. These are the only tests that inject a
 * transport instead of running the real one against a stub.
 */

import { describe, expect, it } from "vitest";

import { Client, HttpTransport, NetworkError, userAgent } from "../src/index.js";
import type { HttpResponse, PostOptions, Transport } from "../src/index.js";
import { dropped } from "./contract.js";
import { CapturingLogger, sampleEvent, stub, verdict, waitFor } from "./helpers.js";

class RecordingTransport implements Transport {
  readonly calls: Array<{ url: string; body: string; opts: PostOptions }> = [];
  closed = false;

  constructor(readonly answer: (n: number) => Promise<HttpResponse> | HttpResponse) {}

  async post(url: string, body: string, opts: PostOptions): Promise<HttpResponse> {
    this.calls.push({ url, body, opts });
    return this.answer(this.calls.length);
  }

  close(): void {
    this.closed = true;
  }
}

const accepted = (): HttpResponse => ({
  statusCode: 202,
  headers: new Headers({ "X-Request-Id": "req-injected" }),
  body: new TextEncoder().encode('{"ok":true}'),
  truncated: false,
});

describe("an injected transport", () => {
  it("gets the encoded body, the deadline, a fresh request id and, for a log, the close signal", async () => {
    const t = new RecordingTransport(accepted);
    const logs = new CapturingLogger();
    const client = new Client({
      baseUrl: "http://sg.example.test",
      apiKey: "sgk_test-placeholder",
      transport: t,
      logger: logs,
      checkTimeoutMs: 1234,
      logTimeoutMs: 567,
    });
    await client.check(sampleEvent());
    client.log(sampleEvent());
    // The transport is never called on the caller's stack.
    expect(t.calls).toHaveLength(1);
    expect(await waitFor(() => t.calls.length === 2)).toBe(true);
    const [c, l] = t.calls;
    expect([c.url, c.opts.timeoutMs, c.opts.signal]).toEqual(["http://sg.example.test/v1/check", 1234, undefined]);
    expect([l.url, l.opts.timeoutMs]).toEqual(["http://sg.example.test/v1/log", 567]);
    expect(l.opts.signal).toBeInstanceOf(AbortSignal);
    expect(c.opts.requestId).not.toBe(l.opts.requestId);
    expect(JSON.parse(c.body)).toMatchObject({ user_id: "u_123" });
    // The check answered 202 without a verdict: malformed, failed open.
    expect(logs.failedOpenTypes()).toEqual(["MalformedResponse"]);
    await client.close();
    expect(dropped(client.metrics())).toBe(0);
    expect(t.closed).toBe(false);
  });

  it("a transport that throws a plain error never kills the log worker", async () => {
    const t = new RecordingTransport((n) => {
      if (n <= 3) throw new Error("not a client error");
      return accepted();
    });
    const logs = new CapturingLogger();
    const client = new Client({
      baseUrl: "http://sg.example.test",
      apiKey: "sgk_test-placeholder",
      transport: t,
      logger: logs,
      logRetryBaseMs: 1,
    });
    for (let i = 0; i < 4; i += 1) client.log(sampleEvent());
    expect(await waitFor(() => t.calls.length === 4)).toBe(true);
    await client.close();
    const m = client.metrics();
    // Not retried: each throwing attempt drops its event; the worker lives on
    // and sends the fourth.
    expect(t.calls).toHaveLength(4);
    expect(m.get("log_dropped_total", { reason: "retry_exhausted" })).toBe(3);
    expect(dropped(m)).toBe(3);
    expect(logs.count("error")).toBe(3);
  });

  it("a check whose transport throws a plain error fails open as a NetworkError", async () => {
    const t = new RecordingTransport(() => {
      throw new TypeError("broken transport");
    });
    const logs = new CapturingLogger();
    const client = new Client({ baseUrl: "http://sg.example.test", apiKey: "sgk_test-placeholder", transport: t, logger: logs });
    expect((await client.check(sampleEvent())).failedOpen).toBe(true);
    expect(logs.failedOpenTypes()).toEqual(["NetworkError"]);
    expect(logs.count("error")).toBe(1);
    const strict = new Client({
      baseUrl: "http://sg.example.test",
      apiKey: "sgk_test-placeholder",
      transport: t,
      logger: logs,
      failOpen: false,
    });
    await expect(strict.check(sampleEvent())).rejects.toBeInstanceOf(NetworkError);
    expect(strict.metrics().get("check_failed_open_total")).toBe(0);
    await Promise.all([client.close(), strict.close()]);
  });

  it("HttpTransport answers every status, capped, with the headers", async () => {
    const s = await stub((res, req) => verdict(res, req, "block"));
    const t = new HttpTransport("sgk_test-placeholder", userAgent());
    const r = await t.post(`${s.url}/v1/check`, "{}", { requestId: "req-1", timeoutMs: 1000 });
    expect(r.statusCode).toBe(200);
    expect(r.truncated).toBe(false);
    expect(r.headers.get("x-request-id")).toBe("req-1");
    expect(JSON.parse(new TextDecoder().decode(r.body)).data.action).toBe("block");
    t.close();
  });
});
