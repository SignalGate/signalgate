import { performance } from "node:perf_hooks";

import { describe, expect, it } from "vitest";

import { dropped } from "./contract.js";
import { accepted, errorAnswer, newClient, sampleEvent, stub, waitFor } from "./helpers.js";

/** Fire-and-forget delivery, the retry ladder and shutdown, against a local stub. */
describe("log()", () => {
  it("returns at once, before any request is made, and enqueues", async () => {
    const s = await stub((res, req) => accepted(res, req));
    const { client } = newClient(s.url);
    const start = performance.now();
    const ret: unknown = client.log(sampleEvent());
    const took = performance.now() - start;
    // Synchronous: no promise, and the request starts only after the caller's code.
    expect(ret).toBeUndefined();
    expect(s.count()).toBe(0);
    expect(took).toBeLessThan(50);
    expect(await waitFor(() => s.count() === 1)).toBe(true);
    expect(s.requests().map((r) => `${r.method} ${r.path}`)).toEqual(["POST /v1/log"]);
  });

  it("retries a 5xx and wins on the second attempt, resending the same body with a fresh X-Request-Id", async () => {
    const s = await stub((res, req, n) => {
      if (n === 1) errorAnswer(res, req, 503, "UNAVAILABLE", "try again");
      else accepted(res, req);
    });
    const { client } = newClient(s.url, { logRetryBaseMs: 1 });
    client.log(sampleEvent());
    expect(await waitFor(() => s.count() === 2)).toBe(true);
    await client.close(2);
    expect(dropped(client.metrics())).toBe(0);
    const [a, b] = s.requests();
    expect(s.count()).toBe(2);
    expect(a.body.equals(b.body)).toBe(true);
    expect(a.headers["x-request-id"]).not.toBe(b.headers["x-request-id"]);
  });

  it("does not retry a 4xx: one attempt, dropped as rejected with a WARN", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 422, "TIMESTAMP_OUT_OF_WINDOW", "skewed clock"));
    const { client, logs } = newClient(s.url, { logRetryBaseMs: 1 });
    client.log(sampleEvent());
    expect(await waitFor(() => client.metrics().get("log_dropped_total", { reason: "rejected" }) === 1)).toBe(true);
    expect(s.count()).toBe(1);
    expect(client.metrics().get("log_dropped_total", { reason: "retry_exhausted" })).toBe(0);
    const warns = logs.entries.filter((e) => e.level === "warn");
    expect(warns).toHaveLength(1);
    expect(warns[0].fields).toMatchObject({ status: 422, code: "TIMESTAMP_OUT_OF_WINDOW" });
    expect(warns[0].fields.request_id).toBe(s.requests()[0].headers["x-request-id"]);
  });

  it("gives up after logMaxRetries and counts retry_exhausted", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 500, "INTERNAL_ERROR", "internal error"));
    const { client } = newClient(s.url, { logRetryBaseMs: 1, logMaxRetries: 2 });
    client.log(sampleEvent());
    expect(await waitFor(() => dropped(client.metrics()) === 1)).toBe(true);
    expect(s.count()).toBe(3);
    expect(client.metrics().get("log_dropped_total", { reason: "retry_exhausted" })).toBe(1);
  });

  it("an over-capacity enqueue drops as queue_full, warned once", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const s = await stub(async (res, req) => {
      await gate;
      accepted(res, req);
    });
    const { client, logs } = newClient(s.url, { logQueueCapacity: 1 });
    client.log(sampleEvent());
    expect(await waitFor(() => s.count() === 1)).toBe(true);
    for (let i = 0; i < 20; i += 1) client.log(sampleEvent());
    // One in flight, one queued, the rest dropped.
    expect(client.metrics().get("log_dropped_total", { reason: "queue_full" })).toBe(19);
    expect(logs.count("warn")).toBe(1);
    release();
    expect(await waitFor(() => s.count() === 2)).toBe(true);
  });

  it("close() delivers every queued event when its deadline allows it", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const s = await stub(async (res, req) => {
      await gate;
      accepted(res, req);
    });
    const { client } = newClient(s.url, { logQueueCapacity: 200 });
    for (let i = 0; i < 100; i += 1) client.log(sampleEvent());
    release();
    await client.close(3);
    expect(s.count()).toBe(100);
    expect(dropped(client.metrics())).toBe(0);
  });

  it("close() counts the events it could not deliver as closed", async () => {
    const s = await stub(() => {
      // Never answers.
    });
    const { client } = newClient(s.url, { logTimeoutMs: 5000 });
    for (let i = 0; i < 5; i += 1) client.log(sampleEvent());
    expect(await waitFor(() => s.count() === 1)).toBe(true);
    const start = performance.now();
    await client.close(0.1);
    expect(performance.now() - start).toBeLessThan(400);
    expect(client.metrics().get("log_dropped_total", { reason: "closed" })).toBe(5);
    expect(dropped(client.metrics())).toBe(5);
  });

  it("log() after close() is a closed drop, never sent", async () => {
    const s = await stub((res, req) => accepted(res, req));
    const { client } = newClient(s.url);
    await client.close();
    client.log(sampleEvent());
    expect(client.metrics().get("log_dropped_total", { reason: "closed" })).toBe(1);
    expect(s.count()).toBe(0);
  });

  it("close() is idempotent and quick when idle", async () => {
    const s = await stub((res, req) => accepted(res, req));
    const { client } = newClient(s.url);
    const start = performance.now();
    const first = client.close();
    const second = client.close(10);
    expect(second).toBe(first);
    await first;
    expect(performance.now() - start).toBeLessThan(100);
  });
});
