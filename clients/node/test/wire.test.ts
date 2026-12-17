import { describe, expect, it } from "vitest";

import { ConfigError } from "../src/index.js";
import type { Event } from "../src/index.js";
import { checkOrLog, newClient, outcome, sampleEvent, stub, waitFor } from "./helpers.js";

const MEMBERS = new Set(["user_id", "ip", "method", "timestamp", "envelope", "custom"]);

async function bodyOf(ev: Event, route: "check" | "log" = "check"): Promise<string> {
  const s = await stub((res, req) => checkOrLog(res, req));
  const { client } = newClient(s.url);
  if (route === "check") await client.check(ev);
  else {
    client.log(ev);
    expect(await waitFor(() => s.count() === 1)).toBe(true);
  }
  return s.requests()[0].text;
}

/** The body the client builds from an event (the golden bodies are requests.v1.json). */
describe("wire format", () => {
  it("the wire carries only the event members, in snake_case, on both routes", async () => {
    for (const route of ["check", "log"] as const) {
      const body = JSON.parse(await bodyOf(sampleEvent(), route)) as Record<string, unknown>;
      expect(Object.keys(body).filter((k) => !MEMBERS.has(k)), route).toEqual([]);
      expect(body).toMatchObject({ user_id: "u_123", ip: "203.0.113.42", method: "login" });
    }
  });

  it("custom is omitted when absent or null, and {} is sent", async () => {
    expect(JSON.parse(await bodyOf(sampleEvent({ custom: undefined })))).not.toHaveProperty("custom");
    expect(JSON.parse(await bodyOf(sampleEvent({ custom: null })))).not.toHaveProperty("custom");
    expect(JSON.parse(await bodyOf(sampleEvent({ custom: {} })))).toHaveProperty("custom", {});
  });

  it("a custom bigint is sent digit for digit, a safe integer as written", async () => {
    const text = await bodyOf(
      sampleEvent({
        custom: { big: 9007199254740993n, neg: -18446744073709551617n, safe: Number.MAX_SAFE_INTEGER, list: [1n, 2] },
      }),
    );
    expect(text).toContain('"custom":{"big":9007199254740993,"neg":-18446744073709551617,"safe":9007199254740991,"list":[1,2]}');
  });

  it("a timestamp is UTC RFC 3339 with milliseconds; a string is sent as given", async () => {
    const at = new Date(Date.UTC(2026, 0, 2, 3, 4, 5, 678));
    expect(JSON.parse(await bodyOf(sampleEvent({ timestamp: at }))).timestamp).toBe("2026-01-02T03:04:05.678Z");
    expect(JSON.parse(await bodyOf(sampleEvent({ timestamp: "2026-04-01T13:08:50+02:00" }))).timestamp).toBe(
      "2026-04-01T13:08:50+02:00",
    );
    const before = Date.now();
    const ts = JSON.parse(await bodyOf(sampleEvent())).timestamp as string;
    expect(ts).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(Math.abs(Date.parse(ts) - before)).toBeLessThan(5000);
  });

  it("text is sent as UTF-8 without escapes, and the body is compact", async () => {
    const text = await bodyOf(sampleEvent({ userId: "ü<&>✓", custom: { note: "a < b & c" } }));
    expect(text).toContain('"user_id":"ü<&>✓"');
    expect(text).toContain('"note":"a < b & c"');
    expect(await bodyOf(sampleEvent({ custom: { a: [1, { b: true }] } }))).not.toMatch(/\s/);
  });

  it("a toJSON() value is encoded as its result and an undefined member is left out, as JSON.stringify does", async () => {
    const at = new Date(Date.UTC(2026, 0, 2, 3, 4, 5, 6));
    const body = JSON.parse(await bodyOf(sampleEvent({ custom: { at, gone: undefined, kept: null } })));
    expect(body.custom).toEqual({ at: "2026-01-02T03:04:05.006Z", kept: null });
  });

  it("the envelope is sent verbatim, and left out when absent, null or empty", async () => {
    const env = "sgo1.AAAA_bbbb-CCCC";
    expect(JSON.parse(await bodyOf(sampleEvent({ envelope: env }))).envelope).toBe(env);
    for (const envelope of [undefined, null, ""]) {
      expect(JSON.parse(await bodyOf(sampleEvent({ envelope })))).not.toHaveProperty("envelope");
    }
  });

  it("a member of another name is not sent", async () => {
    const body = JSON.parse(await bodyOf({ ...sampleEvent(), payload: { encrypted: "x" } } as unknown as Event));
    expect(body).not.toHaveProperty("payload");
  });

  it("an event that cannot be sent is refused before any request", async () => {
    const s = await stub((res, req) => checkOrLog(res, req));
    const { client } = newClient(s.url);
    const { error } = await outcome(() => client.check(sampleEvent({ userId: "" })));
    expect(error).toBeInstanceOf(ConfigError);
    expect(s.count()).toBe(0);
  });
});
