import { describe, expect, it } from "vitest";

import { Client, ConfigError, NetworkError } from "../src/index.js";
import { dropped } from "./contract.js";
import { CapturingLogger, answer, closedPortUrl, errorAnswer, outcome, sampleEvent, stub, verdict, waitFor } from "./helpers.js";

/** No log line and no error carries the API key, a body, an event value or more of a URL than its origin. */
describe("secrets never reach a log line or an error", () => {
  it("the API key is sent on the wire only, never in a log line", async () => {
    const SECRET = "sgk_raw-key-that-must-never-be-logged-9f8e7d";
    const s = await stub((res, req, n) => {
      if (req.path.endsWith("/check")) {
        if (n === 1) verdict(res, req, "notify", "ENVELOPE_MISSING");
        else errorAnswer(res, req, 503, "UNAVAILABLE", "down");
      } else if (n % 2 === 0) errorAnswer(res, req, 401, "UNAUTHORIZED", "Invalid API key");
      else errorAnswer(res, req, 500, "INTERNAL_ERROR", "internal error");
    });
    const logs = new CapturingLogger();
    const client = new Client({ baseUrl: `${s.url}/sg-prefix`, apiKey: SECRET, logger: logs, logRetryBaseMs: 1 });
    const ev = sampleEvent({ userId: "u_private_user", ip: "198.51.100.77", custom: { email_hash: "c0ffee" } });
    await client.check(ev); // envelope_error and an unknown action: two WARN lines
    await client.check(ev); // a 5xx: failed open at DEBUG
    client.log(ev); // 500, 401: retried, then rejected with a WARN
    client.log({ ...ev, custom: { f: () => 1 } }); // invalid_event WARN
    expect(await waitFor(() => dropped(client.metrics()) === 2, 5000)).toBe(true);
    await client.close(1);

    expect(s.requests().every((r) => r.headers.authorization === `Bearer ${SECRET}`)).toBe(true);
    expect(logs.count("info")).toBe(1);
    expect(logs.count("warn")).toBeGreaterThanOrEqual(4);
    expect(logs.count("debug")).toBeGreaterThanOrEqual(2);
    const blob = logs.serialized();
    for (const banned of [SECRET, "Bearer", "u_private_user", "198.51.100.77", "c0ffee", "/v1/", "sg-prefix"]) {
      expect(blob, banned).not.toContain(banned);
    }
    for (const e of logs.entries) expect(e.fields.server, e.msg).toBe(s.url);
  });

  it("errors name the server by its origin only", async () => {
    const closed = await closedPortUrl();
    const logs = new CapturingLogger();
    const client = new Client({
      baseUrl: `${closed}/secret-prefix`,
      apiKey: "sgk_test-placeholder",
      logger: logs,
      failOpen: false,
    });
    const { error } = await outcome(() => client.check(sampleEvent()));
    expect(error).toBeInstanceOf(NetworkError);
    expect((error as Error).message).toContain(closed);
    expect((error as Error).message).not.toContain("secret-prefix");
    expect(logs.serialized()).not.toContain("secret-prefix");
    await client.close();
  });

  it("a ServerError never repeats the request", async () => {
    const s = await stub((res) => answer(res, 404, { "Content-Type": "text/html" }, "<h1>Not Found</h1>"));
    const logs = new CapturingLogger();
    const client = new Client({ baseUrl: `${s.url}/secret-prefix`, apiKey: "sgk_test-placeholder", logger: logs });
    const { error } = await outcome(() => client.check(sampleEvent({ userId: "u_private_user" })));
    expect((error as Error).message).not.toMatch(/secret-prefix|u_private_user|sgk_/);
    await client.close();
  });
});

/**
 * A base URL with user info is refused, and no part of it is ever printed:
 * the URL parser reads a password holding an unescaped "/", "?" or "#" as a
 * host and a port, and an opaque `user:secret@host` with the user name as its
 * scheme.
 */
describe("baseUrl with user info", () => {
  const PROBES: Array<[string, string[]]> = [
    ["http://admin:2024/secret@localhost:8080", ["admin", "2024", "secret"]],
    ["http://alice/x@localhost:8080", ["alice"]],
    ["http://alice:12?x@localhost:8080", ["alice", "12?"]],
    ["http://alice:12#x@localhost:8080", ["alice", "12#"]],
    ["http://alice:12/x?y#z@localhost:8080", ["alice", "12/"]],
    ["http://operator:s3cretpw@localhost:8080", ["operator", "s3cret"]],
    ["admin:secret@localhost:8080", ["admin", "secret"]],
    ["alice:s3cretpw@localhost:8080", ["alice", "s3cret"]],
    ["tok3nvalue:x@sg.example.com", ["tok3n", "sg.example"]],
    ["http://tok3nvalue@sg.example.com", ["tok3n", "sg.example"]],
    ["https://proxy.example/@team/sg", ["proxy", "team"]],
  ];

  it.each(PROBES.map(([url, banned]) => ({ url, banned })))("$url", ({ url, banned }) => {
    const logs = new CapturingLogger();
    let err: unknown;
    try {
      new Client({ baseUrl: url, apiKey: "sgk_test-placeholder", logger: logs });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ConfigError);
    const msg = (err as Error).message;
    expect(msg).toContain("%40");
    for (const b of [...banned, "localhost", 'scheme "']) expect(msg, b).not.toContain(b);
    expect(logs.entries).toEqual([]);
  });

  it("a path @ written %40 is kept", async () => {
    const s = await stub((res, req) => verdict(res, req, "allow"));
    const client = new Client({ baseUrl: `${s.url}/%40team/sg`, apiKey: "sgk_test-placeholder", logger: new CapturingLogger() });
    await client.check(sampleEvent());
    expect(s.requests()[0].path).toBe("/%40team/sg/v1/check");
    await client.close();
  });
});

describe("a refused scheme is never echoed", () => {
  const PROBES: Array<[string, string[]]> = [
    ["localhost:8080", ["localhost"]],
    ["tok3nvalue:x", ["tok3n"]],
    ["tok3nvalue:x/y", ["tok3n"]],
    ["ftp://files.example.com", ["ftp", "files.example"]],
    ["http:files.example.com", ["files.example"]],
    ["http://sec ret.example.com", ["sec", "ret.example"]],
    ["http://[::1", ["::1"]],
  ];

  it.each(PROBES.map(([url, banned]) => ({ url, banned })))("$url", ({ url, banned }) => {
    let err: unknown;
    try {
      new Client({ baseUrl: url, apiKey: "sgk_test-placeholder", logger: new CapturingLogger() });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ConfigError);
    for (const b of banned) expect((err as Error).message, b).not.toContain(b);
  });
});
