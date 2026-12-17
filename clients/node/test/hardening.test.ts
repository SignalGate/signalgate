/**
 * Hardening guarantees, each through the real transport against a local
 * stub: `custom` copied on the caller's tick, a non-JSON
 * value refused with a client error, `log()` that never throws, timeouts of
 * at least 1 ms, no redirect followed (so the bearer is never forwarded), a
 * deadline that covers the body read, a capped body, an interruptible
 * backoff, and a `close()` that clears every timer (the process exits at
 * once).
 */

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { BASE_URL_HINT, Client, ConfigError, ServerError } from "../src/index.js";
import type { Event } from "../src/index.js";
import { dropped } from "./contract.js";
import {
  TEST_API_KEY,
  accepted,
  answer,
  checkOrLog,
  dribble,
  errorAnswer,
  newClient,
  outcome,
  sampleEvent,
  stub,
  verdict,
  waitFor,
} from "./helpers.js";

const JSON_HEADERS = { "Content-Type": "application/json" };

describe("custom is encoded on the caller's tick", () => {
  it("a change after log() returns never reaches the delivered body", async () => {
    const s = await stub((res, req) => accepted(res, req));
    const { client } = newClient(s.url);
    const custom: Record<string, unknown> = { n: 0, nested: { n: 0 } };
    for (let i = 0; i < 200; i += 1) {
      custom.n = i;
      (custom.nested as { n: number }).n = i;
      client.log(sampleEvent({ custom }));
    }
    custom.n = -1;
    await client.close(10);
    const seen = new Set<number>();
    for (const r of s.requests()) {
      const body = JSON.parse(r.text) as { custom: { n: number; nested: { n: number } } };
      expect(body.custom.n).toBe(body.custom.nested.n);
      seen.add(body.custom.n);
    }
    expect(seen.size).toBe(200);
  });

  it("a change after check() is called never reaches the request", async () => {
    const s = await stub((res, req) => verdict(res, req, "allow"));
    const { client } = newClient(s.url);
    const custom: Record<string, unknown> = { step: "before" };
    const ev = { ...sampleEvent(), custom };
    const pending = client.check(ev);
    custom.step = "after";
    (ev as { userId: string }).userId = "changed";
    await pending;
    expect(JSON.parse(s.requests()[0].text)).toMatchObject({ user_id: "u_123", custom: { step: "before" } });
  });
});

class Point {
  constructor(readonly x: number) {}
}

const cyclic: Record<string, unknown> = { a: 1 };
cyclic.self = cyclic;
let deep: unknown = 1;
for (let i = 0; i < 5000; i += 1) deep = [deep];
const throwingGetter = {
  get value(): number {
    throw new Error("a secret from the getter");
  },
};
const revoked = Proxy.revocable({ ...sampleEvent() }, {});
revoked.revoke();
const trapping = new Proxy(
  { ...sampleEvent() },
  {
    get(): never {
      throw new Error("a secret from the getter");
    },
  },
);

/** Events check() refuses with a ConfigError and log() drops as invalid_event. */
const BAD_EVENTS: Array<[string, unknown]> = [
  ["no userId", { ip: "203.0.113.1", method: "login" }],
  ["an empty ip", { userId: "u", ip: "", method: "login" }],
  ["a numeric method", { userId: "u", ip: "203.0.113.1", method: 7 }],
  ["a lone surrogate in userId", { userId: "u\ud800", ip: "203.0.113.1", method: "login" }],
  ["an invalid Date", { ...sampleEvent(), timestamp: new Date(Number.NaN) }],
  ["a year past 9999", { ...sampleEvent(), timestamp: new Date(Date.UTC(10000, 0, 1)) }],
  ["an empty timestamp", { ...sampleEvent(), timestamp: "" }],
  ["a numeric timestamp", { ...sampleEvent(), timestamp: 1767225600000 }],
  ["a non-string envelope", { ...sampleEvent(), envelope: { encrypted: "x" } }],
  ["an array custom", { ...sampleEvent(), custom: ["a"] }],
  ["a string custom", { ...sampleEvent(), custom: "plan=pro" }],
  ["a function in custom", { ...sampleEvent(), custom: { f: () => 1 } }],
  ["a symbol in custom", { ...sampleEvent(), custom: { s: Symbol("x") } }],
  ["NaN in custom", { ...sampleEvent(), custom: { n: Number.NaN } }],
  ["Infinity in custom", { ...sampleEvent(), custom: { n: Number.POSITIVE_INFINITY } }],
  ["undefined in a custom array", { ...sampleEvent(), custom: { a: [1, undefined] } }],
  ["a Map in custom", { ...sampleEvent(), custom: { m: new Map([["a", 1]]) } }],
  ["a Set in custom", { ...sampleEvent(), custom: { s: new Set([1]) } }],
  ["a class instance in custom", { ...sampleEvent(), custom: { p: new Point(1) } }],
  ["a cycle in custom", { ...sampleEvent(), custom: cyclic }],
  ["nesting past the depth limit", { ...sampleEvent(), custom: { deep } }],
  ["a lone surrogate in a custom value", { ...sampleEvent(), custom: { note: "\udc00" } }],
  ["a lone surrogate in a custom key", { ...sampleEvent(), custom: { "k\ud800": 1 } }],
  ["a getter that throws", { ...sampleEvent(), custom: throwingGetter }],
  ["a null event", null],
  ["an array event", []],
  ["a revoked Proxy event", revoked.proxy],
  ["a Proxy event whose get trap throws", trapping],
];

describe("an event that is not JSON is a client error, and log() never throws", () => {
  it.each(BAD_EVENTS.map(([name, ev]) => ({ name, ev })))("$name", async ({ ev }) => {
    const s = await stub((res, req) => checkOrLog(res, req));
    const { client, logs } = newClient(s.url);
    const { error } = await outcome(() => client.check(ev as Event));
    expect(error).toBeInstanceOf(ConfigError);
    expect((error as Error).message).not.toContain("a secret from the getter");

    expect(() => client.log(ev as Event)).not.toThrow();
    expect(client.metrics().get("log_dropped_total", { reason: "invalid_event" })).toBe(1);
    expect(logs.count("warn")).toBe(1);
    expect(s.count()).toBe(0);
  });

  it("log() without an envelope (the collector could not run) is sent", async () => {
    const s = await stub((res, req) => accepted(res, req));
    const { client } = newClient(s.url);
    client.log({ userId: "u", ip: "203.0.113.1", method: "login" });
    expect(await waitFor(() => s.count() === 1)).toBe(true);
    expect(JSON.parse(s.requests()[0].text)).not.toHaveProperty("envelope");
  });

  it("log() never throws, whatever it is given", () => {
    const { client } = newClient("http://127.0.0.1:9");
    for (const ev of [undefined, 42, "event", Symbol("e"), () => 1]) {
      expect(() => client.log(ev as unknown as Event)).not.toThrow();
    }
    expect(client.metrics().get("log_dropped_total", { reason: "invalid_event" })).toBe(5);
  });
});

describe("timeouts", () => {
  it("refuses a timeout below 1 ms or past what a timer holds", () => {
    for (const o of [
      { checkTimeoutMs: 0 },
      { logTimeoutMs: 0 },
      { checkTimeoutMs: 0.5 },
      { logTimeoutMs: -1 },
      { checkTimeoutMs: 2147483648 },
      { logTimeoutMs: 2 ** 40 },
      { logRetryBaseMs: 2147483648 },
    ]) {
      expect(() => new Client({ baseUrl: "http://localhost:8080", apiKey: TEST_API_KEY, ...o }), JSON.stringify(o)).toThrow(
        ConfigError,
      );
    }
  });

  it("takes the smallest valid options", () => {
    const { client } = newClient("http://localhost:8080", {
      checkTimeoutMs: 1,
      logTimeoutMs: 1,
      logQueueCapacity: 1,
      logMaxRetries: 0,
      logRetryBaseMs: 0,
    });
    expect(client).toBeInstanceOf(Client);
  });

  it("the check deadline covers a body that dribbles: the check fails open within the timeout", async () => {
    const s = await stub((res) => dribble(res, 200, JSON_HEADERS, " ", 20));
    const { client, logs } = newClient(s.url, { checkTimeoutMs: 200 });
    const start = performance.now();
    const result = await client.check(sampleEvent());
    const took = performance.now() - start;
    expect(result.failedOpen).toBe(true);
    expect(logs.failedOpenTypes()).toEqual(["TimeoutError"]);
    expect(took).toBeGreaterThanOrEqual(195);
    expect(took).toBeLessThan(300);
  });

  it("the check deadline covers headers that never come", async () => {
    const s = await stub(() => {
      // Never answers.
    });
    const { client, logs } = newClient(s.url, { checkTimeoutMs: 200 });
    const start = performance.now();
    const result = await client.check(sampleEvent());
    expect(result.failedOpen).toBe(true);
    expect(performance.now() - start).toBeLessThan(300);
    expect(logs.failedOpenTypes()).toEqual(["TimeoutError"]);
  });

  it("a log attempt's deadline covers the body too", async () => {
    const s = await stub((res) => dribble(res, 202, JSON_HEADERS, " ", 20));
    const { client } = newClient(s.url, { logTimeoutMs: 200 });
    const start = performance.now();
    client.log(sampleEvent());
    await client.close(2);
    // A 2xx is sent whatever its body: no drop and no retry.
    expect(dropped(client.metrics())).toBe(0);
    expect(s.count()).toBe(1);
    expect(performance.now() - start).toBeLessThan(400);
  });
});

describe("redirects are never followed", () => {
  it("check raises REDIRECT_REFUSED with the hint, log drops it as rejected, and the target gets nothing", async () => {
    const other = await stub((res, req) => verdict(res, req, "block"));
    for (const status of [301, 302, 303, 307, 308]) {
      const s = await stub((res, req) => answer(res, status, { Location: other.url + req.path }, ""));
      const { client } = newClient(s.url, { logRetryBaseMs: 1 });
      const { error } = await outcome(() => client.check(sampleEvent()));
      expect(error, String(status)).toBeInstanceOf(ServerError);
      const se = error as ServerError;
      expect([se.statusCode, se.code, se.hint]).toEqual([status, "REDIRECT_REFUSED", BASE_URL_HINT]);
      expect(se.message).not.toContain(other.url);
      client.log(sampleEvent());
      expect(await waitFor(() => dropped(client.metrics()) === 1)).toBe(true);
      expect(client.metrics().get("log_dropped_total", { reason: "rejected" })).toBe(1);
      expect(s.count()).toBe(2);
    }
    expect(other.count()).toBe(0);
  });

  it("a redirect with an endless body is refused at once, its body capped", async () => {
    const big = Buffer.alloc(16 * 1024, "x");
    const s = await stub((res) => dribble(res, 307, { Location: "/elsewhere" }, big, 1));
    const { client } = newClient(s.url, { checkTimeoutMs: 1000 });
    const start = performance.now();
    const { error } = await outcome(() => client.check(sampleEvent()));
    expect((error as ServerError).code).toBe("REDIRECT_REFUSED");
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe("the answer body is capped at 64 KiB", () => {
  it("an endless 2xx fails open as malformed without reading it all", async () => {
    const big = Buffer.alloc(16 * 1024, " ");
    const s = await stub((res) => dribble(res, 200, JSON_HEADERS, big, 1));
    const { client, logs } = newClient(s.url, { checkTimeoutMs: 2000 });
    const start = performance.now();
    const result = await client.check(sampleEvent());
    expect(result.failedOpen).toBe(true);
    expect(logs.failedOpenTypes()).toEqual(["MalformedResponse"]);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  it("an endless 4xx raises with an empty code", async () => {
    const big = Buffer.alloc(16 * 1024, "{");
    const s = await stub((res) => dribble(res, 400, JSON_HEADERS, big, 1));
    const { client } = newClient(s.url, { checkTimeoutMs: 2000 });
    const { error } = await outcome(() => client.check(sampleEvent()));
    expect(error).toBeInstanceOf(ServerError);
    expect((error as ServerError).code).toBe("");
    expect((error as ServerError).statusCode).toBe(400);
  });
});

describe("close()", () => {
  it("interrupts a backoff wait", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 503, "UNAVAILABLE", "down"));
    const { client, logs } = newClient(s.url, { logRetryBaseMs: 30_000 });
    client.log(sampleEvent());
    // The retry's DEBUG line comes right before its backoff wait.
    expect(await waitFor(() => logs.entries.some((e) => e.msg.endsWith("log attempt failed; retrying")))).toBe(true);
    const start = performance.now();
    await client.close(0.2);
    const took = performance.now() - start;
    expect(took).toBeGreaterThanOrEqual(190);
    expect(took).toBeLessThan(400);
    expect(client.metrics().get("log_dropped_total", { reason: "closed" })).toBe(1);
    expect(s.count()).toBe(1);
  });

  it("aborts the attempt in flight at its deadline", async () => {
    const s = await stub(() => {
      // Never answers.
    });
    const { client } = newClient(s.url, { logTimeoutMs: 30_000 });
    client.log(sampleEvent());
    expect(await waitFor(() => s.count() === 1)).toBe(true);
    const start = performance.now();
    await client.close(0.1);
    expect(performance.now() - start).toBeLessThan(300);
    expect(client.metrics().get("log_dropped_total", { reason: "closed" })).toBe(1);
    expect(client.metrics().get("log_dropped_total", { reason: "retry_exhausted" })).toBe(0);
  });

  it("keeps delivering until the queue is empty when the deadline allows it", async () => {
    const s = await stub((res, req, n) => {
      if (n === 1) errorAnswer(res, req, 503, "UNAVAILABLE", "down");
      else accepted(res, req);
    });
    const { client } = newClient(s.url, { logRetryBaseMs: 50 });
    client.log(sampleEvent());
    client.log(sampleEvent());
    await client.close(2);
    expect(s.count()).toBe(3);
    expect(dropped(client.metrics())).toBe(0);
  });
});

/**
 * A child process that uses the client and then closes it must exit at once:
 * close() leaves no timer and no handle of its own behind, so the process
 * exits as soon as close() has resolved.
 */
describe("the process exits right after close()", () => {
  let dir: string;
  const here = path.dirname(fileURLToPath(import.meta.url));

  beforeAll(() => {
    // The client's sources, transpiled as they are (no bundling), so the
    // child runs this checkout's code with plain node.
    dir = mkdtempSync(path.join(os.tmpdir(), "sg-oss-node-exit-"));
    const src = path.join(here, "..", "src");
    mkdirSync(path.join(dir, "src"));
    for (const f of readdirSync(src).filter((n) => n.endsWith(".ts"))) {
      const out = ts.transpileModule(readFileSync(path.join(src, f), "utf8"), {
        compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
      });
      writeFileSync(path.join(dir, "src", f.replace(/\.ts$/, ".js")), out.outputText);
    }
    writeFileSync(path.join(dir, "package.json"), '{"type":"module"}\n');
    writeFileSync(
      path.join(dir, "child.js"),
      `import { Client, NoopLogger } from "./src/index.js";
const cfg = JSON.parse(process.argv[2]);
const client = new Client({ baseUrl: cfg.baseUrl, apiKey: "${TEST_API_KEY}", logger: new NoopLogger(), ...cfg.options });
const ev = { userId: "u", ip: "203.0.113.1", method: "login" };
if (cfg.check) await client.check(ev);
for (let i = 0; i < (cfg.logs ?? 0); i += 1) client.log(ev);
if (cfg.settleMs) await new Promise((r) => setTimeout(r, cfg.settleMs));
// Wait until the test ends standard input, which it does once the stub has
// answered every request, so that close() has nothing to deliver, however
// busy the host is.
if (cfg.waitRelease) {
  await new Promise((r) => process.stdin.on("end", r).resume());
  process.stdin.destroy();
}
const t0 = performance.now();
await (cfg.closeS === undefined ? client.close() : client.close(cfg.closeS));
process.stdout.write(JSON.stringify({ closeMs: performance.now() - t0, metrics: client.metrics().snapshotFlat() }) + "\\n");
`,
    );
  });

  afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  /** Run the child; with `release`, the child waits before close() until `release` has resolved. */
  function runChild(
    cfg: Record<string, unknown>,
    release?: () => Promise<unknown>,
  ): Promise<{ closeMs: number; exitMs: number; metrics: Record<string, number> }> {
    return new Promise((resolve, reject) => {
      const env = { ...process.env };
      for (const k of Object.keys(env)) if (/proxy/i.test(k)) delete env[k];
      const arg = JSON.stringify({ ...cfg, waitRelease: release !== undefined });
      const child = spawn(process.execPath, [path.join(dir, "child.js"), arg], {
        env,
        stdio: ["pipe", "pipe", "pipe"],
      });
      child.stdin.on("error", () => undefined);
      void (release?.() ?? Promise.resolve()).finally(() => child.stdin.end());
      let out = "";
      let err = "";
      let printedAt = 0;
      child.stdout.on("data", (d: Buffer) => {
        out += d.toString();
        if (out.includes("\n") && printedAt === 0) printedAt = performance.now();
      });
      child.stderr.on("data", (d: Buffer) => (err += d.toString()));
      const kill = setTimeout(() => child.kill("SIGKILL"), 20_000);
      child.on("exit", (code) => {
        clearTimeout(kill);
        const exitAt = performance.now();
        if (code !== 0 || printedAt === 0) {
          reject(new Error(`child exited ${String(code)}: ${err}${out}`));
          return;
        }
        const r = JSON.parse(out.trim()) as { closeMs: number; metrics: Record<string, number> };
        resolve({ ...r, exitMs: exitAt - printedAt });
      });
    });
  }

  it("after a check and delivered logs, with the default close() deadline", async () => {
    const s = await stub((res, req) => checkOrLog(res, req));
    const r = await runChild({ baseUrl: s.url, check: true, logs: 3 }, () => waitFor(() => s.count() === 4, 10_000));
    expect(s.count()).toBe(4);
    // No check failed open and no log was dropped.
    expect(r.metrics).toEqual({});
    expect(r.closeMs).toBeLessThan(100);
    expect(r.exitMs).toBeLessThan(500);
  });

  it("with a log delivered while close() waits, under the default deadline", async () => {
    const s = await stub((res, req) => {
      setTimeout(() => accepted(res, req), 150);
    });
    const r = await runChild({ baseUrl: s.url, logs: 1 });
    expect(s.count()).toBe(1);
    expect(r.metrics).toEqual({});
    expect(r.closeMs).toBeGreaterThanOrEqual(100);
    expect(r.closeMs).toBeLessThan(1000);
    expect(r.exitMs).toBeLessThan(500);
  });

  it("with a log waiting in a long backoff", async () => {
    const s = await stub((res, req) => errorAnswer(res, req, 503, "UNAVAILABLE", "down"));
    const r = await runChild({ baseUrl: s.url, logs: 1, settleMs: 100, closeS: 0.2, options: { logRetryBaseMs: 30_000 } });
    expect(r.metrics['log_dropped_total{reason="closed"}']).toBe(1);
    expect(r.closeMs).toBeLessThan(400);
    expect(r.exitMs).toBeLessThan(500);
  });

  it("with a log attempt in flight to a server that never answers", async () => {
    const s = await stub(() => {
      // Never answers.
    });
    const r = await runChild({ baseUrl: s.url, logs: 2, settleMs: 100, closeS: 0.2, options: { logTimeoutMs: 30_000 } });
    expect(r.metrics['log_dropped_total{reason="closed"}']).toBe(2);
    expect(r.closeMs).toBeLessThan(400);
    expect(r.exitMs).toBeLessThan(500);
  });
});
