/**
 * Shared test infrastructure: a local `node:http` stub server (so every test
 * runs the real transport), a capturing logger, sample events and polling.
 * Stubs and clients started through these helpers are closed after each test.
 */

import http from "node:http";
import net from "node:net";

import { afterEach } from "vitest";

import { Client } from "../src/index.js";
import type { ClientOptions, Event, LogFields, Logger } from "../src/index.js";

/** The API key of every test client: a short placeholder, never a full-length credential. */
export const TEST_API_KEY = "sgk_test-placeholder";

/** The check_id of the stub's verdicts. */
export const TEST_CHECK_ID = "019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57";

export interface StubRequest {
  readonly method: string;
  /** The request target as sent (not decoded). */
  readonly path: string;
  /** Header names lower-cased, one value each. */
  readonly headers: Readonly<Record<string, string>>;
  /** Every header name as sent. */
  readonly headerNames: readonly string[];
  readonly body: Buffer;
  /** The body as UTF-8 text. */
  readonly text: string;
  /** The client's port of the connection. */
  readonly remotePort: number;
}

export type Handle = (res: http.ServerResponse, req: StubRequest, n: number) => void | Promise<void>;

/** A loopback HTTP/1.1 server that records each request and answers through `handle`. */
export class Stub {
  readonly url: string;
  readonly #server: http.Server;
  readonly #requests: StubRequest[] = [];

  private constructor(server: http.Server, url: string) {
    this.#server = server;
    this.url = url;
  }

  static start(handle: Handle): Promise<Stub> {
    return new Promise((resolve, reject) => {
      let stub: Stub | undefined;
      const server = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const headers: Record<string, string> = {};
          const names: string[] = [];
          for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
            names.push(req.rawHeaders[i]);
            headers[req.rawHeaders[i].toLowerCase()] = req.rawHeaders[i + 1];
          }
          const body = Buffer.concat(chunks);
          const r: StubRequest = {
            method: req.method ?? "",
            path: req.url ?? "",
            headers,
            headerNames: names,
            body,
            text: body.toString("utf8"),
            remotePort: req.socket.remotePort ?? 0,
          };
          stub!.#requests.push(r);
          Promise.resolve(handle(res, r, stub!.#requests.length)).catch((err: unknown) => {
            if (!res.headersSent) res.writeHead(500);
            res.end(String(err));
          });
        });
      });
      server.keepAliveTimeout = 5000;
      server.on("error", reject);
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address() as net.AddressInfo;
        stub = new Stub(server, `http://127.0.0.1:${addr.port}`);
        started.push(stub);
        resolve(stub);
      });
    });
  }

  requests(): StubRequest[] {
    return [...this.#requests];
  }

  count(): number {
    return this.#requests.length;
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      this.#server.close(() => resolve());
      this.#server.closeAllConnections();
    });
  }
}

const started: Stub[] = [];
const built: Client[] = [];

afterEach(async () => {
  const clients = built.splice(0);
  await Promise.all(clients.map((c) => c.close(1).catch(() => undefined)));
  const stubs = started.splice(0);
  await Promise.all(stubs.map((s) => s.close()));
});

/** Start a stub answering through `handle`; it is closed after the test. */
export function stub(handle: Handle): Promise<Stub> {
  return Stub.start(handle);
}

/** Answer with exactly `status`, `headers` and `body`. */
export function answer(
  res: http.ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string | Buffer,
): void {
  res.writeHead(status, { ...headers });
  res.end(body);
}

function jsonHeaders(req: StubRequest): Record<string, string> {
  return { "Content-Type": "application/json; charset=utf-8", "X-Request-Id": req.headers["x-request-id"] ?? "" };
}

/** Answer a check with `action`, echoing the request's X-Request-Id. */
export function verdict(res: http.ServerResponse, req: StubRequest, action: string, envelopeError?: string): void {
  const data: Record<string, unknown> = { check_id: TEST_CHECK_ID, action, processing_time_us: 812 };
  if (envelopeError) data.envelope_error = envelopeError;
  answer(res, 200, jsonHeaders(req), JSON.stringify({ ok: true, data }));
}

/** Answer a log with 202. */
export function accepted(res: http.ServerResponse, req: StubRequest): void {
  answer(res, 202, jsonHeaders(req), '{"ok":true}');
}

/** Answer `status` with a SignalGate error body. */
export function errorAnswer(
  res: http.ServerResponse,
  req: StubRequest,
  status: number,
  code: string,
  message: string,
  details?: unknown[],
): void {
  const error: Record<string, unknown> = { code, message, request_id: req.headers["x-request-id"] ?? "" };
  if (details) error.details = details;
  answer(res, status, jsonHeaders(req), JSON.stringify({ ok: false, error }));
}

/** Answer a check with block and a log with 202. */
export function checkOrLog(res: http.ServerResponse, req: StubRequest): void {
  if (req.path.endsWith("/check")) verdict(res, req, "block");
  else accepted(res, req);
}

/**
 * Write the status and headers, then `chunk` every `everyMs` until the
 * connection closes (an endless, dribbled body).
 */
export function dribble(
  res: http.ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  chunk: string | Buffer,
  everyMs: number,
): void {
  res.writeHead(status, { ...headers });
  res.flushHeaders();
  const timer = setInterval(() => {
    if (res.destroyed || res.writableEnded) {
      clearInterval(timer);
      return;
    }
    res.write(chunk);
  }, everyMs);
  res.on("close", () => clearInterval(timer));
}

/** An http URL on loopback where nothing listens. */
export function closedPortUrl(): Promise<string> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
}

export interface LogEntry {
  readonly level: "debug" | "info" | "warn" | "error";
  readonly msg: string;
  readonly fields: LogFields;
}

/** Records every log line. */
export class CapturingLogger implements Logger {
  readonly entries: LogEntry[] = [];

  debug(msg: string, fields?: LogFields): void {
    this.entries.push({ level: "debug", msg, fields: fields ?? {} });
  }
  info(msg: string, fields?: LogFields): void {
    this.entries.push({ level: "info", msg, fields: fields ?? {} });
  }
  warn(msg: string, fields?: LogFields): void {
    this.entries.push({ level: "warn", msg, fields: fields ?? {} });
  }
  error(msg: string, fields?: LogFields): void {
    this.entries.push({ level: "error", msg, fields: fields ?? {} });
  }

  count(level: LogEntry["level"]): number {
    return this.entries.filter((e) => e.level === level).length;
  }

  /** The `error_type` of each "check failed open" DEBUG line, in order. */
  failedOpenTypes(): unknown[] {
    return this.entries
      .filter((e) => e.level === "debug" && e.msg.endsWith("check failed open"))
      .map((e) => e.fields.error_type);
  }

  lines(): string[] {
    return this.entries.map((e) => `${e.level.toUpperCase()} ${e.msg} ${JSON.stringify(e.fields)}`);
  }

  /** Every entry serialized, for "never in any line" checks. */
  serialized(): string {
    return JSON.stringify(this.entries);
  }
}

/** Build a client with a capturing logger; it is closed after the test. */
export function newClient(
  baseUrl: string,
  options: Partial<ClientOptions> = {},
): { client: Client; logs: CapturingLogger } {
  const logs = new CapturingLogger();
  const client = new Client({ baseUrl, apiKey: TEST_API_KEY, logger: logs, ...options });
  built.push(client);
  return { client, logs };
}

/** A valid event with an envelope and a custom object. */
export function sampleEvent(changes: Partial<Record<keyof Event, unknown>> = {}): Event {
  return {
    userId: "u_123",
    ip: "203.0.113.42",
    method: "login",
    envelope: "sgo1.opaque-test-envelope",
    custom: { plan: "pro" },
    ...changes,
  } as Event;
}

/** Poll `predicate` every 2 ms until it holds or `timeoutMs` passed. */
export async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<boolean> {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, 2));
  }
  return predicate();
}

/** Run `fn` and resolve its outcome: the value or the error. */
export async function outcome<T>(fn: () => Promise<T>): Promise<{ value?: T; error?: unknown }> {
  try {
    return { value: await fn() };
  } catch (error) {
    return { error };
  }
}
