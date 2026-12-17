import { afterEach, describe, expect, it, vi } from "vitest";

import { Client, ConsoleLogger, NoopLogger, SDK_VERSION } from "../src/index.js";
import type { Logger } from "../src/index.js";
import { formatLine } from "../src/logger.js";
import { dropped } from "./contract.js";
import { CapturingLogger, closedPortUrl, errorAnswer, outcome, sampleEvent, stub, verdict, waitFor } from "./helpers.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("logging", () => {
  it("logs the server's origin once at INFO", async () => {
    for (const [baseUrl, origin] of [
      ["http://127.0.0.1:8080/sg/", "http://127.0.0.1:8080"],
      ["https://sg.example.com/prefix", "https://sg.example.com:443"],
      ["http://sg.example.com", "http://sg.example.com:80"],
      ["http://[::1]:8080", "http://[::1]:8080"],
      ["HTTP://SG.Example.COM:9000", "http://sg.example.com:9000"],
    ]) {
      const logs = new CapturingLogger();
      const client = new Client({ baseUrl, apiKey: "sgk_test-placeholder", logger: logs });
      expect(logs.entries).toEqual([
        { level: "info", msg: "signalgate-oss: client ready", fields: { server: origin, version: SDK_VERSION } },
      ]);
      await client.close();
    }
  });

  /** Spy on both standard streams and every console method; nothing reaches the terminal. */
  function spyOutput(): { stdout: string[]; stderr: string[]; console: string[] } {
    const out = { stdout: [] as string[], stderr: [] as string[], console: [] as string[] };
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
      out.stdout.push(String(chunk));
      return true;
    });
    vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
      out.stderr.push(String(chunk));
      return true;
    });
    for (const m of ["log", "info", "debug", "warn", "error"] as const) {
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
        out.console.push(`${m}: ${args.map(String).join(" ")}`);
      });
    }
    return out;
  }

  it("the default logger writes every level to standard error, nothing to standard output, debug off", async () => {
    const s = await stub((res, req) => verdict(res, req, "dry_run_block", "ENVELOPE_MISSING"));
    const down = await closedPortUrl();
    const out = spyOutput();
    const client = new Client({ baseUrl: s.url, apiKey: "sgk_test-placeholder" });
    await client.check(sampleEvent());
    await client.check(sampleEvent());
    const failing = new Client({ baseUrl: down, apiKey: "sgk_test-placeholder" });
    expect((await failing.check(sampleEvent())).failedOpen).toBe(true);
    await Promise.all([client.close(), failing.close()]);
    vi.restoreAllMocks();

    expect(out.stdout).toEqual([]);
    expect(out.console).toEqual([]);
    expect(out.stderr).toEqual([
      `INFO signalgate-oss: client ready server=${s.url} version=${SDK_VERSION}\n`,
      expect.stringMatching(/^WARN signalgate-oss: check answered with an envelope_error; .* envelope_error=ENVELOPE_MISSING /),
      `INFO signalgate-oss: client ready server=${down} version=${SDK_VERSION}\n`,
    ]);
  });

  it("a new Client writes nothing to standard output", async () => {
    const out = spyOutput();
    const client = new Client({ baseUrl: "http://127.0.0.1:9", apiKey: "sgk_test-placeholder" });
    await client.close();
    vi.restoreAllMocks();
    expect(out.stdout).toEqual([]);
    expect(out.console).toEqual([]);
    expect(out.stderr).toHaveLength(1);
  });

  it("with { debug: true } the default logger writes DEBUG lines to standard error too", () => {
    const out = spyOutput();
    new ConsoleLogger().debug("hidden");
    new ConsoleLogger({ debug: true }).debug("shown", { a: 1 });
    new ConsoleLogger().error("bad", { why: "two words" });
    vi.restoreAllMocks();
    expect(out.stdout).toEqual([]);
    expect(out.stderr).toEqual(["DEBUG shown a=1\n", 'ERROR bad why="two words"\n']);
  });

  it("ConsoleLogger writes DEBUG only when asked, to the console it was given", () => {
    const lines: string[] = [];
    const sink = {
      debug: (l: string) => lines.push(`D ${l}`),
      info: (l: string) => lines.push(`I ${l}`),
      warn: (l: string) => lines.push(`W ${l}`),
      error: (l: string) => lines.push(`E ${l}`),
    };
    new ConsoleLogger({ console: sink }).debug("hidden");
    const l = new ConsoleLogger({ debug: true, console: sink });
    l.debug("shown", { a: 1 });
    l.error("bad", { why: "two words" });
    expect(lines).toEqual(["D shown a=1", 'E bad why="two words"']);
  });

  it("formats fields as key=value, quoting text with spaces, quotes or =", () => {
    expect(formatLine("m", { a: "x", b: 2, c: true, d: "a b", e: 'q"', f: "k=v", g: undefined })).toBe(
      'm a=x b=2 c=true d="a b" e="q\\"" f="k=v"',
    );
  });

  it("a logger that throws never reaches the caller", async () => {
    const boom = (): never => {
      throw new Error("logger down");
    };
    const failing: Logger = { debug: boom, info: boom, warn: boom, error: boom };
    const s = await stub((res, req, n) => {
      if (req.path.endsWith("/check")) verdict(res, req, "notify", "ENVELOPE_MISSING");
      else errorAnswer(res, req, n % 2 ? 422 : 503, "X", "y");
    });
    const client = new Client({ baseUrl: s.url, apiKey: "sgk_test-placeholder", logger: failing, logRetryBaseMs: 1 });
    const { value, error } = await outcome(() => client.check(sampleEvent()));
    expect(error).toBeUndefined();
    expect(value?.envelopeError).toBe("ENVELOPE_MISSING");
    client.log(sampleEvent());
    client.log({ ...sampleEvent(), custom: { f: () => 1 } });
    expect(await waitFor(() => dropped(client.metrics()) === 2)).toBe(true);
    await client.close();
  });

  it("NoopLogger silences the client", async () => {
    const out = spyOutput();
    const client = new Client({ baseUrl: "http://127.0.0.1:9", apiKey: "sgk_test-placeholder", logger: new NoopLogger() });
    await client.close();
    vi.restoreAllMocks();
    expect([...out.stdout, ...out.stderr, ...out.console]).toEqual([]);
  });
});
