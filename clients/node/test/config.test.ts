import { describe, expect, it } from "vitest";

import { Client, ConfigError } from "../src/index.js";
import type { ClientOptions } from "../src/index.js";
import { TEST_API_KEY, checkOrLog, newClient, sampleEvent, stub, waitFor } from "./helpers.js";

const BASE = "http://localhost:8080";

/**
 * Constructor validation: every bad option throws a ConfigError
 * synchronously, before any I/O.
 */
describe("constructor validation", () => {
  it("throws ConfigError for an empty apiKey", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: "" })).toThrow(ConfigError);
  });

  it("throws ConfigError for an apiKey that is not visible ASCII, without repeating it", () => {
    for (const apiKey of ["sgk_with space", "sgk_tab\t", "sgk_nl\n", "sgk_é", " "]) {
      let err: unknown;
      try {
        new Client({ baseUrl: BASE, apiKey });
      } catch (e) {
        err = e;
      }
      expect(err, JSON.stringify(apiKey)).toBeInstanceOf(ConfigError);
      expect((err as Error).message).not.toContain(apiKey.trim() || "\u0000");
    }
    expect(() => new Client({ baseUrl: BASE, apiKey: undefined } as unknown as ClientOptions)).toThrow(ConfigError);
  });

  it("takes any visible ASCII key as it is", () => {
    const { client } = newClient(BASE, { apiKey: "key_of_another_product_0123456789" });
    expect(client).toBeInstanceOf(Client);
  });

  it("throws ConfigError for a negative checkTimeoutMs", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, checkTimeoutMs: -1 })).toThrow(ConfigError);
  });

  it("throws ConfigError for a negative logTimeoutMs", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, logTimeoutMs: -1 })).toThrow(ConfigError);
  });

  it("throws ConfigError for negative logMaxRetries", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, logMaxRetries: -1 })).toThrow(ConfigError);
  });

  it("throws ConfigError for a negative logRetryBaseMs", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, logRetryBaseMs: -1 })).toThrow(ConfigError);
  });

  it("throws ConfigError for a zero logQueueCapacity (must be at least 1)", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, logQueueCapacity: 0 })).toThrow(ConfigError);
  });

  it("throws ConfigError for a negative logQueueCapacity", () => {
    expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, logQueueCapacity: -5 })).toThrow(ConfigError);
  });

  it("throws ConfigError for options of the wrong type", () => {
    const bad: Array<Partial<Record<keyof ClientOptions, unknown>>> = [
      { checkTimeoutMs: "100" },
      { checkTimeoutMs: 1.5 },
      { checkTimeoutMs: Number.NaN },
      { logQueueCapacity: Number.POSITIVE_INFINITY },
      { logMaxRetries: true },
      { failOpen: "false" },
      { failOpen: null },
      { checkTimeoutMs: null },
      { transport: null },
      { logger: null },
      { transport: {} },
      { logger: { info() {} } },
    ];
    for (const o of bad) {
      expect(() => new Client({ baseUrl: BASE, apiKey: TEST_API_KEY, ...o } as ClientOptions), JSON.stringify(o)).toThrow(
        ConfigError,
      );
    }
    expect(() => new Client(undefined as unknown as ClientOptions)).toThrow(ConfigError);
  });
});

/**
 * The server URL is required: there is no default host and no environment
 * variable to fall back to, so a missing or invalid `baseUrl` is a ConfigError.
 */
describe("baseUrl (required)", () => {
  it("throws ConfigError when baseUrl is missing or blank", () => {
    expect(() => new Client({ apiKey: TEST_API_KEY } as unknown as ClientOptions)).toThrow(ConfigError);
    expect(() => new Client({ baseUrl: "", apiKey: TEST_API_KEY })).toThrow(ConfigError);
    expect(() => new Client({ baseUrl: "   ", apiKey: TEST_API_KEY })).toThrow(ConfigError);
  });

  it("names the option when another spelling was passed", () => {
    for (const o of [{ baseURL: BASE }, { base_url: BASE }]) {
      expect(() => new Client({ apiKey: TEST_API_KEY, ...o } as unknown as ClientOptions)).toThrow(/spelled baseUrl/);
    }
  });

  it("throws ConfigError for a baseUrl that is not an absolute http(s) URL", () => {
    for (const baseUrl of [
      "localhost:8080",
      "ftp://localhost:8080",
      "/check",
      "http:localhost:8080",
      "http:/localhost:8080",
      "http://",
      "http://localhost:8080?x=1",
      "http://localhost:8080?",
      "http://localhost:8080#frag",
      "http://localhost:8080#",
      "http://local\thost:8080",
      "http://local\nhost:8080",
      "http://localhost:8080/a b",
      "http://localhost:8080\\x",
      "http://localhost:99999",
    ]) {
      expect(() => new Client({ baseUrl, apiKey: TEST_API_KEY }), JSON.stringify(baseUrl)).toThrow(ConfigError);
    }
  });

  it("routes check and log to <baseUrl>/v1/check and <baseUrl>/v1/log only", async () => {
    const s = await stub((res, req) => checkOrLog(res, req));
    for (const [suffix, prefix] of [
      ["", ""],
      ["/", ""],
      ["/sg//", "/sg"],
      ["/%40team/sg", "/%40team/sg"],
    ]) {
      const { client } = newClient(s.url + suffix);
      const before = s.count();
      await client.check(sampleEvent());
      client.log(sampleEvent());
      expect(await waitFor(() => s.count() === before + 2)).toBe(true);
      expect(s.requests().slice(before).map((r) => r.path)).toEqual([`${prefix}/v1/check`, `${prefix}/v1/log`]);
    }
  });
});
