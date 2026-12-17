/**
 * An envelope longer than the server accepts is replaced on the wire.
 *
 * The server bounds the envelope at 48 KiB and the whole body at 64 KiB:
 * sent as given, an envelope a browser made of about 64 KiB or more would get
 * the body refused with a 413 (`check()` rejects with a `ServerError`,
 * `log()` drops it as rejected), so the event would escape both its verdict
 * and its cohort. The client therefore measures the envelope as the body
 * carries it (the JSON string's content as `JSON.stringify` writes it, escapes
 * included and quotes excluded, in UTF-8 bytes) and replaces one longer than
 * 48 KiB by a fixed envelope one byte over the bound, which the server answers
 * as an envelope it cannot use: a verdict on `check()`, a stored event on
 * `log()`. Every case goes through the real transport to a stub with the
 * server's body cap.
 */

import { describe, expect, it } from "vitest";

import { ConfigError } from "../src/index.js";
import { dropped } from "./contract.js";
import type { StubRequest } from "./helpers.js";
import { checkOrLog, errorAnswer, newClient, outcome, sampleEvent, stub, waitFor } from "./helpers.js";

const MAX = 48 * 1024;
const OVERSIZED = `sgo1.${"A".repeat(MAX + 1 - 5)}`;
const SERVER_BODY_CAP = 64 * 1024;

const CASES: Array<[string, string, boolean]> = [
  ["exactly 48 KiB", `sgo1.${"A".repeat(MAX - 5)}`, false],
  ["one byte over", `sgo1.${"B".repeat(MAX + 1 - 5)}`, true],
  ["70,000 bytes", `sgo1.${"B".repeat(70_000 - 5)}`, true],
  ["50,000 NUL characters", "\u0000".repeat(50_000), true],
  ["two-byte characters at the bound", "é".repeat(MAX / 2), false],
  ["two-byte characters one over", `${"é".repeat(MAX / 2)}A`, true],
  ["four-byte characters at the bound", "😀".repeat(MAX / 4), false],
  ["escaped quotes at the bound", '"'.repeat(MAX / 2), false],
  ["escaped quotes over the bound", '"'.repeat(MAX / 2 + 1), true],
  // JSON.stringify writes U+2028 as it is (three bytes in UTF-8).
  ["line separators, not escaped", " ".repeat(MAX / 3), false],
  ["HTML characters, not escaped", "<".repeat(MAX), false],
];

/** The stub answers a body over the server's cap with its 413, any other with checkOrLog. */
function capped(res: Parameters<typeof checkOrLog>[0], req: StubRequest): void {
  if (req.body.length > SERVER_BODY_CAP) {
    errorAnswer(res, req, 413, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB");
  } else checkOrLog(res, req);
}

describe("the envelope bound", () => {
  it("the bound is 48 KiB and the replacement one byte over it", () => {
    expect(Buffer.byteLength(OVERSIZED)).toBe(MAX + 1);
  });

  /**
   * At or under the bound the envelope is sent as it is; over it, the body
   * carries the fixed oversized envelope (and stays under the 64 KiB body
   * cap), the call goes on (check() resolves to the server's verdict, log()
   * is delivered), and the replacement is warned once, naming the bound and
   * never the envelope.
   */
  const RUNS = CASES.flatMap(([name, envelope, replaced]) =>
    (["check", "log"] as const).map((route) => ({ name: `${route} / ${name}`, envelope, replaced, route })),
  );
  it.each(RUNS)(
    "$name",
    async ({ envelope, replaced, route }) => {
      const s = await stub(capped);
      const { client, logs } = newClient(s.url);
      const m = client.metrics();
      if (route === "check") {
        const r = await client.check(sampleEvent({ envelope }));
        expect(r.isBlock()).toBe(true);
        expect(r.failedOpen).toBe(false);
      } else {
        client.log(sampleEvent({ envelope }));
        expect(await waitFor(() => s.count() === 1, 5000)).toBe(true);
        await client.close(2);
        expect(dropped(m)).toBe(0);
      }
      const reqs = s.requests();
      expect(reqs).toHaveLength(1);
      if (replaced) expect(reqs[0].body.length).toBeLessThanOrEqual(SERVER_BODY_CAP);
      const sent = (JSON.parse(reqs[0].text) as { envelope: string }).envelope;
      expect(sent === (replaced ? OVERSIZED : envelope), `sent ${sent.length} characters`).toBe(true);
      const warned = logs.entries.filter((e) => e.level === "warn");
      expect(warned).toHaveLength(replaced ? 1 : 0);
      if (replaced) {
        expect(warned[0].msg).toContain("replaced by a fixed oversized one");
        expect(warned[0].fields).toEqual({ server: s.url, max_bytes: MAX });
        expect(logs.serialized()).not.toContain("BBBB");
      }
    },
  );

  it("every envelope is replaced, on both calls, and only the first is warned", async () => {
    const s = await stub(capped);
    const { client, logs } = newClient(s.url);
    const ev = sampleEvent({ envelope: "\u0000".repeat(50_000) });
    for (let i = 0; i < 2; i += 1) expect((await client.check(ev)).failedOpen).toBe(false);
    client.log(ev);
    expect(await waitFor(() => s.count() === 3, 5000)).toBe(true);
    const sent = s.requests().map((r) => (JSON.parse(r.text) as { envelope: string }).envelope === OVERSIZED);
    expect(sent).toEqual([true, true, true]);
    expect(logs.count("warn")).toBe(1);
  });

  it("a lone surrogate is a bad event at any length, never replaced", async () => {
    for (const envelope of ["sgo1.\uD800", `sgo1.${"\uD800".repeat(70_000)}`]) {
      const s = await stub(capped);
      const { client, logs } = newClient(s.url);
      const { error } = await outcome(() => client.check(sampleEvent({ envelope })));
      expect(error).toBeInstanceOf(ConfigError);
      client.log(sampleEvent({ envelope }));
      expect(client.metrics().get("log_dropped_total", { reason: "invalid_event" })).toBe(1);
      expect(logs.entries.filter((e) => e.msg.includes("replaced"))).toEqual([]);
      expect(s.count()).toBe(0);
    }
  });
});
