/**
 * The T1 runner of this client: every scenario of t1-scenarios.v1.json
 * against a real `signalgate serve`.
 *
 * The repository's T1 harness (the Go test `TestClients_T1`, run by
 * `make test-clients-t1`) boots the server, makes the scenarios' tenant, key
 * and rule, resolves each scenario for this client (the server's base URL,
 * the API keys, freshly sealed envelopes, the user_id
 * `t1-node-<scenario>`) into a file, and runs
 * `vitest run --config vitest.t1.config.ts` from clients/node with
 * `SIGNALGATE_T1_SCENARIOS` naming it; afterwards it checks the rows the
 * server stored. The expectations are read here, from the fixture in place.
 *
 * The default suite (`vitest.config.ts`, which includes the `*.test.ts`
 * files under test/ only) never collects this file. Run without the
 * harness's file, every test fails rather than skips.
 */

import { appendFileSync, readFileSync } from "node:fs";

import { expect, it } from "vitest";

import { BASE_URL_HINT, Client } from "../../src/index.js";
import type { CheckResult } from "../../src/index.js";
import { checkOutcome, counterOutcome, fixtureEvent, loadT1, members, warnOutcome } from "../contract.js";
import type { Scenario } from "../contract.js";
import { CapturingLogger, outcome } from "../helpers.js";

const SCENARIOS_VAR = "SIGNALGATE_T1_SCENARIOS";
/**
 * The file this runner appends the name of each completed scenario to (one
 * per line, once every check of the scenario passed); the harness requires
 * every scenario of the fixture there, in its order, so a scenario skipped or
 * left out fails the run.
 */
const RESULTS_VAR = "SIGNALGATE_T1_RESULTS";

const T1 = loadT1();

interface Resolved {
  name: string;
  base_url: string;
  api_key: string;
  event: Record<string, unknown>;
}

let cache: Map<string, Resolved> | undefined;

/**
 * The harness's file: for each scenario of the fixture, in its order, the
 * client's base URL and API key and the event, every directive replaced by
 * its value.
 */
function resolved(): Map<string, Resolved> {
  if (cache) return cache;
  const file = process.env[SCENARIOS_VAR];
  if (!file) {
    throw new Error(
      `${SCENARIOS_VAR} is not set: this runner is started by the T1 harness (make test-clients-t1), which boots a real signalgate serve and resolves the scenarios for it`,
    );
  }
  const f = members(JSON.parse(readFileSync(file, "utf8")) as unknown, file, ["contract", "version", "lang", "scenarios"]);
  if (f.contract !== "client-t1-resolved" || f.version !== 1 || f.lang !== "node") {
    throw new Error(`${file}: ${String(f.contract)} ${String(f.version)} for ${String(f.lang)}`);
  }
  const list = (f.scenarios as unknown[]).map(
    (s, k) => members(s, `scenarios[${k}]`, ["name", "base_url", "api_key", "event"]) as unknown as Resolved,
  );
  const names = T1.scenarios.map((s) => s.name);
  const got = list.map((s) => s.name);
  if (JSON.stringify(got) !== JSON.stringify(names)) {
    throw new Error(`the resolved scenarios ${JSON.stringify(got)} are not the fixture's ${JSON.stringify(names)}`);
  }
  cache = new Map(list.map((s) => [s.name, s]));
  return cache;
}

/**
 * The scenario's calls on a fresh client, closed with a 2 s deadline at once
 * (so a log is delivered by close()'s drain, not by a wait before it), then
 * each outcome, the WARN lines and the two counters after close(), summed
 * over the calls, compared with the fixture's expectation: a sent log has no
 * drop, and the harness checks the rows the server stored.
 */
it.each(T1.scenarios.map((sc) => ({ name: sc.name, sc })))("$name", async ({ sc }: { sc: Scenario }) => {
  const results = process.env[RESULTS_VAR];
  if (!results) throw new Error(`${RESULTS_VAR} is not set: the T1 harness names the file of completed scenarios`);
  const r = resolved().get(sc.name)!;
  const ev = fixtureEvent(r.event, new Date());
  for (const text of [ev.userId, ev.envelope ?? ""]) {
    expect(text.startsWith("$") || text.includes("$lang"), `unresolved directive ${text}`).toBe(false);
  }
  expect(ev.userId.startsWith("t1-node-"), ev.userId).toBe(true);
  const calls = sc.calls ?? 1;

  const logs = new CapturingLogger();
  const client = new Client({ baseUrl: r.base_url, apiKey: r.api_key, logger: logs });
  const errs: string[] = [];
  let first = -1;
  try {
    for (let k = 0; k < calls; k += 1) {
      if (sc.call === "check") {
        const o = await outcome<CheckResult>(() => client.check(ev));
        errs.push(...checkOutcome(sc.expect, BASE_URL_HINT, o.value, o.error).map((e) => `call ${k + 1}: ${e}`));
      } else {
        client.log(ev);
      }
      if (first < 0) first = logs.count("warn");
    }
  } finally {
    await client.close(2);
  }
  const m = client.metrics();
  errs.push(...counterOutcome(sc.call, sc.expect, m, calls).map((e) => `after close(2): ${e}`));
  const n = logs.count("warn");
  if (sc.call === "log") first = n;
  errs.push(...warnOutcome(sc.expect.warn, first, n));
  expect([...errs, ...(errs.length ? logs.lines() : [])]).toEqual([]);
  appendFileSync(results, `${sc.name}\n`, { mode: 0o600 });
});
