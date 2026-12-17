import { readFileSync } from "node:fs";
import os from "node:os";

import { describe, expect, it } from "vitest";

import { API_VERSION, SDK_NAME, SDK_VERSION, userAgent } from "../src/index.js";

function readJSON(name: string): Record<string, unknown> {
  return JSON.parse(readFileSync(new URL(`../${name}`, import.meta.url), "utf8")) as Record<string, unknown>;
}

const pkg = readJSON("package.json");
const lock = readJSON("package-lock.json");

/**
 * One version: SDK_VERSION, package.json and the lockfile carry the same
 * release value (0.0.0 until the first release commit, whose
 * make set-version writes the release into every declaration). The parity
 * of all six manifests of the repository is the release reader's.
 */
describe("version parity", () => {
  it("SDK_VERSION equals package.json's version and the lockfile's", () => {
    expect(pkg.version).toBe(SDK_VERSION);
    expect(lock.version).toBe(SDK_VERSION);
    expect((lock.packages as Record<string, { version?: string }>)[""].version).toBe(SDK_VERSION);
  });

  it("the version is a release version: MAJOR.MINOR.PATCH with an optional pre-release", () => {
    expect(SDK_VERSION).toMatch(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/);
  });

  it("the package is @signalgate/oss-node, private until the release, for Node 20 and later", () => {
    expect(pkg.name).toBe("@signalgate/oss-node");
    expect(lock.name).toBe(pkg.name);
    expect((lock.packages as Record<string, { name?: string }>)[""].name).toBe(pkg.name);
    expect(pkg.private).toBe(true);
    expect(pkg.engines).toEqual({ node: ">=20" });
    expect(pkg.dependencies).toBeUndefined();
  });

  it("the User-Agent is signalgate-oss-node/<version> (node/<node version>; <os>)", () => {
    expect(SDK_NAME).toBe("signalgate-oss-node");
    expect(API_VERSION).toBe("v1");
    expect(userAgent()).toBe(`signalgate-oss-node/${SDK_VERSION} (node/${process.versions.node}; ${os.platform()})`);
  });
});
