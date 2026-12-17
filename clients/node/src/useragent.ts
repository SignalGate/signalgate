/**
 * The identifying constants of this client and its User-Agent.
 */

import os from "node:os";

export const SDK_NAME = "signalgate-oss-node";

/**
 * The release version of this package, the same for every component of a
 * SignalGate Open Source release (it equals `version` in package.json).
 */
export const SDK_VERSION = "0.1.0-rc.1"; // set by make set-version

/**
 * The User-Agent every request carries:
 * `signalgate-oss-node/<version> (node/<node_version>; <os>)`. The API key is
 * never embedded here.
 */
export function userAgent(): string {
  return `${SDK_NAME}/${SDK_VERSION} (node/${process.versions.node}; ${os.platform()})`;
}
