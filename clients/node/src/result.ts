/** The verdict of `check()` and the actions a server of this version answers. */

export const ACTION_ALLOW = "allow";
export const ACTION_DRY_RUN_BLOCK = "dry_run_block";
export const ACTION_BLOCK = "block";

/**
 * A verdict of the server. Only `block` blocks; a value this client does not
 * know (from a later server) is passed through verbatim with a warning and
 * does not block.
 */
// `string & {}` keeps editor completion for the three known values.
export type Action = typeof ACTION_ALLOW | typeof ACTION_DRY_RUN_BLOCK | typeof ACTION_BLOCK | (string & {});

const KNOWN_ACTIONS: ReadonlySet<string> = new Set([ACTION_ALLOW, ACTION_DRY_RUN_BLOCK, ACTION_BLOCK]);

/** Whether `action` is one of the actions of this version. */
export function isKnownAction(action: string): boolean {
  return KNOWN_ACTIONS.has(action);
}

export interface CheckResultInit {
  readonly checkId?: string;
  readonly action: string;
  readonly envelopeError?: string;
  readonly processingTimeUs?: number;
  readonly requestId?: string;
  readonly failedOpen?: boolean;
}

/** The verdict returned by `check()`. Immutable. */
export class CheckResult {
  /**
   * The server's UUIDv7 id of this check (the id the admin plane's explain
   * route takes); `undefined` when the client failed open.
   */
  readonly checkId: string | undefined;
  /** The verdict, verbatim. */
  readonly action: Action;
  /**
   * The server's code for an envelope it could not use (e.g.
   * `ENVELOPE_MISSING`); `undefined` when the envelope was fine. The verdict
   * is then the tenant's `invalid_envelope_action`, or a stricter one from a
   * rule on request fields (`ip`, `method`, `tenant_id`, `user_id`).
   */
  readonly envelopeError: string | undefined;
  /** The server's processing time in microseconds; `undefined` when the answer carries none. */
  readonly processingTimeUs: number | undefined;
  /** The `X-Request-Id` header of the server's answer; `undefined` when there was none. */
  readonly requestId: string | undefined;
  /**
   * True only for an allow the client made up because the server could not
   * give a verdict (a timeout, no connection, a 5xx or a malformed answer).
   * Never read from the wire.
   */
  readonly failedOpen: boolean;

  constructor(init: CheckResultInit) {
    this.checkId = init.checkId;
    this.action = init.action;
    this.envelopeError = init.envelopeError === "" ? undefined : init.envelopeError;
    this.processingTimeUs = init.processingTimeUs;
    this.requestId = init.requestId === "" ? undefined : init.requestId;
    this.failedOpen = init.failedOpen ?? false;
    Object.freeze(this);
  }

  /** Whether the verdict blocks: only `block` does. */
  isBlock(): boolean {
    return this.action === ACTION_BLOCK;
  }
}
