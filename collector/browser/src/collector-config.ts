// The collector config, `sgc1_` + unpadded base64url of the compact JSON
// {"v":1,"kid":"<16 lower-case hex>","spki":"<unpadded base64url SPKI DER>","cid":"<22-character collector_id>"}.
//
// It is public by design: it carries the public key that seals envelopes
// (the newest key of the server's keyring), that key's id and the tenant's
// collector_id. parseCollectorConfig accepts exactly the strings the server
// writes, with the server's checks: one spelling per config, an RSA-2048
// key, and kid = the first 8 bytes of SHA-256 over the SPKI DER.

import { decodeBase64url } from './crypto/base64url';
import { sha256 } from './crypto/sha256';
import { checkRSA2048SPKI } from './crypto/spki';

export const CONFIG_PREFIX = 'sgc1_';
export const CONFIG_VERSION = 1;
/** The longest config string read (an RSA-2048 config is about 630). */
export const CONFIG_MAX_LENGTH = 2048;
/** The key id is the first KID_BYTES bytes of SHA-256(SPKI DER). */
export const KID_BYTES = 8;

/** A decoded collector config. */
export interface CollectorConfig {
  /** The key id, 8 bytes. */
  kid: Uint8Array;
  /** The key id as 16 lower-case hex characters. */
  kidHex: string;
  /** The RSA-2048 public key, SPKI DER. */
  spki: Uint8Array;
  /** The tenant's collector_id, 22 characters. */
  cid: string;
}

/** The error of a malformed config; its message never repeats the config. */
export class CollectorConfigError extends TypeError {
  constructor(reason: string) {
    super(`[SignalGate OSS] config: ${reason}`);
    this.name = 'CollectorConfigError';
  }
}

const KID_PATTERN = /^[0-9a-f]{16}$/;
const MEMBERS = ['v', 'kid', 'spki', 'cid'] as const;
type Member = (typeof MEMBERS)[number];
const NOT_THE_OBJECT = 'not the JSON object {v, kid, spki, cid}';

function hex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

// The top-level members of a JSON object text, in source order: each name
// (unescaped) with the source text of its value. The text must already have
// passed JSON.parse as an object, so the scan needs no error handling.
function objectMembers(text: string): [string, string][] {
  const ws = (i: number) => {
    while (i < text.length && ' \t\n\r'.includes(text[i])) i++;
    return i;
  };
  const endOfString = (i: number) => {
    for (i++; text[i] !== '"'; i++) if (text[i] === '\\') i++;
    return i + 1;
  };
  const endOfValue = (i: number) => {
    if (text[i] === '"') return endOfString(i);
    if (text[i] === '{' || text[i] === '[') {
      let depth = 0;
      for (;;) {
        const c = text[i];
        if (c === '"') {
          i = endOfString(i);
          continue;
        }
        if (c === '{' || c === '[') depth++;
        else if ((c === '}' || c === ']') && --depth === 0) return i + 1;
        i++;
      }
    }
    while (i < text.length && !',}] \t\n\r'.includes(text[i])) i++;
    return i;
  };
  const members: [string, string][] = [];
  let i = ws(ws(0) + 1); // past '{'
  while (text[i] !== '}') {
    const nameEnd = endOfString(i);
    const name = JSON.parse(text.slice(i, nameEnd)) as string;
    const valueStart = ws(ws(nameEnd) + 1); // past ':'
    const valueEnd = endOfValue(valueStart);
    members.push([name, text.slice(valueStart, valueEnd)]);
    i = ws(valueEnd);
    if (text[i] === ',') i = ws(i + 1);
  }
  return members;
}

// parseObject returns the members of a JSON object text, or null when the
// text is not exactly one JSON object.
function parseObject(text: string): [string, string][] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  return objectMembers(text);
}

// versionFirst returns the source text of the member named exactly "v" (the
// last one, as a JSON decoder keeps) when it is a number literal: the server
// reads the version first, whatever the other members, so a config of
// another version is refused as "unsupported", not as malformed.
function versionFirst(members: [string, string][]): string | null {
  let literal: string | null = null;
  for (const [name, value] of members) if (name === 'v') literal = value;
  return literal !== null && /^[-0-9]/.test(literal) ? literal : null;
}

// memberOf maps a member name to the config member it decodes into: the
// server's JSON decoder matches names without regard to case (the canonical
// check then refuses any other spelling).
function memberOf(name: string): Member | undefined {
  return MEMBERS.find((m) => name.toLowerCase() === m || name.toUpperCase() === m.toUpperCase());
}

const NUMBER_LITERAL = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?$/;

/** kidOf returns the key id of an SPKI DER key. */
export function kidOf(spki: Uint8Array): Uint8Array {
  return sha256(spki).slice(0, KID_BYTES);
}

/**
 * validCollectorID reports whether s is a collector_id: 16 bytes in
 * unpadded base64url, 22 characters, with no stray bits.
 */
export function validCollectorID(s: unknown): s is string {
  if (typeof s !== 'string' || s.length !== 22) return false;
  const b = decodeBase64url(s);
  return b !== null && b.length === 16;
}

/**
 * parseCollectorConfig decodes and checks a collector config string, and
 * throws a CollectorConfigError naming the first problem.
 */
export function parseCollectorConfig(config: unknown): CollectorConfig {
  if (typeof config !== 'string') {
    throw new CollectorConfigError('required: pass the sgc1_ collector config your server prints');
  }
  if (!config.startsWith(CONFIG_PREFIX)) {
    throw new CollectorConfigError(`it must start with ${CONFIG_PREFIX}`);
  }
  if (config.length > CONFIG_MAX_LENGTH) {
    throw new CollectorConfigError(`longer than ${CONFIG_MAX_LENGTH} characters`);
  }
  const raw = decodeBase64url(config.slice(CONFIG_PREFIX.length));
  if (raw === null) {
    throw new CollectorConfigError(`the part after ${CONFIG_PREFIX} is not unpadded base64url`);
  }
  // The version first, whatever the other members (see versionFirst).
  let latin1 = '';
  for (const b of raw) latin1 += String.fromCharCode(b);
  const probe = parseObject(latin1);
  const early = probe && versionFirst(probe);
  if (early !== null && early !== String(CONFIG_VERSION)) {
    throw new CollectorConfigError(`unsupported version: this collector reads v ${CONFIG_VERSION}`);
  }
  // A config the server writes is ASCII JSON; anything else is not one.
  if (raw.some((b) => b >= 0x80)) throw new CollectorConfigError(NOT_THE_OBJECT);
  const text = latin1;
  const members = parseObject(text);
  if (members === null) throw new CollectorConfigError(NOT_THE_OBJECT);
  // Decode as the server does: every member must be one of the four (in any
  // case), of its type or null; the last occurrence of a member wins.
  const values: Partial<Record<Member, unknown>> = {};
  const literals: Partial<Record<Member, string>> = {};
  for (const [name, source] of members) {
    const member = memberOf(name);
    if (member === undefined) throw new CollectorConfigError(NOT_THE_OBJECT);
    const value: unknown = JSON.parse(source);
    const typed =
      value === null ||
      (member === 'v'
        ? typeof value === 'number' || (typeof value === 'string' && NUMBER_LITERAL.test(value))
        : typeof value === 'string');
    if (!typed) throw new CollectorConfigError(NOT_THE_OBJECT);
    values[member] = value;
    literals[member] = typeof value === 'string' ? value : source;
  }
  for (const name of MEMBERS) {
    if (values[name] === undefined || values[name] === null) throw new CollectorConfigError(`${name} is missing`);
  }
  // The version as written: 1.0 or "2" is not version 1.
  if (literals.v !== String(CONFIG_VERSION)) {
    throw new CollectorConfigError(`unsupported version: this collector reads v ${CONFIG_VERSION}`);
  }
  const obj = values as Record<Member, unknown>;
  if (typeof obj.kid !== 'string' || !KID_PATTERN.test(obj.kid)) {
    throw new CollectorConfigError('kid must be 16 lower-case hex characters');
  }
  const spki = typeof obj.spki === 'string' ? decodeBase64url(obj.spki) : null;
  if (spki === null || spki.length === 0) {
    throw new CollectorConfigError('spki is not unpadded base64url');
  }
  const keyProblem = checkRSA2048SPKI(spki);
  if (keyProblem !== null) {
    throw new CollectorConfigError(`spki is ${keyProblem}`);
  }
  const kid = kidOf(spki);
  if (hex(kid) !== obj.kid) {
    throw new CollectorConfigError('kid does not match its key');
  }
  if (!validCollectorID(obj.cid)) {
    throw new CollectorConfigError('cid must be a 22-character collector_id');
  }
  // Member order, whitespace, escapes, duplicates and number spellings:
  // only the canonical text is accepted, as on the server.
  const canonical = JSON.stringify({ v: CONFIG_VERSION, kid: obj.kid, spki: obj.spki, cid: obj.cid });
  if (canonical !== text) {
    throw new CollectorConfigError('not in canonical form (compact JSON with v, kid, spki, cid in this order)');
  }
  return { kid, kidHex: obj.kid, spki, cid: obj.cid };
}
