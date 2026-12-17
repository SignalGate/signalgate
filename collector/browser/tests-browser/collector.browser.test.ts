// The shipped IIFE (dist/index.iife.js, the script the server embeds and
// serves) in a real browser: headless Chrome or Chromium, driven through
// playwright-core, loads it from a node:http server on 127.0.0.1 under a
// strict CSP and calls SignalGateOSS.createCollector(...).collect() there.
// Each envelope is opened in Node with the test-only key, by the layout
// alone (tests/helpers/envelope.ts).
//
// What jsdom and Node cannot show: every detector runs against the real
// browser APIs and finishes within its deadline, CompressionStream gzips
// the body, WebCrypto seals it, a detector that never settles is cut at its
// deadline, and the collector makes no request of its own.
//
// Run it with `make test-collector-browser` (which builds dist/ first) or
// `npm run test:browser` after `npm run build`. `npm test` does not run it.

import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { chromium } from 'playwright-core';
import type { Browser, BrowserContext, Page } from 'playwright-core';
import { CACHE_KEY, DETECTOR_DEADLINE_MS } from '../src/collector';
import { DETECTOR_NAMES } from '../src/detectors/names';
import { conformFields } from '../src/fields';
import { goVectors, openEnvelope } from '../tests/helpers/envelope';
import { launchOptions, serve } from './browser';
import type { Served } from './browser';

const SCRIPT = fileURLToPath(new URL('../dist/index.iife.js', import.meta.url));

// The page's environment, pinned through the browser context so the
// fields it decides can be compared exactly.
const TIMEZONE = 'Asia/Tokyo'; // UTC+9 all year: offset -540, no DST
const LOCALE = 'en-US';
const SCREEN = { width: 1280, height: 720 };

// Fields each detector that maps any is expected to deliver in a headless
// Chrome or Chromium on any desktop OS: none of them needs a GPU (WebGL's
// absence still sets gpu_webgl2_supported), an audio device (the audio
// fields here come from an OfflineAudioContext) or an installed font. A
// detector that throws, rejects or misses its deadline drops all of its
// fields, so each detector is named by at least one. `storage` maps no
// field; the cache check below covers it (and every other detector) too.
const ANCHORS: Record<string, readonly string[]> = {
  canvas: ['canvas_fingerprint_hash'],
  gpu: ['gpu_webgl2_supported'],
  timezone: ['timezone', 'timezone_offset', 'timezone_offset_jan', 'timezone_offset_jun', 'timezone_dst_supported'],
  fonts: ['fonts_count', 'fonts_hash'],
  user_agent: ['ua_data_brands', 'ua_data_platform'],
  user_agent_high_entropy: ['user_agent_high_entropy_architecture', 'user_agent_high_entropy_bitness'],
  audio: ['audio_fingerprint_hash', 'audio_oscillator_sum'],
  webrtc: ['webrtc_supported'],
  navigator: ['cookie_enabled', 'hardware_concurrency', 'languages', 'main_language'],
  screen: ['color_depth', 'screen_height', 'screen_width'],
  connection: ['connection_effective_type'],
  battery: ['battery_charging', 'battery_level'],
};
const NO_FIELDS = ['storage'];

// The values the context pins.
const PINNED: Record<string, unknown> = {
  timezone: TIMEZONE,
  timezone_offset: -540,
  timezone_offset_jan: -540,
  timezone_offset_jun: -540,
  timezone_dst_supported: false,
  languages: [LOCALE],
  main_language: LOCALE,
  screen_width: SCREEN.width,
  screen_height: SCREEN.height,
  webrtc_supported: true,
};

interface Collected {
  /** The envelope, or the error's code and message. */
  envelope?: string;
  error?: string;
  /** How long collect() took in the page, in milliseconds. */
  ms: number;
  /** The page's Date.now() before and after collect(). */
  before: number;
  after: number;
  /** sessionStorage[CACHE_KEY] after collect(), null when nothing is cached. */
  cached: string | null;
}

interface Inner {
  cid: string;
  ts: number;
  nonce: string;
  fp: Record<string, unknown>;
}

let served: Served;
let browser: Browser;
const contexts: BrowserContext[] = [];
const config = goVectors().config;

beforeAll(async () => {
  if (!existsSync(SCRIPT)) {
    throw new Error(`${SCRIPT} is missing: run make collector (or npm run build here) first`);
  }
  served = await serve(readFileSync(SCRIPT));
  browser = await chromium.launch(launchOptions());
});

afterAll(async () => {
  for (const c of contexts) await c.close();
  await browser?.close();
  await served?.close();
});

/**
 * page opens the test page in a fresh context (its own sessionStorage)
 * after running each init script, and records every request it makes.
 */
async function page(...initScripts: string[]): Promise<{ page: Page; requests: string[] }> {
  const context = await browser.newContext({
    timezoneId: TIMEZONE,
    locale: LOCALE,
    viewport: SCREEN,
    screen: SCREEN,
  });
  contexts.push(context);
  for (const script of initScripts) await context.addInitScript(script);
  const p = await context.newPage();
  const requests: string[] = [];
  p.on('request', (r) => requests.push(`${r.method()} ${r.url()}`));
  await p.goto(`${served.origin}/`);
  expect(await p.evaluate(() => typeof (globalThis as { SignalGateOSS?: { createCollector?: unknown } }).SignalGateOSS?.createCollector)).toBe('function');
  return { page: p, requests };
}

/** collect runs createCollector({config, ...options}).collect() in the page. */
function collect(p: Page, options: Record<string, unknown> = {}): Promise<Collected> {
  return p.evaluate(
    async ({ config, options, cacheKey }) => {
      type Collector = { collect(): Promise<string> };
      const g = (globalThis as unknown as { SignalGateOSS: { createCollector(o: unknown): Collector } }).SignalGateOSS;
      const collector = g.createCollector({ config, ...options });
      const before = Date.now();
      const t0 = performance.now();
      let envelope: string | undefined;
      let error: string | undefined;
      try {
        envelope = await collector.collect();
      } catch (err) {
        const e = err as { code?: string; message?: string };
        error = `${e.code}: ${e.message}`;
      }
      const ms = performance.now() - t0;
      return { envelope, error, ms, before, after: Date.now(), cached: sessionStorage.getItem(cacheKey) };
    },
    { config, options, cacheKey: CACHE_KEY },
  );
}

/** open opens the envelope with the test-only key and checks its inner members. */
async function open(c: Collected): Promise<{ gzip: boolean; inner: Inner }> {
  expect(c.error).toBeUndefined();
  expect(c.envelope).toMatch(/^sgo1\.[A-Za-z0-9_-]+$/);
  const opened = await openEnvelope(c.envelope!);
  const go = goVectors();
  expect(opened.kid).toBe(go.key.kid);
  const inner = JSON.parse(opened.inner) as Inner;
  expect(Object.keys(inner)).toEqual(['cid', 'ts', 'nonce', 'fp']);
  expect(inner.cid).toBe(go.collector_id);
  expect(inner.ts).toBeGreaterThanOrEqual(c.before);
  expect(inner.ts).toBeLessThanOrEqual(c.after);
  expect(inner.nonce).toMatch(/^[A-Za-z0-9]{16}$/);
  // Every member is a field-table name with a value of its type and range.
  const { fields, dropped } = conformFields(inner.fp);
  expect(dropped).toBe(0);
  expect(fields).toEqual(inner.fp);
  return { gzip: opened.gzip, inner };
}

function anchorsOf(names: readonly string[]): string[] {
  return names.flatMap((n) => ANCHORS[n] ?? []);
}

/** expectFields checks that fp carries the anchors of these detectors and the pinned values among them. */
function expectFields(fp: Record<string, unknown>, detectors: readonly string[]): void {
  const missing = anchorsOf(detectors).filter((name) => !(name in fp));
  expect(missing, 'fields the real browser should deliver').toEqual([]);
  for (const name of anchorsOf(detectors)) {
    if (name in PINNED) expect(fp[name], name).toEqual(PINNED[name]);
  }
}

describe('the shipped collector in a real browser', () => {
  it('names every detector with fields (storage maps none)', () => {
    expect([...Object.keys(ANCHORS), ...NO_FIELDS].sort()).toEqual([...DETECTOR_NAMES].sort());
  });

  it('seals every detector\'s fields, gzip-compressed, and caches the complete run', async () => {
    const { page: p, requests } = await page();
    const first = await collect(p);
    const { gzip, inner } = await open(first);
    expect(gzip, 'the body went through CompressionStream').toBe(true);
    expectFields(inner.fp, DETECTOR_NAMES);
    // A run is cached only when every detector finished in time, so this
    // fails when any of them (storage included) throws or hangs.
    expect(first.cached, 'every detector finished: the run is cached').not.toBeNull();
    const entry = JSON.parse(first.cached!) as { v: number; fp: Record<string, unknown> };
    expect(entry.v).toBe(1);
    expect(entry.fp).toEqual(inner.fp);

    // The next collect() reuses the cached fields in a fresh envelope.
    const second = await collect(p);
    const again = await open(second);
    expect(again.inner.fp).toEqual(inner.fp);
    expect(again.inner.nonce).not.toBe(inner.nonce);
    expect(second.envelope).not.toBe(first.envelope);

    // The page and the script, nothing else: no request of the collector's own.
    expect(requests).toEqual([`GET ${served.origin}/`, `GET ${served.origin}/collector.js`]);
  });

  it('cuts a detector that never settles at its deadline and drops only its fields', async () => {
    const hang = `Object.defineProperty(Navigator.prototype, 'getBattery', {
      configurable: true, value: () => new Promise(() => {}),
    });`;
    const { page: p } = await page(hang);

    const all = await collect(p);
    // (10 ms of slack for the clocks' granularity)
    expect(all.ms).toBeGreaterThanOrEqual(DETECTOR_DEADLINE_MS - 10);
    const { gzip, inner } = await open(all);
    expect(gzip).toBe(true);
    const others = DETECTOR_NAMES.filter((n) => n !== 'battery');
    expectFields(inner.fp, others);
    expect(Object.keys(inner.fp).filter((n) => n.startsWith('battery_'))).toEqual([]);
    expect(all.cached, 'a run with a late detector is not cached').toBeNull();

    // Alone beside a fast detector, the hung one sets the run's length:
    // its deadline, not longer.
    const two = await collect(p, { detectors: ['battery', 'timezone'] });
    expect(two.ms).toBeGreaterThanOrEqual(DETECTOR_DEADLINE_MS - 10);
    expect(two.ms).toBeLessThan(DETECTOR_DEADLINE_MS + 1000);
    const pair = await open(two);
    expectFields(pair.inner.fp, ['timezone']);
    expect(Object.keys(pair.inner.fp).every((n) => n.startsWith('timezone'))).toBe(true);
    expect(two.cached).toBeNull();
  });

  it('seals the raw body when the page has no CompressionStream', async () => {
    const { page: p } = await page('delete globalThis.CompressionStream;');
    expect(await p.evaluate(() => typeof (globalThis as { CompressionStream?: unknown }).CompressionStream)).toBe('undefined');
    const c = await collect(p, { cache: false });
    const { gzip, inner } = await open(c);
    expect(gzip).toBe(false);
    expectFields(inner.fp, DETECTOR_NAMES);
  });
});
