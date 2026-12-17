// @vitest-environment node
//
// The build: tsup.config.ts makes ESM, CJS and an IIFE whose only global is
// SignalGateOSS, and the IIFE is reproducible, so unchanged sources keep
// their SRI hash. The IIFE checked here is the one tsup itself writes from
// this directory's tsup.config.ts and tsconfig (loaded afresh by tsup for
// each of two builds, more than a second apart, into temporary
// directories): the file the Go package embeds and hashes, run in a bare
// script context.

import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { build } from 'tsup';
import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import config from '../tsup.config';
import { CACHE_KEY } from '../src/collector';
import { goVectors, openEnvelope } from './helpers/envelope';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

type TsupOptions = {
  entry: Record<string, string>;
  format: string[];
  globalName: string;
  platform: string;
  target: string;
  minify: boolean;
  clean: string[];
  outExtension: (ctx: { format: string }) => { js: string };
};
const options = config as unknown as TsupOptions;

interface Built {
  files: string[];
  bytes: Record<string, Buffer>;
  iife: string;
}

const dirs: string[] = [];

// tsupBuild runs tsup's own build, which loads and evaluates tsup.config.ts
// itself as `npm run build` does, into a fresh temporary directory. Only the
// output directory changes (the paths are made absolute so the working
// directory does not matter), and the type declarations are skipped (they
// do not touch the scripts).
async function tsupBuild(): Promise<Built> {
  const dir = mkdtempSync(join(tmpdir(), 'signalgate-oss-collector-build-'));
  dirs.push(dir);
  await build({
    config: resolve(ROOT, 'tsup.config.ts'),
    entry: Object.fromEntries(Object.entries(options.entry).map(([name, file]) => [name, resolve(ROOT, file)])),
    tsconfig: resolve(ROOT, 'tsconfig.json'),
    outDir: dir,
    dts: false,
    silent: true,
  });
  const files = readdirSync(dir).sort();
  const bytes = Object.fromEntries(files.map((f) => [f, readFileSync(join(dir, f))]));
  return { files, bytes, iife: bytes['index.iife.js'].toString('utf8') };
}

const sha384 = (b: Buffer | string) => createHash('sha384').update(b).digest('base64');

let first: Built;
let second: Built;

beforeAll(async () => {
  first = await tsupBuild();
  // a second later: a build time in the output, to the second, would differ
  await new Promise((r) => setTimeout(r, 1100));
  second = await tsupBuild();
}, 120_000);

afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

// storageRecorder is a sessionStorage that records every key it is asked
// for.
function storageRecorder() {
  const data = new Map<string, string>();
  const keys: string[] = [];
  return {
    keys,
    storage: {
      getItem: (k: string) => (keys.push(k), data.has(k) ? data.get(k)! : null),
      setItem: (k: string, v: string) => (keys.push(k), void data.set(k, String(v))),
      removeItem: (k: string) => (keys.push(k), void data.delete(k)),
    },
  };
}

// runIIFE runs the script in a bare context with only what the collector
// needs (and a window that is the context itself, as on a page, when
// asked), and returns the names it added and the context.
function runIIFE(code: string, withWindow: boolean) {
  const recorder = storageRecorder();
  const sandbox: Record<string, unknown> = {
    crypto: globalThis.crypto,
    TextEncoder,
    setTimeout,
    clearTimeout,
    console,
    sessionStorage: recorder.storage,
  };
  if (withWindow) sandbox.window = sandbox;
  const before = new Set(Object.keys(sandbox));
  runInNewContext(code, sandbox);
  return { added: Object.keys(sandbox).filter((k) => !before.has(k)), sandbox, storageKeys: recorder.keys };
}

describe('the build', () => {
  it('makes ESM, CJS and an IIFE under the global SignalGateOSS', () => {
    expect([...options.format].sort()).toEqual(['cjs', 'esm', 'iife']);
    expect(options.globalName).toBe('SignalGateOSS');
    expect(options.platform).toBe('browser');
    expect(options.outExtension({ format: 'iife' }).js).toBe('.iife.js');
    expect(options.outExtension({ format: 'esm' }).js).toBe('.mjs');
    expect(options.outExtension({ format: 'cjs' }).js).toBe('.js');
  });

  it('writes the IIFE where package.json and the Go embed expect it, and keeps dist/.gitkeep', () => {
    // collector/browser/embed.go embeds dist/ and serves dist/index.iife.js
    // (its Go test pins package.json's unpkg to that file); the committed
    // dist/.gitkeep must survive every build and stay out of the tarball.
    const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8')) as {
      unpkg: string;
      files: string[];
    };
    const iifeFile = `dist/${Object.keys(options.entry)[0]}${options.outExtension({ format: 'iife' }).js}`;
    expect(iifeFile).toBe('dist/index.iife.js');
    expect(pkg.unpkg).toBe(iifeFile);
    expect(options.clean).toEqual(['!.gitkeep']);
    expect(pkg.files).toEqual(['dist', '!dist/.gitkeep', 'LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES']);
  });

  it('tsup writes exactly the three scripts', () => {
    expect(first.files).toEqual(['index.iife.js', 'index.js', 'index.mjs']);
  });

  it('adds nothing of its own to the output (no banner, footer, define or inject)', () => {
    const raw = config as unknown as Record<string, unknown>;
    for (const key of ['banner', 'footer', 'define', 'inject', 'esbuildOptions', 'esbuildPlugins', 'plugins']) {
      expect(raw, key).not.toHaveProperty(key);
    }
  });

  it.each([
    ['on a page', true],
    ['without window', false],
  ])('the IIFE defines SignalGateOSS.createCollector and no other global, and seals %s', async (_where, withWindow) => {
    const code = first.iife;
    expect(code).not.toMatch(/\brequire\(/);
    const { added, sandbox } = runIIFE(code, withWindow);
    expect(added).toEqual(['SignalGateOSS']);
    const ns = sandbox.SignalGateOSS as Record<string, unknown>;
    expect(typeof ns.createCollector).toBe('function');
    expect(typeof ns.SignalGateOSSError).toBe('function');

    const go = goVectors();
    const create = ns.createCollector as (o: object) => { collect(): Promise<string> };
    const envelope = await create({ config: go.config, detectors: [] }).collect();
    expect(envelope).toMatch(/^sgo1\.[A-Za-z0-9_-]+$/);
    const inner = JSON.parse((await openEnvelope(envelope)).inner);
    expect(inner.cid).toBe(go.collector_id);
  });

  it('the IIFE touches no storage key but its own', async () => {
    const { sandbox, storageKeys } = runIIFE(first.iife, true);
    const create = (sandbox.SignalGateOSS as { createCollector: (o: object) => { collect(): Promise<string> } })
      .createCollector;
    const sg = create({ config: goVectors().config, detectors: [] });
    await sg.collect(); // a complete run: written to the cache
    await sg.collect(); // read back
    expect(storageKeys.length).toBeGreaterThan(1);
    expect(new Set(storageKeys)).toEqual(new Set([CACHE_KEY]));
    expect(first.iife).toContain(CACHE_KEY);
  });

  it('rebuilds every script to the same bytes, so the IIFE keeps its sha384', () => {
    expect(second.files).toEqual(first.files);
    expect(sha384(second.bytes['index.iife.js'])).toBe(sha384(first.bytes['index.iife.js']));
    for (const f of first.files) expect(second.bytes[f].equals(first.bytes[f]), f).toBe(true);
  });

  it('holds no default STUN host', () => {
    expect(first.iife).not.toMatch(/stun\.l\.google/);
  });
});
