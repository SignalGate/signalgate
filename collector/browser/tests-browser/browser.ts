// Helpers of the real-browser suite: which browser it starts, and the
// node:http server on 127.0.0.1 that serves the page and the shipped IIFE.

import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { LaunchOptions } from 'playwright-core';

/**
 * The browser the suite starts, always headless, with a fresh temporary
 * profile that playwright-core makes and deletes (launch() never opens an
 * existing profile):
 *
 * - `SG_BROWSER_PATH`: this Chrome or Chromium executable;
 * - else `SG_BROWSER_CHANNEL`: this Playwright channel, for example
 *   `chromium` for the build `npx playwright-core install chromium`
 *   downloads (what CI runs);
 * - else the channel `chrome`: the Google Chrome installed on this machine.
 *
 * Nothing is downloaded: a browser that is not there fails the launch.
 */
export function launchOptions(env: NodeJS.ProcessEnv = process.env): LaunchOptions {
  const path = env.SG_BROWSER_PATH;
  if (path) return { headless: true, executablePath: path };
  return { headless: true, channel: env.SG_BROWSER_CHANNEL || 'chrome' };
}

/** What the page's server saw. */
export interface Served {
  /** The server's origin, http://127.0.0.1:<port>. */
  origin: string;
  /** Every request path, in order. */
  paths: string[];
  close(): Promise<void>;
}

/** The page: a strict CSP and one script tag, the shipped IIFE. */
export const PAGE =
  '<!doctype html><html><head><meta charset="utf-8"><title>collector</title>' +
  '<script src="/collector.js"></script></head><body></body></html>';

/**
 * The page's Content-Security-Policy: scripts from the page's own origin
 * only (no inline script, no eval) and no fetch, XHR, WebSocket or beacon
 * anywhere, so the collector must work without any of them.
 */
export const PAGE_CSP = "default-src 'none'; script-src 'self'";

/**
 * serve answers GET / with PAGE and GET /collector.js with the script on
 * 127.0.0.1 (a secure context, so WebCrypto is there), 404 for anything
 * else.
 */
export function serve(script: Uint8Array): Promise<Served> {
  const paths: string[] = [];
  const server = createServer((req, res) => {
    const path = req.url ?? '';
    paths.push(path);
    if (req.method === 'GET' && path === '/') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': PAGE_CSP,
        'Cache-Control': 'no-store',
      });
      res.end(PAGE);
      return;
    }
    if (req.method === 'GET' && path === '/collector.js') {
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(script);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        origin: `http://127.0.0.1:${port}`,
        paths,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}
