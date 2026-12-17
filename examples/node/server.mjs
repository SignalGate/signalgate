// @ts-check
// SignalGate Open Source in a Node backend (node:http): a signup handler and
// a one-time-code (OTP) sender, each gated by check() before the action and
// recorded by log() after it, and the code check, which logs the step's
// success. Run it after the steps in ../README.md:
//
//   npm install
//   SIGNALGATE_OSS_URL=http://localhost:8080 SIGNALGATE_OSS_API_KEY=sgk_... node server.mjs
import { createServer } from 'node:http';
import { Client } from '@signalgate/oss-node';

/** @typedef {import('node:http').IncomingMessage} Request */
/** @typedef {Record<string, string>} Form */

// Throws a ConfigError on a missing or malformed URL or API key.
const client = new Client({
  baseUrl: process.env.SIGNALGATE_OSS_URL ?? '',
  apiKey: process.env.SIGNALGATE_OSS_API_KEY ?? '',
});

/**
 * The request's event. The browser's envelope is passed through unparsed;
 * an absent one (the collector could not run) is sent without it.
 * @param {Request} req @param {string} userId @param {string} method @param {string | undefined} envelope
 */
const event = (req, userId, method, envelope) => ({
  userId,
  method,
  envelope,
  ip: req.socket.remoteAddress ?? '', // behind a proxy: take it from your trusted-proxy setting
});

/**
 * Checks a request before its action runs and logs the step after it.
 * @param {Request} req @param {Form} form @param {string} method @param {string} userId
 * @param {() => Promise<void>} action
 */
async function gated(req, form, method, userId, action) {
  // A rejection (a bad API key, base URL or event) propagates: never an allow.
  const verdict = await client.check(event(req, userId, method, form.sg_envelope));
  // Keep the check's id in your logs: explain reads the check back by it.
  console.log(`${method} check ${verdict.checkId}: ${verdict.action}`);
  if (verdict.isBlock()) return 403;
  await action();
  // After the action, with a second envelope: each one is single-use.
  client.log(event(req, userId, method, form.sg_envelope_done));
  return 202;
}

/** @type {Record<string, (req: Request, form: Form) => Promise<number>>} */
const routes = {
  '/signup': (req, form) => gated(req, form, 'signup', form.email, () => createAccount(form)),
  '/otp/send': (req, form) => gated(req, form, 'otp_send', form.phone, () => sendCode(form.phone)), // the SMS you pay for
  '/otp/verify': async (req, form) => {
    if (!codeMatches(form.phone, form.code)) return 422;
    // The step succeeded: the event the flows' target_method names.
    client.log(event(req, form.phone, 'otp_verified', form.sg_envelope));
    return 204;
  },
};

createServer(async (req, res) => {
  const route = req.method === 'POST' ? routes[req.url ?? ''] : undefined;
  if (!route) return void res.writeHead(404).end();
  let body = '';
  for await (const chunk of req) body += chunk;
  const status = await route(req, Object.fromEntries(new URLSearchParams(body))).catch(() => 500);
  res.writeHead(status).end();
}).listen(3000, '127.0.0.1');

// At shutdown: deliver the queued log events.
const shutdown = () => client.close().then(() => process.exit(0));
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown); // Ctrl-C

// Your application's own steps.
/** @param {Form} form */
async function createAccount(form) {}
/** @param {string} phone */
async function sendCode(phone) {}
/** @param {string} phone @param {string} code */
function codeMatches(phone, code) {
  return Boolean(code);
}
