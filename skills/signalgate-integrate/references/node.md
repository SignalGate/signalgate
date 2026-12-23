# Node.js

The Node.js client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/node/README.md).

## Install

The package is `@signalgate/oss-node`. It needs Node.js 20 or later, ships
ESM and CommonJS builds with their types, and has no runtime dependency.

Install it from npm, pinned to the server's release:
`npm install --save-exact @signalgate/oss-node@X.Y.Z`. `package.json` then
holds the server's exact version, with no `^` or `~`. If you may not run the
install, write that entry and ask the user to run it.

Only if the user wants a change that no release holds yet, in a
checkout of the repository, `cd clients/node && npm ci && npm run build`,
then from the app,
`npm install --install-links /path/to/signalgate/clients/node` instead.
`package.json` then holds
`"@signalgate/oss-node": "file:<path to the checkout>/clients/node"`.

## The gate

```js
import { Client } from "@signalgate/oss-node";

// One client per process. Throws a ConfigError on a missing or malformed
// URL or API key.
const sg = new Client({
  baseUrl: process.env.SIGNALGATE_OSS_URL ?? "",
  apiKey: process.env.SIGNALGATE_OSS_API_KEY ?? "",
});

// An envelope is a string of valid Unicode, or none.
const envelopeOf = (x) => (typeof x === "string" && x.isWellFormed() ? x : undefined);

app.post("/signup", async (req, res, next) => {
  try {
    // The app's own validation, before the check: the email is present and at
    // most 128 characters, or the request gets the app's 400 and no check.
    const email = validEmail(req.body.email);
    if (email === undefined) return res.status(400).send("invalid email");
    const event = {
      userId: email, // the already validated value
      ip: req.ip, // from the framework's trusted-proxy setting
      method: "signup",
      envelope: envelopeOf(req.body.sg_envelope),
    };
    // A rejection (a bad API key, base URL or event) goes to the error handler: never an allow.
    const verdict = await sg.check(event);
    console.log(`signup check ${verdict.checkId}: ${verdict.action}${verdict.failedOpen ? " (failed open)" : ""}`);
    if (verdict.isBlock()) return res.status(403).send("refused");
    await createAccount(req.body);
    sg.log({ ...event, envelope: envelopeOf(req.body.sg_envelope_done) });
    res.sendStatus(201);
  } catch (err) {
    next(err); // to the error handler: never an allow
  }
});

const server = app.listen(port);

// At shutdown: stop taking requests, then deliver the queued log events.
const shutdown = () => server.close(() => sg.close().then(() => process.exit(0)));
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown); // Ctrl-C
```

The event is `{ userId, ip, method, timestamp?, envelope?, custom? }`; an
`envelope` that is absent, `null` or `""` is left out. `verdict` is a
`CheckResult` with `checkId`, `action`, `envelopeError`, `failedOpen` and
`isBlock()`.

## The target

```js
sg.log({ userId: req.body.phone, ip: req.ip, method: "otp_verified", envelope: req.body.sg_envelope });
```

## Notes

- In Express, set `trust proxy` to the number of proxies in front
  (`app.set("trust proxy", 1)` for one) or to their addresses, never
  `true`, which takes the left-most `X-Forwarded-For` entry, a value the
  client chooses. With no proxy, leave it unset: `req.ip` is then the
  connection's address. Without a framework, `req.socket.remoteAddress` is
  the connection's address.
- Express 5, Fastify and Koa pass a rejected async handler to their error
  handler. Express 4 does not, and Node exits on the unhandled rejection:
  catch it and call `next(err)`, as the sketch does.
- Stop accepting requests before `close()`: after it, `check()` rejects with
  a `ConfigError`.
- Next.js: build the client on first use inside the route handler, so
  `next build` needs neither variable, and keep the route on the Node.js
  runtime (the default for route handlers), which the client needs. The
  repository's
  [examples/nextjs](https://github.com/SignalGate/signalgate/tree/main/examples/nextjs)
  has the form, the page and the route.
- `close(timeoutS?)` takes seconds; by default it waits five times
  `logTimeoutMs`, and leaves no timer running.
