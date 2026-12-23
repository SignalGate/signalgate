# SignalGate Open Source — Node.js client

[![Node 20+](https://img.shields.io/badge/node-20+-green.svg)](https://nodejs.org/en/download/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

`@signalgate/oss-node` is a thin HTTP client for a SignalGate Open Source
server. Embed it in your backend to call the data plane of the server you run:
`POST /v1/check` (a verdict) and `POST /v1/log` (asynchronous telemetry). The
client does **no crypto**: the envelope is the opaque `sgo1.…` string the
browser collector (`collector/browser` in this repository,
`@signalgate/oss-browser`) produces, and the client forwards it verbatim.

The client calls only the `baseUrl` you pass. There is no default host, the
library reads no SignalGate environment variable, and it follows no redirect,
so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

The package is `@signalgate/oss-node`. Its version is the SignalGate Open
Source release version (`SDK_VERSION`). Install it from npm:

```bash
npm install @signalgate/oss-node
```

It needs Node.js 20 or later, ships ESM and CommonJS builds with their types,
and has no runtime dependencies.

To use a change that no release holds yet, install it from a checkout of
this repository instead:

```bash
cd clients/node && npm ci && npm run build
npm install --install-links /path/to/signalgate/clients/node   # from your application
```

## Quickstart

`check()` and `log()` are **two calls at two points in your funnel**, not two
ways to send one event:

- **`check()` — before the action you are gating.** Returns a promise of the
  verdict you act on. The server records the check.
- **`log()` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

```javascript
import { Client, ServerError } from "@signalgate/oss-node";

const client = new Client({
  baseUrl: process.env.SIGNALGATE_OSS_URL,     // e.g. http://localhost:8080
  apiKey: process.env.SIGNALGATE_OSS_API_KEY,  // an sgk_ key issued by your server
});

app.post("/signup", async (req, res) => {
  const event = {
    userId: req.body.email,
    ip: req.ip,                        // from your framework's trusted-proxy setting
    method: "signup",
    envelope: req.body.sg_envelope,    // the collector's sgo1 string; absent if it could not run
    custom: { plan: "free" },
  };

  // 1. Before the gated action: get a verdict and act on it.
  //    A rejection is a broken integration (a bad API key, a base URL that is
  //    not your server, a bad event): let it surface, never treat it as an allow.
  const verdict = await client.check(event);
  if (verdict.isBlock()) {
    return res.status(403).send("signup refused");
  }

  await createTheAccount(req); // your protected action

  // 2. After the action completes: log it, with its own envelope. The
  //    success event, signup_verified, is logged by the later step that
  //    confirms the account.
  client.log({ ...event, envelope: req.body.sg_envelope_done });
  res.sendStatus(201);
});

// At process shutdown: deliver what is queued (within 5 × logTimeoutMs).
const shutdown = () => client.close().then(() => process.exit(0));
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown); // Ctrl-C
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `log()` on its
own for actions you are not gating.

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelopeError`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#passing-the-envelope-through).

| Member | Type | Rule |
|---|---|---|
| `userId` | `string` | required |
| `ip` | `string` | required |
| `method` | `string` | required |
| `timestamp` | `Date \| string` | optional; absent or `null` is now |
| `envelope` | `string` | optional; absent, `null` or `""` is left out |
| `custom` | `object` | optional; absent or `null` is left out, `{}` is sent |

A `bigint` in `custom` is sent digit for digit (`9007199254740993n`); a member
whose value is `undefined` is left out and a `toJSON()` value is encoded as its
result, as `JSON.stringify` does. A missing or empty `userId`, `ip` or
`method`, a value of the wrong type, or a `custom` value JSON cannot hold (a
function, a symbol, `undefined` in an array, `NaN` or `Infinity`, a `Map`, a
`Set` or another class instance, a cycle, a lone surrogate) makes `check()`
reject with a `ConfigError` without a request, and `log()` drop the event.

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#verdicts).

`check()` resolves to a `CheckResult`:

| Member | Meaning |
|---|---|
| `checkId` | the server's UUIDv7 id of the check (the id the admin plane's explain route takes); `undefined` when the client failed open |
| `action` | `allow`, `dry_run_block` or `block`, verbatim |
| `envelopeError` | the server's code for an envelope it could not use, else `undefined` |
| `processingTimeUs` | the server's processing time; `undefined` when the answer has none |
| `requestId` | the answer's `X-Request-Id` |
| `failedOpen` | `true` only for an allow the client made up because the server gave no verdict |

Only `block` blocks: use `verdict.isBlock()`. The constants are
`ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK` and `ACTION_BLOCK`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#shared-behaviour).

With `failOpen: true` (the default), an outage resolves to an allow with
`failedOpen: true`. `failOpen: false` rejects with the error instead.

```javascript
try {
  verdict = await client.check(event);
} catch (err) {
  if (err instanceof ServerError) {
    // err.statusCode, err.code, err.serverMessage, err.requestId, err.details, err.hint
  }
  throw err;
}
```

`err.message` reads `[<status>] <code>: <server message>`; a 401, a 404 and a
refused redirect add the hint *"is base_url your SignalGate Open Source
server?"* at its end (also in `err.hint`). `err.details` lists the fields a 400
names (`[{ field: "ip", issue: "invalid" }]`).

The errors are `ConfigError` (a bad option, an event that cannot be sent or
read, or a closed client), `TimeoutError`, `NetworkError` and `ServerError`,
all subclasses of `SignalGateError`; with the client's own transport,
`check()` rejects with no other error. The constructor throws a `ConfigError`
synchronously. An injected transport that throws a `TimeoutError` or a
`NetworkError` gets no ERROR line: `check()` fails open with that error, and
`log()` handles it as any failed attempt. One that throws anything else makes
`check()` fail open as a `NetworkError` and `log()` drop the event as
`retry_exhausted`, each with an ERROR line. An injected transport must resolve
an `HttpResponse`; one that resolves anything else is a bug in it.

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#shared-behaviour), under `log` and `close`.

`log()` never blocks and never throws. One drain loop delivers the queue.

`close(timeoutS?)` takes the timeout in seconds (default 5 ×
`logTimeoutMs`) and leaves no timer running, so the process can exit right
after it. After `close()`, `check()` rejects with a `ConfigError`.

## Configuration

`baseUrl` and `apiKey` are required. `baseUrl` must be an absolute `http` or
`https` URL with a host and without user info, query or fragment; a path
prefix is kept (for a server behind a reverse proxy at a sub-path) and trailing
slashes are stripped. A `baseUrl` that holds an `@` anywhere is refused, since
a password whose `/`, `?` or `#` is not escaped ends the host early and would
leave the user name as the host; write an `@` of a path as `%40`. A space, a
control character or a backslash is refused too, and so are a host name with a
`:` outside the brackets of an IPv6 address and a port above 65535 (the URL
parser refuses them; the other clients refuse the same). `apiKey` must
be non-empty visible ASCII. No error message repeats the URL, any part of it
(the scheme included) or the key.

```javascript
const client = new Client({
  baseUrl: "http://localhost:8080",
  apiKey,
  checkTimeoutMs: 3000,
  logTimeoutMs: 1000,
  logQueueCapacity: 10000,
  logMaxRetries: 3,
  logRetryBaseMs: 200,
  failOpen: true,
});
```

| Option | Default | Meaning |
|---|---|---|
| `baseUrl` | — (required) | the SignalGate Open Source server |
| `apiKey` | — (required) | the API key, sent as `Authorization: Bearer` |
| `checkTimeoutMs` | `3000` | the deadline of one check, the answer's body included (at least 1) |
| `logTimeoutMs` | `1000` | the deadline of each log attempt, the answer's body included (at least 1) |
| `logQueueCapacity` | `10000` | the bounded log queue (at least 1) |
| `logMaxRetries` | `3` | retries after the first attempt (so 4 attempts) |
| `logRetryBaseMs` | `200` | the backoff base (200, 400, 800 ms) |
| `failOpen` | `true` | on an outage `check()` resolves to an allow marked `failedOpen` (a boolean; `null` is refused) |
| `transport` | real HTTP | inject a `Transport` (tests); the client does not close an injected one |
| `logger` | `new ConsoleLogger()` | the `Logger` the client writes to |

The client reads at most 64 KiB of an answer (`MAX_ANSWER_BYTES`): a longer
2xx is malformed and fails open, a longer 5xx fails open on `check()` and is
retried on `log()` like any 5xx, and a longer 4xx gives a `ServerError` with
an empty code. A 3xx of any length is a `ServerError` with the code
`REDIRECT_REFUSED`. Requests go through the process's global
`fetch`; proxies follow Node's own rules for it (for example
`NODE_USE_ENV_PROXY=1` on the versions that support it).

A host name with both an IPv6 and an IPv4 address is reached through Node's
own family fallback (`autoSelectFamily`, on by default since Node 20): each
address in turn gets the runtime's attempt timeout,
`net.getDefaultAutoSelectFamilyAttemptTimeout()`, which is 500 ms on Node 26.5
(older majors have a shorter default). Where the IPv6 path drops packets, a
check therefore gets its verdict after about half a second (0.52 to 0.54 s
measured on Node 26.5), and a `checkTimeoutMs` of 500 or less fails open
there; the Go, Python, PHP and .NET clients start the other family after
300 ms. The client changes neither the global `fetch` dispatcher nor the `net`
defaults: set `net.setDefaultAutoSelectFamilyAttemptTimeout()` in your process,
or give `baseUrl` an IP address, if you need it sooner.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#shared-behaviour), under Logging.

The default logger, `new ConsoleLogger()`, writes one line per call to the
process's standard error, every level alike, as
`<LEVEL> signalgate-oss: <message> key=value …` (for example
`INFO signalgate-oss: client ready server=http://localhost:8080 version=0.0.0`),
as Go's `slog.Default()` and Python's `logging` do: nothing goes to standard
output, which a program may use for its data, and no `console` method is
called. DEBUG is off (`new ConsoleLogger({ debug: true })` turns it on);
`new ConsoleLogger({ console })` writes each line to that console's method of
its level instead. Pass any object with
`debug`, `info`, `warn` and `error` methods (each takes a message and an
object of fields) to send the lines elsewhere, or `new NoopLogger()` to silence
the client.

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#shared-behaviour), under Counters.

```javascript
const m = client.metrics();
m.get("check_failed_open_total");
m.get("log_dropped_total", { reason: "queue_full" });
const flat = m.snapshotFlat(); // every counter, e.g. `log_dropped_total{reason="closed"}`
```

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-node/<version> (node/<node_version>; <os>)`.

## Development

The Node client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
