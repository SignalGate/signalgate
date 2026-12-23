# Examples

Small integrations of SignalGate Open Source, each against a server on
`http://localhost:8080` (the `compose.yml` stack, or `signalgate serve`).
The three backend examples have the same endpoints, on `127.0.0.1:3000`:

| Endpoint | Calls | Against |
|---|---|---|
| `POST /signup` | `check` with method `signup` before the account is created, `log` after it | fake signups and trial farms |
| `POST /otp/send` | `check` with method `otp_send` before the SMS is sent, `log` after it | SMS pumping and one-time-code abuse |
| `POST /otp/verify` | `log` with method `otp_verified` when the code is right | the success event the flows measure |

A gated form carries two envelopes from the browser collector,
`sg_envelope` for the check and `sg_envelope_done` for the log after the
action, because an envelope is accepted once. A backend passes each one
through unparsed; a request without one still gets a verdict (the
tenant's `invalid_envelope_action`, or a stricter one from a rule on
request fields, with `envelope_error` `ENVELOPE_MISSING`).

The examples read `application/x-www-form-urlencoded` bodies (the Node
example only those); a page that posts `FormData` posts to its own route,
as the Next.js example does.

| Directory | What |
|---|---|
| [`go/`](go/main.go) | `net/http` with the Go client; its own module, which takes `clients/go` from this checkout through a `replace` |
| [`node/`](node/server.mjs) | `node:http` with `@signalgate/oss-node` (`file:../../clients/node`) |
| [`python/`](python/app.py) | Flask with `signalgate-oss` (`../../clients/python`) |
| [`nextjs/`](nextjs/README.md) | a `'use client'` signup form over `@signalgate/oss-browser`, and the route that checks it |
| [`http/`](http/README.md) | the two calls with curl, and `signalgate send` |

The Java, PHP and .NET clients have no directory here: each one's README
holds a complete example, which its suite runs
([Java](../clients/java/README.md), [PHP](../clients/php/README.md),
[.NET](../clients/dotnet/README.md)).

## Before you run one

1. Start the stack and read the credentials of its tenant `default`:

   ```sh
   docker compose up -d --wait
   docker compose run --rm cli credentials show   # the API key and the collector config
   ```

2. Point the example at it. The examples read these two variables in
   application code; the clients themselves read no environment variable.

   ```sh
   export SIGNALGATE_OSS_URL=http://localhost:8080
   export SIGNALGATE_OSS_API_KEY=sgk_...   # the key credentials show printed
   ```

3. Protect the two steps: for each, `protect` creates the three flows that
   mine rules from these events. They start in shadow mode
   (`dry_run_block`): verdicts are recorded, nothing is blocked until you
   take them live with `protect live <step>`.

   ```sh
   docker compose run --rm cli protect --method otp_send --target otp_verified
   docker compose run --rm cli protect --method signup --target otp_verified
   ```

   In these examples every new account confirms a phone number with a
   code, so `otp_verified` is the success event of the signup too.

4. Install the client. Each example takes it from this checkout, so that
   it runs against the code beside it:
   - Go: nothing to do (`go.mod` replaces the module with `../../clients/go`);
   - Node: `cd clients/node && npm ci && npm run build`, then
     `npm install` in `examples/node`;
   - Python: `pip install -r requirements.txt` in `examples/python`, in a
     virtual environment.

Each example's header says how to start it.

## In your application

- Take the client's IP address from your framework's trusted-proxy
  setting, never from a header your proxy does not set.
- Keep the API key on the server. Only the collector config (`sgc1_...`)
  is public, and the browser never calls `/v1/check` itself.
- Build one client per process and share it; close it at shutdown, on
  SIGTERM and on Ctrl-C (SIGINT), so the queued log events are delivered.

## Checks

`make check-examples`, at the repository root, compiles every example
against the clients and the collector of this checkout: `go vet` of
`go/`, `py_compile` and an API-name check of `python/`
(`checks/python_api.py`), and `tsc` over `node/` and `nextjs/` with the
packages' sources mapped in (`checks/tsconfig.*.json`; `checks/react.d.ts`
stands in for React's types). It installs nothing under `examples/`.
