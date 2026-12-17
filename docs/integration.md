# Integration guide

This guide is for developers who connect an application to a running
SignalGate Open Source server. It covers the two data-plane calls, what to
do with a verdict, how the browser's envelope travels, a scraped endpoint,
the browser collector, the six server-side clients, and the tools that
explain a verdict and test an integration.

Running the server is in [self-hosting.md](self-hosting.md). Flows, rules
and going live are in [flows-and-rules.md](flows-and-rules.md). Every error
code with its fix is in [troubleshooting.md](troubleshooting.md). The wire
contract is [api/openapi.yaml](api/openapi.yaml).

## How the pieces fit

```mermaid
sequenceDiagram
  participant P as Your page (collector)
  participant B as Your backend (client)
  participant S as signalgate serve
  P->>P: collect() seals an sgo1 envelope
  P->>B: form post with the envelope
  B->>S: POST /v1/check (Bearer sgk_ key)
  S-->>B: verdict: allow, dry_run_block or block
  B->>B: run the step, or refuse it
  B-)S: POST /v1/log (the step, a new envelope)
  B-)S: POST /v1/log (the success event, later)
```

- The collector runs in the page. It reads device signals and seals them
  into one opaque string, the envelope (`sgo1.…`). Your page sends it to
  your backend with the request.
- Your backend calls the server's data plane with the tenant's API key:
  `POST /v1/check` before the step you protect, and `POST /v1/log` after
  it. It forwards the envelope unparsed.
- The server answers a verdict from its rules. The worker mines new rules
  from the events your backend logs.

Pages never call `/v1/check` or `/v1/log` themselves, and the API key never
leaves your backend. Browsers only load the collector script from
`/v1/collector/` (and only when you use the script tag). The admin plane
(port 8081) is for operators and tools, never for pages.

## What you need

Three values. The key and the collector config belong to one tenant.

| Value | Form | Secret? | Where it goes |
|---|---|---|---|
| The data-plane URL | for example `http://localhost:8080` | no | your backend |
| An API key | `sgk_` and 48 characters | yes | your backend only |
| The collector config | `sgc1_…` | no, public by design | your page |

With the `compose.yml` stack, the first run creates the tenant `default`
with one API key. Read all three values with:

```sh
docker compose run --rm cli credentials show
```

For another key or tenant, use the admin CLI (with compose,
`docker compose run --rm cli` runs `signalgate admin`):

```sh
signalgate admin api-keys create --name backend --tenant default   # the raw sgk_ key, shown once
signalgate admin collector-config --tenant default                 # the sgc1_ config and the script tag
```

The examples in this repository read the URL and the key from two
variables in application code. The clients themselves read no environment
variable.

```sh
export SIGNALGATE_OSS_URL=http://localhost:8080
export SIGNALGATE_OSS_API_KEY=sgk_...
```

A containerised app on the same host joins the compose network `signalgate`
and calls `http://server:8080`.

## The two calls

`check` and `log` are two calls at two points of one step. They are not two
ways to send the same event.

| | `POST /v1/check` | `POST /v1/log` |
|---|---|---|
| When | before the step you protect (signup, OTP send, search) | after the step ran, and when its success event happens |
| Answer | `200` with a verdict | `202 {"ok":true}`, no verdict |
| Stored in | the ClickHouse `checks` table | the ClickHouse `events` table |
| Mined | never | yes: the only input of the miners |

Rows are stored with the default ClickHouse sink; a server with
`EVENT_SINK=none` answers both calls and stores nothing.

Because the miners read only `/v1/log` rows, log the protected step as well
as checking it. Also log the event that shows the step succeeded (for
example `otp_verified` after a correct code, or `signup_verified` after an
email link). A flow compares the two: its `method` is the step, its
`target_method` the success event (see [flows-and-rules.md](flows-and-rules.md)).

Log the success event from the same browser, with a fresh envelope. Mining
groups events by their fingerprint fields, so a success event counts for a
device cluster only when it carries that browser's fields. An event your
backend logs on its own (a payment webhook, a delivery receipt) has no
envelope. It is stored with every fingerprint field missing, and the miners
count it only with the other events whose fields are missing.

### The request

Both calls take the same JSON body and the same headers.

| Header | Value |
|---|---|
| `Authorization` | `Bearer sgk_…` |
| `Content-Type` | `application/json` (a `charset` parameter is allowed) |
| `X-Request-Id` | optional; kept when it is 1 to 64 characters of `[A-Za-z0-9._-]`, else replaced; echoed in the answer |

| Field | Type | Rule |
|---|---|---|
| `user_id` | string | required; at most 128 characters |
| `ip` | string | required; exactly one IPv4 or IPv6 literal, no zone, no forwarded list |
| `method` | string | required; the step's name, at most 128 characters |
| `timestamp` | string, RFC 3339 | required on the wire; within 10 minutes of the server's clock |
| `envelope` | string | optional; the collector's `sgo1.…` string, forwarded unparsed |
| `custom` | object | optional; at most 16 keys and 1 KiB as compact JSON |

- `ip` is the end user's address, as your framework's trusted-proxy setting
  gives it. The server stores it in canonical form: `::ffff:192.0.2.4`
  becomes `192.0.2.4`, and `2001:DB8::1` becomes `2001:db8::1`. Rules match
  that form.
- `method` must be the exact string your flows and rules name. Rules are
  looked up by tenant and method.
- `user_id` is stored with the row and shown by explain. The miners use it
  only to pick a sample of users when a window holds more rows than the
  worker's row cap.
- `custom` is stored with the row as compact JSON for your own queries
  (numbers keep their digits). Rules never match it.
- Unknown members are ignored, so a newer client can send an optional
  member an older server does not know.
- The body is at most 64 KiB.

### `POST /v1/check`

```sh
curl -sS "$SIGNALGATE_OSS_URL/v1/check" \
  -H "Authorization: Bearer $SIGNALGATE_OSS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","ip":"198.51.100.7","method":"signup","timestamp":"2026-01-01T12:00:00Z","envelope":"sgo1.…"}'
```

```json
{"ok":true,"data":{"check_id":"…","action":"allow","processing_time_us":1840}}
```

| Member | Meaning |
|---|---|
| `check_id` | a UUIDv7 the server drew for this check; the checks row is stored under it, and explain takes it |
| `action` | `allow`, `dry_run_block` or `block` |
| `processing_time_us` | the server's time for the request, in microseconds |
| `envelope_error` | present only when the envelope was missing or did not open (below) |

The answer never names the matched rules. Explain them on the admin plane
(below).

In the server's benchmark on one Apple M1 Pro core, a check took about
1.6 ms of server time, nearly all of it the RSA decryption of the envelope.
The API-key lookup (from the server's key cache, or one Postgres read), the
Valkey nonce claim and the network come on top. The clients' default check
timeout is 3000 ms.

### `POST /v1/log`

```sh
# a fresh envelope: the server accepts each one once
curl -sS "$SIGNALGATE_OSS_URL/v1/log" \
  -H "Authorization: Bearer $SIGNALGATE_OSS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"user_id":"user-1","ip":"198.51.100.7","method":"signup","timestamp":"2026-01-01T12:00:00Z","envelope":"sgo1.…"}'
```

```json
{"ok":true}
```

The status is `202`. The log runs the same checks as `/v1/check` (the key,
the body, the timestamp window, the envelope and the replay guard) and
evaluates no rule.

[examples/http](../examples/http/README.md) has both calls as runnable
shell commands, with a sealed test envelope.

## Verdicts

| `action` | When | What to do |
|---|---|---|
| `allow` | no rule matched, or the winning rule allows | run the step |
| `dry_run_block` | the winning rule is a `dry_run_block` rule, or the envelope was unusable, the tenant's `invalid_envelope_action` is `dry_run_block` and the winning rule on request fields, if any, does not block | run the step. This is shadow mode: the block is recorded, not enforced |
| `block` | the winning rule blocks, or the envelope was unusable and the tenant's `invalid_envelope_action` is `block` or the winning rule on request fields blocks | refuse the step, or ask for more proof |

When several rules match, the one with the highest priority wins; on a tie,
the strictest action wins.

Only `block` blocks. A new flow's mined rules are `dry_run_block` by default,
so a new integration blocks nothing until an operator takes the step live
(`signalgate admin protect live <step>`) or adds a manual `block`
rule (see [flows-and-rules.md](flows-and-rules.md)). The clients pass an
action they do not know through unchanged, with a warning, and treat it as
not blocking.

### `envelope_error`

A missing, broken, foreign or replayed envelope is never an error of the
call. The server answers `200` with the tenant's `invalid_envelope_action`
as the verdict, unless a rule on request fields gives a stricter one (see
below), and names the problem in `envelope_error`:

| `envelope_error` | Meaning | Usual cause |
|---|---|---|
| `ENVELOPE_MISSING` | no envelope (absent, `null` or `""`) | the collector did not run, or the page did not send its result |
| `ENVELOPE_FORMAT_UNSUPPORTED` | the value is not an `sgo1.` string (any non-string JSON value too) | another script's payload was forwarded |
| `ENVELOPE_KEY_UNKNOWN` | sealed for a key this server does not hold | a collector config of another deployment, or of a retired key |
| `ENVELOPE_TENANT_MISMATCH` | sealed with another tenant's collector config | the page and the API key belong to different tenants |
| `INVALID_PAYLOAD` | the envelope could not be opened (size, encoding, decryption, inner content) | a changed, truncated or oversized envelope |
| `REQUEST_REJECTED` | the replay guard refused it | an envelope used twice, older than `REPLAY_MAX_AGE` (5m) or more than `REPLAY_CLOCK_SKEW` (30s) ahead |

The first four usually point at the integration (`ENVELOPE_MISSING` also at a
browser that could not run the collector). The last two point at a changed,
oversized, stale or reused envelope. `INVALID_PAYLOAD` and
`REQUEST_REJECTED` stand for several raw codes. The raw code is in the
server's access log and in the stored row, and explain shows it.
`envelopes_rejected_total{reason}` counts refusals by reason.

Each client warns once for each distinct code, so a broken integration
stays visible while every call succeeds.

The rules whose every predicate names a request field (`ip`, `method`,
`tenant_id`, `user_id`) still apply to such a check, because the server has
those fields without the envelope. They resolve as with an envelope (the
highest priority wins), and the verdict is the stricter of their action and
the tenant's: a manual block on an IP or a user holds whether or not the
caller sends an envelope, and an `allow` rule cannot lower the tenant's
action. A rule that also tests a fingerprint field is not applied,
because the event has none. The stored row lists the rules that applied,
and explain shows them.

`invalid_envelope_action` is a tenant setting, `dry_run_block` by default.
With `block`, every request without a usable envelope is blocked, including
users whose browser could not run the collector (a page that is not `https`
or `localhost`, or JavaScript turned off). With `dry_run_block`, such a
request is blocked only when the winning rule on request fields blocks it.
Change it with:

```sh
signalgate admin tenants set default --invalid-envelope-action block
```

On `/v1/log` the same failures are answered `202`. The event is stored with
its `envelope_error` and no fingerprint fields, so traffic without a valid
envelope forms its own cohort for the miners. A replay-guard refusal is the
exception: it is counted and not stored, because a client's log retry
resends the same envelope after a lost answer.

## Errors and fail-open

A 4xx always means the caller sent something wrong. No envelope's content
gives one (the clients replace an oversized envelope, below), but the fields
your app takes from the request, such as the user id (at most 128
characters) or a JSON member it forwards as the envelope, are yours to
validate before the check.

| Status | Code | When |
|---|---|---|
| 400 | `VALIDATION_FAILED` | the body is not a JSON object, or a field breaks its rule; `details` lists each field with an `issue` (`required`, `invalid`, `out_of_range`, `malformed`) |
| 401 | `UNAUTHORIZED` | no or a non-Bearer header, or an unknown, revoked or expired key, or a deleted tenant: message `Invalid API key`. A bearer that is not a well-formed `sgk_` key (another prefix, a typo, a documented example) gets `expected an sgk_ API key issued by this server` |
| 404 | `API_VERSION_UNSUPPORTED` | any `/v0` path: `this server serves /v1; use a SignalGate Open Source client` |
| 404 | `NOT_FOUND` | any other path the server does not serve, for example a base URL with a wrong path prefix: `no such route` |
| 413 | `PAYLOAD_TOO_LARGE` | the body is larger than 64 KiB |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | the body is not sent as `application/json` (`curl -d` alone sends a form type) |
| 422 | `TIMESTAMP_OUT_OF_WINDOW` | `timestamp` is more than 10 minutes from the server's clock |
| 500 | `INTERNAL_ERROR` | the key lookup failed or had no answer within 1 s, and the server had not read the key in the last 5 minutes (for example Postgres is down or stalled: the server refuses rather than guess) or something unexpected; the clients fail open on it |

Every error body is
`{"ok":false,"error":{"code","message","request_id","details"?}}`.

The clients turn these answers into one rule:

- **A 4xx raises** (`ServerError`). It is a bug in your integration: a bad
  API key, a base URL that is not this server, a bad event, a clock far off
  the server's. Let it surface. Do not treat it as an allow.
- **An outage fails open.** On a timeout, no connection, a 5xx or a
  malformed answer, `check` returns `allow` marked `failed_open`, so an
  outage of the server never blocks your traffic. Fail-closed is an option
  of each client (below).
- **A redirect is never followed.** `check` raises `ServerError` with code
  `REDIRECT_REFUSED`, so the API key never reaches another host.
- A 401, a 404 and a refused redirect carry the hint
  `is base_url your SignalGate Open Source server?`.

A base URL where nothing answers (a wrong host or port) is an outage to the
client, so it fails open quietly. Watch the client counter
`check_failed_open_total` after each deploy.

## Passing the envelope through

- **Opaque.** Your backend forwards the envelope string as it came. It never
  parses, trims or re-encodes it. The clients forward it verbatim.
- **One envelope per call.** The replay guard accepts a nonce once per
  tenant. A second check with the same envelope gets `REQUEST_REJECTED`; a
  second log is answered `202` and not stored. A gated form therefore
  carries two envelopes: one for the check and one for the log after the
  step. The examples in [examples/](../examples/README.md) call them
  `sg_envelope` and `sg_envelope_done`.
- **Short-lived.** An envelope must reach the server within
  `REPLAY_MAX_AGE` (5 minutes) of `collect()`, and its time may be at most
  `REPLAY_CLOCK_SKEW` (30 seconds) ahead of the server's clock. Call
  `collect()` when the user submits, not when the page loads.
- **Optional.** A request without an envelope still gets a verdict: the
  tenant's `invalid_envelope_action`, or a stricter one from a rule on
  request fields, with `ENVELOPE_MISSING`.
- **Size.** The server opens an envelope of at most 48 KiB. A longer one in
  a body of at most 64 KiB gets a verdict with `INVALID_PAYLOAD`. A body
  over 64 KiB is refused as a whole with `413`, and gets no verdict. The
  collector's envelopes are far smaller, but the value comes from the end
  user's browser. So each client measures the envelope as its JSON encoder
  writes it into the body (escapes included). It replaces one longer than
  48 KiB (49,152 bytes) with a fixed envelope one byte over the bound. The
  server answers that as `INVALID_PAYLOAD` with the tenant's
  `invalid_envelope_action` (or a stricter one from a rule on request
  fields), so the request still gets a verdict and the log event is still
  stored. The first replacement is logged. A backend that
  calls the HTTP API without a client should apply the same rule.

The envelope keeps the signals out of your logs and makes a captured one
single-use. It does not prove that a browser made it: the collector config
is public, so anyone can seal envelopes (`signalgate seal` does). Detection
comes from the rules mined from your traffic. See
[threat-model.md](threat-model.md).

## Scraping

SignalGate fits scraping only where the scraped step has a next step that
real users take: a search whose results they open, a listing whose items
they view. Protect the endpoint that is scraped, never every page.

- **Check and log the scraped call.** Before your backend runs the search,
  it calls `/v1/check` with method `search`; after it, `/v1/log`. Each call
  carries its own envelope, as for any step.
- **Log the next step.** When a user opens a result, log `result_open` from
  the same browser, with a fresh envelope. The flows compare the two: a
  device group whose searches almost never lead to an opened result falls
  below the threshold.
- **Protect it** with the standard setup, which starts in shadow mode
  ([flows-and-rules.md](flows-and-rules.md#protect-a-step-the-standard-setup)):

  ```sh
  signalgate admin protect --method search --target result_open
  ```

- **A scraper that skips the collector** sends no envelope. Its checks get
  the tenant's `invalid_envelope_action` with `ENVELOPE_MISSING`
  ([`envelope_error`](#envelope_error)): `dry_run_block` by default, unless
  a rule on request fields (such as a block on its IP) gives a stricter
  verdict. With `block`, every request without a usable envelope is
  blocked, users whose browser could not run the collector included.
- **Size the server for that endpoint's traffic.** Each envelope costs one
  RSA decryption: a search sends two (its check and its log), and each
  logged `result_open` one more, while a call with no envelope costs none.
  Size the server's CPU for that: see the
  [measured capacity](self-hosting.md#measured-capacity).

## The browser collector

`collector/browser` is the package `@signalgate/oss-browser`. It runs 13
detectors in the page, keeps only the field-table names with values of
their type and range, and seals them into an envelope with WebCrypto
(AES-256-GCM, the key wrapped with RSA-OAEP-SHA256 for the server's
keyring key). It makes no network calls of its own. Its options are listed
in [collector/browser/README.md](../collector/browser/README.md).

There are two ways to load it.

### Bundled from npm

After the first release, install it with `npm install @signalgate/oss-browser`.
Before it, build it in a checkout and install it from there:

```sh
(cd /path/to/signalgate/collector/browser && npm ci && npm run build)
npm install --install-links /path/to/signalgate/collector/browser
```

```js
import { createCollector, SignalGateOSSError } from '@signalgate/oss-browser'

const sg = createCollector({ config: 'sgc1_…' }) // throws a TypeError on a malformed config

async function envelope() {
  try {
    return await sg.collect() // a fresh "sgo1.…" on every call
  } catch (err) {
    if (err instanceof SignalGateOSSError) return '' // send the request without one
    throw err
  }
}
```

The package ships ESM and CommonJS builds with their types. Bundling needs
no script from the SignalGate server. Keep the config in your app's
configuration rather than in its source, so a key rotation needs no code
change. The Next.js example in [examples/nextjs](../examples/nextjs/README.md)
passes it from `SIGNALGATE_COLLECTOR_CONFIG` in a server component rendered
per request (it awaits `connection()` from `next/server`), so the config is
read when the app runs, not baked in at build.

A page without a bundler serves the package's `dist/` directory (here at
`/oss-browser/`) and maps the package's name to it with an import map,
placed before the module script that imports it:

```html
<script type="importmap">{"imports":{"@signalgate/oss-browser":"/oss-browser/index.mjs"}}</script>
<script type="module">
  import { createCollector } from '@signalgate/oss-browser'
  const sg = createCollector({ config: 'sgc1_…' })
</script>
```

### A script tag from your server

The server serves the same collector as a script that defines the global
`SignalGateOSS`. `signalgate admin collector-config` prints the tag for
this release, pinned with Subresource Integrity:

```html
<script src="http://localhost:8080/v1/collector/0.1.0.js" integrity="sha384-…" crossorigin="anonymous"></script>
```

A `make image` build is `0.1.0-dev`: its tag reads
`/v1/collector/0.1.0-dev.js`. Copy the tag `collector-config` prints.

Then, in your page's own script:

```js
const sg = SignalGateOSS.createCollector({ config: 'sgc1_…' })
```

- The tag's URL starts with the server's `SIGNALGATE_PUBLIC_URL`. Set it to
  the HTTPS origin your users' browsers reach, and expose only
  `/v1/collector/` there (see [self-hosting.md](self-hosting.md)).
- `GET /v1/collector/<X.Y.Z>.js` may be cached for a year and loaded from
  any origin. A version the binary does not serve is `404`.
- `GET /v1/collector.js` is an unversioned alias for development, checked
  on every load (an `ETag` of the build's hash). Never pin it with SRI.
- A binary built without the collector answers both routes with `503
  COLLECTOR_NOT_BUILT`, and `collector-config` gives a warning instead of a
  tag. A binary without a release version (a plain `dev` build) serves its
  own build only at `/v1/collector.js`, and `collector-config` warns
  instead of printing a tag.

### What the collector needs

- **A secure context.** WebCrypto exists only on `https` pages and on
  `localhost`. Elsewhere `collect()` rejects with `SignalGateOSSError` code
  `CRYPTO_UNAVAILABLE`; send the request without an envelope. The only
  other rejection is `ENCRYPT_FAILED`.
- **A Content Security Policy that allows the script.** The collector needs
  no inline script and no `eval`, and with the default options it connects
  nowhere. Its browser test runs it under
  `default-src 'none'; script-src 'self'`. With the script tag, add the
  server's origin to `script-src`.
- **Nothing from third parties.** The WebRTC detector contacts STUN servers
  only when you list them in `stunServers` (default none).

`collect()` always settles. Each detector has a deadline (1 s; WebRTC ends
after 5 s), and a detector that fails or is late only drops its own
fields. The fields of the last complete run are cached in `sessionStorage`
for 30 minutes (never an envelope), and every call still seals with a
fresh nonce, time and key. In a fresh headless Chrome 158 on an Apple M1 Pro
a cold `collect()` took about 0.5 s, and a warm one 0.13 s.

### Upgrades and key rotation

- **SRI and upgrades.** A binary serves its own collector build at the
  versioned URL of its own version and of every earlier patch or
  pre-release of its minor (`X.Y`). From 0.2 on, it also serves the
  previous minor's last patch at that patch's version. Version 0.1 has no
  previous minor. The tag's `integrity` hash keeps this safe: when a patch
  changed the collector, the browser refuses the changed script instead of
  running it. `SignalGateOSS` then stays undefined, so guard for it and
  send requests without an envelope. Copy the tag again after every upgrade
  that changed the collector, and before the next minor upgrade.
- **npm.** Keep the clients and `@signalgate/oss-browser` at the server's
  version. Every component of a release carries the same version.
- **Key rotation.** After an operator adds a key (`signalgate keys rotate`)
  and reloads the server, `collector-config` names the new key. Envelopes
  sealed for the old key still open until it is retired. Deploy the new
  config to your pages before that; a page that still seals for a retired
  key gets `ENVELOPE_KEY_UNKNOWN`.

## The clients

Six thin clients wrap the two calls: Python, Node.js, Go, Java, PHP and
.NET. They share one surface, one set of defaults and one set of contract
fixtures, and all six carry the release version of the server they ship
with.

| | Python | Node.js | Go | Java | PHP | .NET |
|---|---|---|---|---|---|---|
| Package | `signalgate-oss` (import `signalgate_oss`) | `@signalgate/oss-node` | module `github.com/SignalGate/signalgate/clients/go`, package `signalgate` | Maven `ai.signalgate:signalgate-oss`, package `ai.signalgate.oss` | Composer `signalgate/signalgate-oss`, namespace `SignalGate\Oss` | NuGet `SignalGate.Oss`, namespace `SignalGate.Oss` |
| Runtime | Python 3.10 or later | Node.js 20 or later | Go 1.22 or later | Java 17 or later | PHP 8.1 or later | .NET 10 |
| Runtime dependencies | `requests` 2.28 or later | none | none | none | `ext-curl` and `ext-json` only | none |
| Install, after the first release | `pip install signalgate-oss` | `npm install @signalgate/oss-node` | `go get github.com/SignalGate/signalgate/clients/go` | Maven Central: `ai.signalgate:signalgate-oss:0.1.0` (Maven, Gradle) | `composer require signalgate/signalgate-oss` | `dotnet add package SignalGate.Oss` |
| Reference | [README](../clients/python/README.md) | [README](../clients/node/README.md) | [README](../clients/go/README.md) | [README](../clients/java/README.md) | [README](../clients/php/README.md) | [README](../clients/dotnet/README.md) |

Until the first release every package carries version `0.0.0` and none is
on a registry: each client README's Install says how to install the client
from a checkout.

### The surface

| | Python | Node.js | Go | Java | PHP | .NET |
|---|---|---|---|---|---|---|
| Build | `Client(base_url, api_key, **options)` | `new Client({ baseUrl, apiKey, ...options })` | `signalgate.New(baseURL, apiKey, options...)` | `Client.builder(baseUrl, apiKey)`, its options, `.build()` | `new Client($baseUrl, $apiKey, ...options)` (named arguments) | `new Client(baseUrl, apiKey, new ClientOptions { ... })` |
| Event | `Event(user_id, ip, method, *, timestamp=None, envelope=None, custom=None)` | `{ userId, ip, method, timestamp?, envelope?, custom? }` | `signalgate.Event{UserID, IP, Method, Timestamp, Envelope, Custom}` | `Event.builder(userId, ip, method)`, `.timestamp(...)`, `.envelope(...)`, `.custom(...)`, `.build()` | `new Event($userId, $ip, $method, timestamp: null, envelope: null, custom: null)` | `new Event(userId, ip, method) { Timestamp = ..., Envelope = ..., Custom = ... }` |
| Verdict | `client.check(event)` | `await client.check(event)` | `client.Check(ev)`, `client.CheckContext(ctx, ev)` | `client.check(event)` | `$client->check($event)` | `await client.CheckAsync(ev, cancellationToken)` |
| Log | `client.log(event)` | `client.log(event)` | `client.Log(ev)` | `client.log(event)` | `$client->log($event)`, delivered by `close()`, `flush()` or the end of the script | `client.Log(ev)` |
| Shut down | `client.close(timeout_s=None)`, or `with Client(...)` | `await client.close(timeoutS?)` | `client.Close(deadline)` | `client.close(Duration)`, or try-with-resources | `$client->close(?float $timeoutS)`, else the destructor or the shutdown function | `await client.CloseAsync(TimeSpan?, CancellationToken)`, `Close`, or `await using` |
| Counters | `client.metrics()` | `client.metrics()` | `client.Metrics()` | `client.metrics()` | `$client->metrics()` | `client.Metrics()` |
| Result | `check_id`, `action`, `envelope_error`, `processing_time_us`, `request_id`, `failed_open`, `is_block()` | `checkId`, `action`, `envelopeError`, `processingTimeUs`, `requestId`, `failedOpen`, `isBlock()` | `CheckID`, `Action`, `EnvelopeError`, `ProcessingTimeUS`, `RequestID`, `FailedOpen`, `IsBlock()` | `checkId()`, `action()`, `envelopeError()`, `processingTimeUs()`, `requestId()`, `failedOpen()`, `isBlock()` | `checkId`, `action`, `envelopeError`, `processingTimeUs`, `requestId`, `failedOpen`, `isBlock()` | `CheckId`, `Action`, `EnvelopeError`, `ProcessingTimeUs`, `RequestId`, `FailedOpen`, `IsBlock` |
| Actions | `ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK`, `ACTION_BLOCK` | `ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK`, `ACTION_BLOCK` | `ActionAllow`, `ActionDryRunBlock`, `ActionBlock` | `Constants.ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK`, `ACTION_BLOCK` | `Constants::ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK`, `ACTION_BLOCK` | `Constants.ActionAllow`, `ActionDryRunBlock`, `ActionBlock` |
| Errors | `ConfigError`, `TimeoutError`, `NetworkError`, `ServerError`, under `SignalGateError` | the same four, under `SignalGateError` | `*ConfigError`, `*TimeoutError`, `*NetworkError`, `*ServerError`, each a `signalgate.Error` | `ConfigException`, `CheckTimeoutException`, `NetworkException`, `ServerException` (and its `MalformedResponseException`), under the sealed `ClientException` | `ConfigException`, `CheckTimeoutException`, `NetworkException`, `ServerException` (and its `MalformedResponseException`), under `ClientException` | `ConfigException`, `CheckTimeoutException`, `NetworkException`, `ServerException` (and its `MalformedResponseException`), under `ClientException` |
| Fail closed | `fail_open=False` | `failOpen: false` | `signalgate.WithFailOpen(false)` | `.failOpen(false)` | `failOpen: false` | `FailOpen = false` |
| Default logger | `logging.getLogger("signalgate_oss")` | `new ConsoleLogger()`: standard error, DEBUG off | `slog.Default()` | `System.getLogger("ai.signalgate.oss")` (java.util.logging unless bridged) | `new ErrorLogLogger()`: `error_log()` from WARNING up | `new ConsoleLogger()`: standard error, DEBUG off |
| Version | `signalgate_oss.SDK_VERSION` | `SDK_VERSION` | `signalgate.Version` | `Constants.SDK_VERSION` | `Constants::SDK_VERSION` | `Constants.SdkVersion` |

`ServerError` carries the status, the code, the server's message, the
request id, `details` (the fields a `400` names) and `hint`.

### The event

- `user_id`, `ip` and `method` are required. The clients check only that
  they are non-empty strings, and send `ip` as given; the server checks the
  rest, with the limits of [the request's field table](#the-request). There is no
  IP-extraction helper: pass the client IP your framework derives from its
  trusted-proxy setting.
- `timestamp` is optional. Left out, it is now, taken when `check` is called
  or when `log` enqueues the event, so a retry keeps it. A time value is
  sent as UTC RFC 3339 with milliseconds (`2026-04-01T13:08:50.123Z`). In
  Python, Node, Java, PHP and .NET a string is sent as given, and an empty
  one is refused. A time without its zone is refused (Python's naive
  `datetime`, .NET's `DateTime` of kind `Unspecified`), and Java takes no
  `LocalDateTime`.
- `envelope` is optional. Absent, `null` (`None`) or empty is left out of
  the body, and the server answers `ENVELOPE_MISSING`. An envelope that is
  not valid Unicode is refused like any other such text, whatever its
  length.
- `custom` is optional. Absent is left out, and an empty object is sent as
  `{}`. Integers keep every digit.
- The event is encoded on your thread when `check` or `log` is called, so
  you may change it right after. An event that cannot be encoded (a value
  that is not JSON, text that is not valid Unicode) makes `check` raise
  `ConfigError` without a request, and makes `log` drop the event as
  `invalid_event` with a warning.

### Shared behaviour

- **Base URL.** Required: there is no default host. It must be an absolute
  `http` or `https` URL without user info, query or fragment. A path prefix
  is kept (for a server behind a proxy at a sub-path) and trailing slashes
  are stripped. A URL that holds an `@` anywhere is refused (write `%40` in
  a path). So is a host name with a `:` outside the brackets of an IPv6
  address, and a port above 65535. No error message repeats the URL or the
  key, and log lines show only `scheme://host:port`.
- **`check`.** One attempt within 3000 ms, never retried. The deadline
  covers reading the answer's body.
- **`log`.** It encodes the event, queues it and returns at once: it never
  blocks and never raises. The queue holds 10,000 events (a full queue
  drops the new event and counts it). Each attempt has 1000 ms, with up to
  3 retries and a backoff of 200, 400 and 800 ms. Only network errors and
  5xx answers are retried. A retry resends the same bytes, envelope and
  timestamp included, so a retry after a lost answer adds no duplicate
  event when the event carries an envelope (the server answers the replay
  `202` and does not store it). A 3xx or 4xx (for example `422` from a
  skewed clock, or `401` from a revoked key) drops the event as `rejected`
  with a warning: a log-only integration sees a bad key only in its logs
  and counters.
- **`close`.** It stops accepting events and keeps delivering the queue,
  retries included, until it is empty or the deadline passes. Without a
  deadline (in Go, a deadline of 0) it waits five times the log timeout.
  Then the attempt or backoff in flight is interrupted and every event
  left is counted as `closed`. It returns within the deadline plus 100 ms
  (in PHP, only where the name lookup is bounded: see
  [its README](../clients/php/README.md#proxies-tls-and-the-network)), and
  it is idempotent. After `close`, `check` raises `ConfigError`. Build
  one client per process, share it, and close it at shutdown.
- **Answer size.** A client reads at most 64 KiB of an answer. A longer 2xx
  is malformed and fails open, a longer 5xx is treated as any 5xx, and a
  longer 4xx is a `ServerError` with an empty code. A 3xx is
  `REDIRECT_REFUSED` whatever its size.
- **Logging.** One INFO line from the constructor names the server and the
  client's version. Each distinct `envelope_error` code and each unknown
  action is warned once per client, for the first 32 distinct values; later
  ones get no warning. Every log event the server refuses and every event
  `log` cannot encode is warned, and so are the first queue-full drop and
  the first envelope replaced for its length, once each. What an outage
  causes (a failed-open check, a retried or exhausted log, a drop at close)
  logs at DEBUG, and the counters count each failed-open check and each
  drop. ERROR is only for an injected transport that fails in a way no
  transport should. No line holds the API key, a body or an event value.
  In every client but Go, a logger that throws never reaches your code.
- **Counters.** Each client keeps two counters; the surface table's
  Counters row names the method that reads them.

  | Counter | Labels | Counted when |
  |---|---|---|
  | `check_failed_open_total` | — | `check` returned a failed-open allow |
  | `log_dropped_total` | `reason` | a log event was dropped: `queue_full`, `closed`, `retry_exhausted`, `rejected` (a 3xx or 4xx), `invalid_event` |
- **Proxies.** The Go, Python and Java clients honour `HTTP_PROXY`,
  `HTTPS_PROXY` and `NO_PROXY` (the Java client reads them itself, since the
  JDK's HTTP client does not); the PHP client leaves them to libcurl, which
  reads `http_proxy` in lower case only; the .NET client takes the
  runtime's default proxy (the same variables and `ALL_PROXY`, or the
  system's proxy settings), never for a loopback server; the Node.js client
  uses the process's `fetch` and Node's own proxy rules.
- **Headers.** Every request carries
  `User-Agent: signalgate-oss-<lang>/<client version> (<runtime>/<runtime version>; <os>)`
  (`<lang>` is `python`, `node`, `go`, `java`, `php` or `dotnet`)
  and a fresh `X-Request-Id`, except that a PHP log libcurl sends again on
  a new connection, after a reused one closed before any answer, keeps its
  id. There is no `Idempotency-Key` header. The API key travels only in
  `Authorization: Bearer`.

### Other languages

Any backend can call the HTTP API directly. Follow
[api/openapi.yaml](api/openapi.yaml) and the client contract in
`testdata/contract/clients/`: `requests.v1.json` holds the exact body for
each kind of event, `responses.v1.json` each answer a client must handle
with what it does, and `t1-scenarios.v1.json` the scenarios every client
runs against a real server. Keep the clients' rules: fail open on an
outage, raise on a 4xx, follow no redirect, and replace an envelope over
48 KiB.

## Explain and evaluate

Both are admin-plane routes, for operators and support tools. They need
the admin token, never the API key.

### Explain a verdict

Keep the `check_id` of each check in your own logs. Explain reads the
check's row back and answers the verdict, the raw envelope code if the
envelope was refused, and each matched rule with its current definition
and the values the event had for the fields it tests:

```sh
signalgate admin explain <check_id> --tenant default
docker compose run --rm cli explain <check_id>
```

The route is `GET /admin/v1/tenants/{tenant}/checks/{check_id}`.

- For 60 seconds after the time in the `check_id`, a check that is not
  found yet answers `404 NOT_YET_VISIBLE`: the event sink writes in batches,
  so retry. After that it is `404 NOT_FOUND`.
- A `check_id` that is not a UUIDv7 is `400 VALIDATION_FAILED`.
- A rule deleted since the check is still shown, with its `deleted_at`.
- Explain needs the ClickHouse sink. With `EVENT_SINK=none` no check is
  stored, and explain answers `500` saying so.
- The read is bounded by the time inside the `check_id`: it covers stored
  timestamps from 10 minutes and 6 seconds before that time (the request
  window, a fixed 5 s margin and the 1 s bound on the nonce claim) to 10
  minutes after it. So it reads one daily partition, two around midnight
  UTC.
- The sink writes at least once, so in rare cases a check row is stored
  twice. Explain shows one row. Count checks by distinct `check_id` in your
  own queries.
- A failed-open check has no `check_id`: the server gave no verdict.

### Evaluate fields

Evaluate runs the server's in-memory rules on plaintext fields and answers
the verdict and the matched rules, each with its action, priority,
definition and the values it tested. It stores, counts and publishes
nothing. Use it to try a rule before you rely on it.

```sh
signalgate admin evaluate --method signup --ip 198.51.100.7 \
  --field user_agent_platform="Linux x86_64" --field hardware_concurrency=8
```

The route is `POST /admin/v1/tenants/{tenant}/evaluate` with the body
`{method, user_id?, ip?, fields?}`. `fields` takes fingerprint fields by
field-table name (`signalgate admin fields` lists them), each a value of
its type within its column's range, as in an envelope. `ip` follows the
data plane's rule.

Evaluate reads the rules as the answering server has loaded them. A rule
written a moment earlier may not show until that server has reloaded its
partition.

## Testing an integration

### From a shell

`signalgate seal` prints an envelope sealed with a collector config, as the
collector would. `signalgate send` seals one and posts it to `/v1/check`
(or `/v1/log` with `--log`) the way your backend would, then prints the
verdict. Until the first release, `make build` in a checkout gives
`bin/signalgate`, and these commands run it from the checkout's root; with
a release archive, run its `signalgate` instead:

```sh
bin/signalgate send --url "$SIGNALGATE_OSS_URL" --api-key-file key.txt --config sgc1_... --method signup
bin/signalgate send --url "$SIGNALGATE_OSS_URL" --api-key-file key.txt --config sgc1_... --method signup --log
```

`send` takes the key from `--api-key-file`, else from the file named by
`SIGNALGATE_API_KEY_FILE`, else from `SIGNALGATE_API_KEY`, and checks it
offline before anything is sent. Its default target is `SIGNALGATE_URL`,
else `http://127.0.0.1:8080`.

`signalgate doctor` (`docker compose run --rm doctor` with the compose
stack) ends with a round trip on the tenant of `credentials.json`: a sealed
`/v1/check` and a `/v1/log` with method `signalgate.doctor`, then, with the
ClickHouse sink, explain of that check. It writes those rows to that
tenant. See [self-hosting.md](self-hosting.md) for its other checks.

## Checklist

- The API key is in your backend only. The page gets the public `sgc1_`
  config.
- The page calls `collect()` at submit time and sends one envelope per
  call: one for the check, one for the log after the step.
- Your backend checks before the step, acts only on `block`, and logs the
  step after it ran.
- The success event is logged from the same browser, with its own
  envelope.
- `ip` comes from your framework's trusted-proxy setting, and `method` is
  the exact string your flows name.
- A `ServerError` surfaces as a bug. An outage fails open.
- The client is built once per process and closed at shutdown.
- After a deploy, `check_failed_open_total` stays at zero and no
  `envelope_error` warning appears.
