# Troubleshooting

This page maps what you see to its cause and its fix. It has three parts:

- [Integration mistakes](#integration-mistakes): the wrong key, URL or
  envelope, one row per likely integration mistake.
- [Operational problems](#operational-problems): the data plane's other
  answers, the browser collector, start-up, keys, flows and Compose.
- [Doctor findings](#doctor-findings): every finding id of
  `signalgate doctor`, with the row that explains it.

The setup these rows assume is in the [integration guide](integration.md),
the [self-hosting guide](self-hosting.md) and
[Flows and rules](flows-and-rules.md). The error codes of both
planes are in [ARCHITECTURE.md](ARCHITECTURE.md) section 10 and in
[the API document](api/openapi.yaml).

## Where to look first

- **The client.** `check()` (`Check` in Go, `CheckAsync` in .NET) raises a `ServerError` for a
  3xx or a 4xx. Its text is `[<status>] <CODE>: <message>; <hint>`, where
  the message is the server's `error.message` and the hint is added on a
  401, a 404 and a refused redirect. `log()` never raises: it drops a
  refused event, counts it in `log_dropped_total{reason="rejected"}` and
  logs a warning. An envelope the server could not use is not an error: the
  verdict carries an `envelope_error` code, and the client logs a warning
  once per code.
- **Doctor.** `docker compose run --rm doctor` (or `signalgate doctor` with
  `SIGNALGATE_ADMIN_URL`, `SIGNALGATE_URL` and the admin token) checks a
  running deployment and prints a fix for each finding. The table output
  shows each finding's severity, check, message and fix. `-o json` also
  gives its `id`, which [Doctor findings](#doctor-findings) maps to a row
  of this page. Doctor exits 1 on an error, and with `--strict` on a
  warning too.
- **The server's log.** `docker compose logs server`. Every answer of 400
  or more and every refused envelope leaves one `request` record with the
  request id, tenant, route, status and the error code or refusal reason.
  A refused envelope's record carries its raw code (`envelope_error`) and
  its reason (`envelope_reason`).
- **Readiness and status.** `GET /readyz` on the data port answers
  `{"status":"ok"}`, `{"status":"degraded"}` or, with 503,
  `{"status":"not_ready"}`. `docker compose run --rm cli status` shows
  the dependency checks, schema versions, sink counters and each tenant's
  invalid-envelope share.

An `envelope_error` verdict carries only its code. The texts in the
Message columns below are the server's `error.message` for a 4xx and, for
an envelope code, the hint for that code, which only this page carries.
Such a verdict is the tenant's `invalid_envelope_action`, or the stricter
action that the rules whose every predicate names a request field (`ip`,
`method`, `tenant_id`, `user_id`) resolve to: a manual `block` on the
request's IP or user still blocks it
([`envelope_error`](integration.md#envelope_error)).

## Integration mistakes

Each row is one likely integration mistake. The server answers the first
five with a named code. The first column of each of them is the `row` of
its fixture in `testdata/contract/dataplane/integration-*.v1.json`, which
the server's tests run. The last two rows happen outside the data plane:
in the client and in the page.

| Mistake | Symptom | Code or status | Message | Fix |
|---|---|---|---|---|
| `any /v0 path` | `check()` raises a `ServerError`; `log()` drops the event as `rejected`. The caller is a client or SDK built for another API, or its `base_url` ends in `/v0`. | 404 `API_VERSION_UNSUPPORTED`, for any method on `/v0` and on every path under it | `this server serves /v1; use a SignalGate Open Source client` | Use a SignalGate Open Source client (`signalgate-oss`, `@signalgate/oss-node`, the Go module `github.com/SignalGate/signalgate/clients/go`, or the Java, PHP or .NET client of `clients/`), or call `POST /v1/check` and `POST /v1/log` yourself. Set `base_url` to the server's root URL. |
| `a bearer that is not a well-formed sgk_ key` | `check()` raises a `ServerError`; `log()` drops the event as `rejected`. The bearer is a key with another prefix (for example `pk_…`), a truncated or mistyped key (its checksum fails), the `sga_` admin token, or a documented example key. | 401 `UNAUTHORIZED`, before any database lookup | `expected an sgk_ API key issued by this server` | Pass the tenant's whole API key: `sgk_` and 48 more characters. `docker compose run --rm cli credentials show` prints the key `init` made; `docker compose run --rm cli api-keys create --name <name>` makes another and prints it once. A well-formed key that this server does not accept gets [Invalid API key](#invalid-api-key) instead. |
| `an envelope that is not the sgo1 string` | `check()` returns the tenant's `invalid_envelope_action` (`dry_run_block` unless you changed it), or a stricter verdict from a rule on request fields, with `envelope_error` `ENVELOPE_FORMAT_UNSUPPORTED`; `log()` is answered 202 and the event is stored without fingerprint fields. The page sent another script's token, the text `undefined`, `[object Promise]` (a `collect()` that was not awaited), or a tag in upper case. | 200 verdict on `/v1/check`, 202 on `/v1/log`; `envelopes_rejected_total{reason="foreign_format"}` | `the envelope must be the sgo1 string produced by @signalgate/oss-browser` | Send the string that `await collector.collect()` resolves to (it starts with `sgo1.`) and forward it unchanged. Over raw HTTP, `envelope` must be a JSON string. Every client refuses any other type before it sends anything (statically in Go, Java and .NET): `check()` raises a `ConfigError` and `log()` drops the event as `invalid_event`. |
| `a kid this server does not hold` | Every check of that page's traffic gets the tenant's `invalid_envelope_action`, or a stricter verdict from a rule on request fields, with `envelope_error` `ENVELOPE_KEY_UNKNOWN`. The page was built with another deployment's collector config (for example a staging config in a production build), or it seals for a key the server no longer holds: one removed with `keys retire`, a keyring recreated by `docker compose down -v`, or a dev server's ephemeral key after a restart. | 200 verdict on `/v1/check`, 202 on `/v1/log`; `envelopes_rejected_total{reason="key_unknown"}` | `sealed for a key this server does not hold; rebuild with the config from GET /admin/v1/tenants/{t}/collector-config` | Read the collector config from this server (`docker compose run --rm cli collector-config`) and rebuild or redeploy the page with it. `docker compose run --rm cli keys` shows when each key last opened an envelope; `keys retire` refuses a key used in the last 7 days unless you pass `--force`. |
| `a cid that is not the tenant's collector_id; no envelope at all` | The verdict is the tenant's `invalid_envelope_action`, or a stricter one from a rule on request fields. With `ENVELOPE_TENANT_MISMATCH`, the page's collector config belongs to another tenant than the backend's API key. With `ENVELOPE_MISSING`, `envelope` was absent, `null` or empty. | 200 verdict on `/v1/check`, 202 on `/v1/log`; reasons `tenant_mismatch` and `missing` | `ENVELOPE_TENANT_MISMATCH`: `the envelope was sealed with the collector config of another tenant`. `ENVELOPE_MISSING`: `no envelope: the collector did not run on this page (not loaded, or no WebCrypto)` | Mismatch: give the page the config of the API key's tenant, `docker compose run --rm cli collector-config --tenant <id>`. Missing: check that the collector loaded and `collect()` resolved (the last row below, and [No WebCrypto on the page](#no-webcrypto-on-the-page)), that the page sends the envelope to your backend, and that the backend passes it to `check()` and `log()`. An event only your server sees, such as a payment webhook, has no envelope. |
| A `base_url` that is not a SignalGate Open Source server (in the client) | `check()` raises a `ServerError` on a 401 or 404 from another server, usually with an empty code (`[404] the answer carries no SignalGate Open Source error; …`); on a 404 `NOT_FOUND` from this server when `base_url` carries an extra path such as `/v1` or names the admin port; and on any 3xx, with code `REDIRECT_REFUSED`, because no client follows a redirect. A `base_url` where nothing answers fails open without an error: the verdict is `allow` with `failed_open` true, and `check_failed_open_total` grows. | whatever answered; from this server, 404 `NOT_FOUND` with `no such route` | `is base_url your SignalGate Open Source server?`, added by every client to a 401, a 404 and a refused redirect (`BaseURLHint` in Go, `BASE_URL_HINT` in Node, Python, Java and PHP, `BaseUrlHint` in .NET) | Set `base_url` to the data listener's root: `http://localhost:8080` from a process on the Compose host, `http://server:8080` from a container on the network `signalgate`, or your proxy's URL (a path prefix is kept). Never the admin port 8081. When the server sits behind a redirect, for example to `https:`, use the final URL. |
| The collector API is called on a page where the script did not load (in the page) | `SignalGateOSS` is undefined: the browser console shows a `ReferenceError`, often after an error saying why the script did not load. The page sends no envelope. | no error from the server: the backend's checks get verdicts with `ENVELOPE_MISSING` | the browser's own console message | Open the script tag's URL in that browser. A tag on `http://localhost:8080` works only in a browser on the server's host: set `SIGNALGATE_PUBLIC_URL` and copy the tag again ([No script tag in the collector config](#no-script-tag-in-the-collector-config)). A tag that fails to load: [Script refused after an upgrade](#script-refused-after-an-upgrade), [Collector script not built](#collector-script-not-built), [No collector of that version](#no-collector-of-that-version). When the page has a Content Security Policy, allow the server's origin in its `script-src`. Call `SignalGateOSS.createCollector` only after the tag has loaded, or bundle `@signalgate/oss-browser` and call `createCollector` from your own code. |

## Operational problems

Each row gives what you see, what the server or client answers, and the
fix. The commands assume `compose.yml`; with the plain binary, run the
same `signalgate admin …` command (the `cli` service runs
`signalgate admin`).

### Data plane

#### Invalid API key

- **Symptom:** `check()` raises `[401] UNAUTHORIZED: Invalid API key; …`
  (the text ends with the clients' base_url hint); `log()` drops the event
  as `rejected`.
- **Answer:** 401 `UNAUTHORIZED`, message `Invalid API key`. It is the
  same answer for a missing `Authorization` header, a scheme other than
  `Bearer`, and a well-formed key the server does not accept: unknown,
  revoked, expired, or of a deleted tenant. The answer never says which;
  the server's access log records the reason.
- **Fix:** compare the key's first 12 characters with the `PREFIX` and
  `STATUS` columns of `docker compose run --rm cli api-keys list --tenant <id>`.
  A key of another deployment is unknown here. Make a new key with
  `api-keys create --name <name>` if needed. The other way round, a key
  revoked through one server can still get verdicts from another for up to
  30 s when that server missed the `api_keys_changed` message (no Valkey,
  or Valkey down), and for up to 5 minutes while that server cannot read
  Postgres.

#### Request body refused

- **Symptom:** `check()` raises a `ServerError` whose `details` name the
  fields; `log()` drops the event as `rejected`.
- **Answer:** 400 `VALIDATION_FAILED`, message
  `the request body breaks the data-plane schema`, with one entry per
  field in `details` (`field`, `issue`, `message`). Common causes: an `ip`
  with a zone such as `2001:db8::1%eth0` (`ip must not carry an IPv6 zone`),
  a forwarded list such as `203.0.113.7, 198.51.100.1` or an IPv4 address
  with leading zeros (`ip must be one IPv4 or IPv6 literal`); a `user_id` or
  `method` longer than 128 characters; `custom` with more than 16 keys or
  more than 1 KiB of JSON; a `timestamp` that is not RFC 3339; a field of
  the wrong JSON type; a missing or empty `user_id`, `ip`, `method` or
  `timestamp`; a body that is not one JSON object.
- **Fix:** send one IP literal, the client address your framework derives
  from its trusted-proxy setting, and keep the fields within their bounds.
  The clients fill in `timestamp` when you leave it out.

#### Body not sent as JSON

- **Symptom:** a raw HTTP call is refused, typically `curl -d` without a
  `Content-Type` header (curl then sends a form type).
- **Answer:** 415 `UNSUPPORTED_MEDIA_TYPE`, message
  `send the request body with Content-Type: application/json`. The check
  runs after the API key and before the body is parsed. The admin plane
  answers the same.
- **Fix:** add `-H "Content-Type: application/json"` (a `charset`
  parameter is allowed).

#### Body too large

- **Symptom:** a request with a large body is refused.
- **Answer:** 413 `PAYLOAD_TOO_LARGE`, message
  `the request body is larger than 64 KiB`.
- **Fix:** keep the body at or under 64 KiB. The clients never cause this
  through the envelope: they replace an envelope longer than 48 KiB
  ([Envelope could not be opened](#envelope-could-not-be-opened)).

#### Timestamp out of window

- **Symptom:** `check()` raises a `ServerError`; `log()` drops the event
  as `rejected` with a warning. It comes from a host clock that is off, or
  from code that passes an old event time instead of the current one.
- **Answer:** 422 `TIMESTAMP_OUT_OF_WINDOW`, message
  `timestamp is more than 10m0s away from the server's clock`. The check
  runs before the envelope is opened, so the envelope is not used up.
- **Fix:** synchronise the clocks of the application host and the server
  (NTP). Leave `timestamp` out, so the client sets it to the time of the
  call.

#### Envelope could not be opened

- **Symptom:** the verdict is the tenant's `invalid_envelope_action` (or a
  stricter one from a rule on request fields) with `envelope_error`
  `INVALID_PAYLOAD`; `log()` is answered 202 and the event is stored without
  fingerprint fields.
- **Answer:** 200 on `/v1/check`, 202 on `/v1/log`. Message:
  `the envelope could not be opened`. The envelope has the `sgo1.` tag but
  does not open: it was changed or cut on the way (a form field with a
  length limit, a re-encoding), it is longer than 48 KiB, or a value in it
  breaks the field table. The raw code (`ENVELOPE_TOO_LARGE`,
  `ENVELOPE_BASE64_INVALID`, `ENVELOPE_TOO_SHORT`, `ENVELOPE_UNWRAP_FAILED`,
  `ENVELOPE_DECRYPT_FAILED`, `ENVELOPE_INFLATE_FAILED`,
  `ENVELOPE_INNER_TOO_LARGE`, `ENVELOPE_INNER_INVALID` or
  `ENVELOPE_FIELD_INVALID`) is in the access log and the stored row
  (`docker compose run --rm cli explain <check_id>`), and counted in
  `envelopes_rejected_total{reason}` as `invalid` or `decrypt`.
- **Fix:** forward the envelope byte for byte. A client that meets an
  envelope longer than 48 KiB replaces it with a fixed oversized one and
  warns once, so the event still gets this verdict instead of a 413.

#### Envelope rejected as replayed or stale

- **Symptom:** the verdict is the tenant's `invalid_envelope_action` (or a
  stricter one from a rule on request fields) with `envelope_error`
  `REQUEST_REJECTED`. On `/v1/log` the answer is 202, and the event is
  counted but not stored.
- **Answer:** message
  `the envelope is too old, too far in the future or already used`. The
  raw codes are `REPLAY_TIMESTAMP_EXPIRED` (sealed more than
  `REPLAY_MAX_AGE`, 5m, ago), `REPLAY_TIMESTAMP_FUTURE` (stamped more than
  `REPLAY_CLOCK_SKEW`, 30s, ahead of the server's clock) and
  `REPLAY_NONCE_REUSED` (used before); the metric reason is `replay`. The
  envelope's time comes from the browser's clock.
- **Fix:** give every call its own envelope: `/v1/check` and `/v1/log`
  share one nonce space per tenant, so an envelope sent to `check()` is
  spent for `log()`. Call `collect()` right before each request, not at
  page load. An end user whose device clock is far off gets this verdict
  too. A client's own `log()` retry after a lost answer resends the
  same envelope, and the server answers 202 without storing it twice.

#### Internal error from the data plane

- **Symptom:** checks fail open (`failed_open` true); `log()` retries and
  then drops the event as `retry_exhausted`.
- **Answer:** 500 `INTERNAL_ERROR`, message `internal error`. Usually the
  API-key lookup failed, which fails closed: Postgres is down or
  unreachable, or did not answer within 1 s, and the server has not read
  the key in the last 5 minutes (a key it read since keeps getting
  verdicts from its cache, and each failed refresh is logged at `WARN` as
  `api key refresh failed; the cached key answers`). The server's log
  then has an `ERROR` record `api key lookup failed` with the request id;
  its `err` says `context deadline exceeded` when Postgres did not answer
  in time, and names the slots for the lookups of keys that are not cached
  when a flood of unknown keys had taken them all
  (`api_key_lookups_total{result="busy"}`). Anything else unexpected gets
  the same answer and an `ERROR` record of its own with the request id.
- **Fix:** see [Server not ready](#server-not-ready), and read
  `docker compose logs server`.

#### Every check fails open

- **Symptom:** every verdict is `allow` with `failed_open` true (Go
  `FailedOpen`, Node `failedOpen`), and `check_failed_open_total` grows.
  The kind of failure is in the client's DEBUG line (its `error_type`), in
  the server's log, or, with fail-open off while you test, in the error
  `check` raises. When nothing answers, the server's log shows no request
  from this backend.
- **Cause:** the client got no verdict. Nothing answers at `base_url`, the
  network drops the request, no answer came within the check timeout
  (3000 ms by default), or the answer was a 5xx or a 2xx that is not a
  verdict.
- **Fix:** from the backend's host, `curl -s <base_url>/readyz` must answer
  `{"status":"ok"}`, or `{"status":"degraded"}` while Valkey is down:
  verdicts go on then ([Health and status](self-hosting.md#health-and-status)).
  Correct `base_url`
  ([the base_url row](#integration-mistakes)). To see the cause as an
  error, turn fail-open off while you test (`WithFailOpen(false)` in Go,
  `fail_open=False` in Python, `failOpen: false` in Node and PHP,
  `.failOpen(false)` in Java, `FailOpen = false` in .NET).

#### Many checks without a valid envelope

- **Symptom:** doctor warns (`envelope_share.high`) that more than 5% of a
  tenant's `/v1/check` calls in the last hour had no valid envelope, over at
  least 100 checks. `docker compose run --rm cli status` shows each tenant's
  `invalid_envelope_share_1h`: the last hour of this server process, kept
  in memory, so it starts over when the server restarts.
- **Fix:** find the cause before you switch the tenant's
  `invalid_envelope_action` to `block`. The server's access log names each
  refused envelope's raw code, and `docker compose run --rm cli explain <check_id>`
  shows it for one check. Look the code up in
  [Integration mistakes](#integration-mistakes),
  [Envelope could not be opened](#envelope-could-not-be-opened) or
  [Envelope rejected as replayed or stale](#envelope-rejected-as-replayed-or-stale).
  `ENVELOPE_MISSING` means the page runs no collector or the backend does
  not pass the envelope on. Once the share is low,
  `docker compose run --rm cli tenants set <id> --invalid-envelope-action block`.

### Browser collector

#### No WebCrypto on the page

- **Symptom:** `collect()` rejects with a `SignalGateOSSError` of code
  `CRYPTO_UNAVAILABLE`, and the console shows once:
  `[SignalGate OSS] CRYPTO_UNAVAILABLE: crypto.subtle is not available, so no envelope can be sealed; serve the page over https (http://localhost also works) and send the request without an envelope until then`.
  The backend's checks get `ENVELOPE_MISSING`.
- **Cause:** browsers give `crypto.subtle` only to secure contexts: `https:`
  pages and `http://localhost`. A page on plain `http:` from any other host
  has none.
- **Fix:** serve the page over HTTPS. Until then, catch the error and send
  the request without an envelope; the server answers its
  `ENVELOPE_MISSING` verdict.

#### Collector cannot seal

- **Symptom:** `collect()` rejects with code `ENCRYPT_FAILED`, and the
  console shows the cause once, for example
  `[SignalGate OSS] ENCRYPT_FAILED: WebCrypto could not seal the envelope`.
- **Cause:** WebCrypto refused the collector config's key or the
  encryption, or the fingerprint is more than 32 KiB of JSON.
- **Fix:** send the request without an envelope, and check that the page
  passes the whole `sgc1_` config. A failed or late detector never causes
  this: it only drops its own fields.

#### Collector config refused

- **Symptom:** `createCollector` throws a `CollectorConfigError` (a
  `TypeError`) whose message starts with `[SignalGate OSS] config:`, for
  example `[SignalGate OSS] config: it must start with sgc1_` or
  `[SignalGate OSS] config: kid does not match its key`. An unknown option
  name throws a `TypeError` that lists the options.
- **Fix:** copy the whole `config` value of
  `docker compose run --rm cli collector-config`, unchanged. Pass it as
  `createCollector({ config })`.

#### Script refused after an upgrade

- **Symptom:** the browser refuses the collector script because its
  integrity check fails, and `SignalGateOSS` is undefined. It starts after
  a server upgrade that changed the collector. Doctor warns
  (`collector.previous_requested`) while pages still load the previous
  minor's build, which the next minor release stops serving.
- **Cause:** the script tag pins the script's sha384 hash. A server serves
  its own build at the URL of its own version and of every earlier patch
  or pre-release of its minor, so after a patch that changed the collector
  an old tag's hash no longer matches. The previous minor's last patch is
  served only until the next minor release.
- **Fix:** copy the tag again from `docker compose run --rm cli collector-config`
  after every upgrade that changed the collector, and before the next minor
  upgrade. A bundled `@signalgate/oss-browser` needs no tag.

#### Collector script not built

- **Symptom:** `GET /v1/collector/<X.Y.Z>.js` and `GET /v1/collector.js`
  answer 503.
- **Answer:** 503 `COLLECTOR_NOT_BUILT`, message
  `this binary was built without the browser collector: run make collector before make build`.
  Doctor reports `collector.no_build` (info).
- **Fix:** the image, released or built with `make image`, always embeds
  the collector. For a binary built from a checkout, run `make collector`,
  then `make build`; `bin/signalgate version --require-collector` exits 1
  when the binary has no collector build.

#### No collector of that version

- **Symptom:** the script tag's URL answers 404.
- **Answer:** 404 `NOT_FOUND`, message
  `this server serves no collector of that version`.
- **Cause:** a server serves its own version, every earlier patch or
  pre-release of its own minor, and the previous minor's last patch. A tag
  of any other version is not served: one two minors old, or one copied
  from a newer server. A `dev` binary has no versioned URL of its own.
- **Fix:** copy the current tag from `docker compose run --rm cli collector-config`.
  During development, load `/v1/collector.js`.

#### No script tag in the collector config

- **Symptom:** `docker compose run --rm cli collector-config` prints the
  `sgc1_` config and a warning instead of a script tag, or a tag whose URL
  the browser cannot reach.
- **Answer:** with no collector build, the warning is
  `this binary embeds no collector build, so there is no script tag: run make collector, then build the binary again (or load the collector from your own bundle with createCollector and this config)`.
  With a binary that has no release version, it is
  `this binary has no release version, so there is no versioned script tag: during development load <SIGNALGATE_PUBLIC_URL>/v1/collector.js, or use a release build`.
  Doctor reports either case as `collector.no_build` (info).
- **Fix:** use the image, or build the binary with `make collector`, then
  `make build VERSION=<X.Y.Z>` (a binary built without `VERSION` is `dev`).
  The tag's host comes from `SIGNALGATE_PUBLIC_URL` (in Compose,
  `http://localhost:8080` unless you set it): set it in `.env` to the URL
  browsers use, run `docker compose up -d`, and copy the tag again.
  `credentials.json` keeps the URL of the first `init`;
  `collector-config` follows the current setting.

### Start-up, readiness and the worker

#### Schema not migrated

- **Symptom:** `signalgate serve` or `signalgate worker` exits at start;
  in Compose the `server` does not start because `init` failed. A server
  that is already running when its databases change reports it through
  doctor's `schema.not_migrated`.
- **Answer:** the error names the database and `run signalgate migrate`,
  for example `postgres has no applied migration: run signalgate migrate`
  or `postgres is at schema version <n>, this build expects <m>: run signalgate migrate`
  (ClickHouse: `clickhouse database "signalgate" …`). A schema newer than
  the build asks for a release that knows it, because migrations only go
  forward. A migration that failed halfway is `dirty` and needs a fix by
  hand.
- **Fix:** run `signalgate migrate` with the server's settings, then start
  the roles again. In Compose, `docker compose up -d` runs it through
  `init`; read `docker compose logs init` when it fails.

#### Ops port already in use

- **Symptom:** the second of `signalgate serve` and `signalgate worker` on
  one host exits at start, for example with
  `signalgate worker: listen (ops): listen tcp 127.0.0.1:9090: bind: address already in use`.
- **Cause:** both roles open their ops listener on `OPS_ADDR`, and both
  default to `127.0.0.1:9090`.
- **Fix:** give one of them another address, for example
  `OPS_ADDR=127.0.0.1:9091` for the worker. Then point doctor at it with
  `SIGNALGATE_WORKER_OPS_URL=http://127.0.0.1:9091`. Compose runs each
  role in its own container, so it has no clash.

#### Valkey unreachable at start

- **Symptom:** `serve` or `worker` exits at start with
  `valkey <host>:<port>: … (outside SIGNALGATE_ENV=dev a Valkey connect or auth failure is fatal)`.
- **Fix:** check `REDIS_HOST`, `REDIS_PORT` and the password
  (`REDIS_PASSWORD` or `REDIS_PASSWORD_FILE`). `SIGNALGATE_ENV=dev` runs
  without Valkey, with the replay guard failing open
  ([Server degraded](#server-degraded)).

#### Server not ready

- **Symptom:** `GET /readyz` answers 503 `{"status":"not_ready"}`, and in
  Compose the `worker` waits for a healthy `server`. While Postgres is down
  or does not answer, API-key lookups fail closed with 500, a stalled one
  after 1 s, except for the keys the server read in the last 5 minutes,
  which answer from its cache
  ([Internal error from the data plane](#internal-error-from-the-data-plane)).
  Doctor reports `readiness.postgres`, `readiness.rule_sync` or
  `readiness.not_ready`.
- **Cause:** `/readyz` is 503 until Postgres answers at the schema this
  build expects and the first full rule load has succeeded. A failed rule
  load, or one Postgres did not answer within 30s, is retried at every
  periodic reload (60s).
- **Fix:** `docker compose ps postgres`, then
  `docker compose logs postgres server`: the rule load's error and the
  Postgres connect error are in the server's log. Check the server's
  `DB_*` settings.

#### Server degraded

- **Symptom:** `GET /readyz` answers 200 `{"status":"degraded"}`. Doctor
  warns with `readiness.valkey` or `readiness.replay_fail_open`.
- **Cause:** Valkey does not answer, or the last nonce claim on it failed.
  The replay guard then fails open, so a replayed envelope is not refused,
  and rule changes reach the server only at the periodic reload. The state
  clears once a readiness ping of Valkey succeeds.
- **Fix:** `docker compose logs valkey server`, and check the server's
  `REDIS_*` settings.

#### Valkey evicting replay nonces

- **Symptom:** doctor warns with `readiness.valkey_evicting`, or notes
  `readiness.valkey_near_full` (`info`); the status's `valkey.evicted_keys`
  is above 0, or its `valkey.used_memory` above 80% of
  `valkey.maxmemory`.
- **Cause:** Valkey holds one replay nonce per envelope for 5m31s, and the
  request rate fills its `maxmemory` (160 MiB in Compose, the nonces of
  about 3,500 requests a second). When it is full it evicts nonces early
  or refuses them and the replay guard fails open, as its
  `maxmemory-policy` decides. The generated `valkey.conf` evicts the
  nonces closest to expiry, so their envelopes could be accepted a second
  time while they are still young enough, and new nonce claims keep
  working.
  `evicted_keys` counts since Valkey started, so it stays until Valkey
  restarts.
- **Fix:** give Valkey more room: raise `maxmemory` in `valkey.conf` (the
  `sg-db-secrets` volume) and the `valkey` service's `mem_limit` together,
  then `docker compose up -d` (`docker compose restart valkey` when only
  `valkey.conf` changed). [Sizing](self-hosting.md#sizing) gives the sizes.

#### ClickHouse unreachable or events dropped

- **Symptom:** doctor reports `readiness.clickhouse` (error: the server
  cannot reach ClickHouse) or `sink.dropped` (warn); explain does not find
  new checks; the server's `events_dropped_total{reason}` grows. `/readyz`
  stays ready: ClickHouse is not part of it.
- **Cause:** the event sink retries a failed insert and then drops the
  rows. The reason tells why: `insert_failed` means the inserts failed
  after their retries, `buffer_full` that a table's queue (`SINK_BUFFER`,
  10000 rows by default) filled while ClickHouse was slow, `shutdown` that
  rows were still queued when the server stopped, `invalid_row` that the
  driver could not encode one row, and `closed` that a row came after the
  sink closed. The counts start over when the server restarts. A
  ClickHouse schema of another version shows as `schema.not_migrated`
  instead.
- **Fix:** `docker compose logs clickhouse server`, and check the server's
  `CH_*` settings. A schema mismatch needs `signalgate migrate`
  ([Schema not migrated](#schema-not-migrated)).

#### ClickHouse hit a memory limit

- **Symptom:** doctor warns with `sink.clickhouse_memory`; the status's
  `sink.clickhouse_memory_limit_errors` is above 0, and
  `sink.clickhouse_memory_limit_error_last` gives the last one's time.
- **Cause:** ClickHouse refused a merge, an insert or a query at a memory
  limit: its own (in Compose, 75% of the container's `SG_CH_MEM_LIMIT`) or
  a query's (`CH_QUERY_MAX_MEMORY`, on the worker's queries). An insert that
  still fails after the sink's retries is dropped and counted as
  `insert_failed` (`sink.dropped`); a mining query that fails ends its run
  in `error`. The count comes from ClickHouse's `system.errors` and covers
  the time since ClickHouse started, so it stays until ClickHouse restarts.
- **Fix:** give ClickHouse more memory: raise `SG_CH_MEM_LIMIT` in `.env`,
  then `docker compose up -d`. When the worker's runs failed, raise
  `CH_QUERY_MAX_MEMORY`. [Sizing](self-hosting.md#sizing) gives the
  limits.

#### Worker unhealthy

- **Symptom:** the worker's ops `GET /healthz` answers 503
  `{"status":"unhealthy","reason":…}`; doctor reports `worker.unhealthy`.
- **Cause:** the worker's reconcile loop has not loaded the flows from
  Postgres for 30 s.
- **Fix:** `docker compose logs worker`. Check the worker's `DB_*`
  settings and Postgres.

#### Worker near its row cap

- **Symptom:** doctor warns with `worker.capped` (a flow's last run hit the
  row cap and mined a sample), `worker.near_cap` (a flow's last load held
  more than 80% of the cap) or `worker.no_memory_limit`.
- **Cause:** an ECLAT flow's run loads at most the worker's row cap. That
  is `MAX_DATASET_ROWS` when it is set; otherwise the worker derives it
  from `GOMEMLIMIT` and `MAX_CONCURRENT_MINES`, and without `GOMEMLIMIT` it
  assumes a limit and warns at start. A window over the cap is sampled by
  user.
- **Fix:** give the worker more memory (in Compose, `SG_WORKER_MEM_LIMIT`
  and `SG_WORKER_GOMEMLIMIT`; otherwise `GOMEMLIMIT` at about 80% of its
  memory), raise `MAX_DATASET_ROWS`, or shorten the flow's
  `analysis_window`. A worker with `MAX_DATASET_ROWS` set needs no
  `GOMEMLIMIT`.

### Keys, tokens and clocks

#### Admin plane unreachable

- **Symptom:** doctor reports `admin.unreachable`, and every check that
  needs the status is skipped as `<check>.not_checked` (as it is after
  `admin.unauthorized`). `signalgate admin` exits 1 with a connection
  error.
- **Fix:** start the server (`docker compose up -d --wait`), or point
  `--admin-url` or `SIGNALGATE_ADMIN_URL` at its admin listener: inside
  Compose `http://server:8081`, from the host `http://127.0.0.1:8081`
  (Compose publishes the admin port, `SG_ADMIN_PORT`, on the host's
  loopback only). When doctor reads the status but a later read fails
  (`keyring.unreadable`, `retention.unlisted`), read
  `docker compose logs server`.

#### Admin token refused

- **Symptom:** the admin plane answers 401 `UNAUTHORIZED`, with
  `invalid admin token` for a well-formed `sga_` token that is not this
  deployment's, or
  `expected the sga_ admin token of this deployment (Authorization: Bearer sga_…)`
  for anything else. Doctor reports `admin.unauthorized`. `signalgate admin`
  and doctor refuse a malformed token before any request (exit 2).
- **Cause:** often `docker compose run --rm secrets --rotate-admin-token`
  without a restart: the tools read the new token from the volume while
  the server still holds the old one.
- **Fix:** `docker compose restart server` after a rotation. Outside
  Compose, set `SIGNALGATE_ADMIN_TOKEN` or `SIGNALGATE_ADMIN_TOKEN_FILE` to
  the deployment's token.

#### Keyring not reloaded

- **Symptom:** doctor warns with `keyring.not_reloaded` (the keyring
  directory and the server's loaded keys differ), or reports
  `keyring.served_config` (the collector config the server hands out could
  not be read or does not name its newest key).
- **Cause:** `docker compose run --rm keys rotate` added a key to the
  directory, or `keys retire` removed one, and the server has not
  reloaded the directory. After a rotation, envelopes for the older keys
  still open.
- **Fix:** `docker compose kill -s HUP server` in compose,
  `kill -s HUP <pid>` for a `signalgate serve` process on Linux or macOS,
  or, on Windows, which has no `SIGHUP`, a restart of `serve`. Then give
  your pages the new collector config before you retire the older key.
  When the served config still names an older key, restart the server
  (`docker compose restart server`).

#### Clock skew between hosts

- **Symptom:** doctor warns with `clock.skew` when this host's clock and
  the server's differ by more than half of `REPLAY_CLOCK_SKEW` (30s by
  default), and reports an error when they differ by more than all of it.
  It measures from the server's status time, corrected by half the round
  trip.
- **Fix:** synchronise the clocks (NTP). An envelope stamped more than
  `REPLAY_CLOCK_SKEW` ahead of the server's clock, or older than
  `REPLAY_MAX_AGE`, is refused, and a request `timestamp` more than 10
  minutes away gets [a 422](#timestamp-out-of-window).

### Flows, rules and explain

#### Go-live refused by the guard

- **Symptom:** `flows action <name> block` (or a `PATCH` with
  `{"action":"block"}`) answers 409 `GUARD_TRIPPED`, message
  `the flow's last run tripped the blast-radius guard, so it cannot switch to block; fix the flow and wait for a run that passes, or retry with ?force=true`.
  The detail on `action` carries the flow's `last_error`. The flow's
  `last_run_status` is `guard_tripped` and its run stored no rules.
  `protect live <step>` checks the step's flows before it sends any
  `PATCH`: while one of them is in this state it switches no flow, names
  each such flow with its `last_error`, prints
  `no flow was switched; preview the flow with … or take the step live anyway with … --force`
  and exits 1.
- **Cause:** one or both conditions held. `base_conversion … is below
  conversion_threshold …`: the whole population converts below the
  threshold, which usually means a misspelt `target_method` or target
  events that are never stored: not logged, or logged with a reused,
  expired or future-dated envelope, which `/v1/log` accepts but does not
  store. A step that converts below the threshold by nature trips it too,
  until its flows get a threshold below its conversion: for a step made
  with `protect`,
  `protect --method M --target T [--prefix P] --set conversion_threshold=<below its conversion> --replace`.
  `the mined rules would block … of the
  loaded events …, above max_blocked_fraction …`: the rules would block
  more than `max_blocked_fraction` (0.2 by default) of the events. Target
  events logged without an envelope make real browsers look as if they
  never convert, and trip this second condition: they are stored, so
  `base_conversion` stays normal.
- **Fix:** `docker compose run --rm cli flows get <name>` shows
  `last_error` and `last_run_metrics`. Fix the flow, try settings with
  `flows preview <name> --set KEY=VALUE --wait`, and wait for a run that
  passes. For a step that converts below the threshold by nature, lower
  `conversion_threshold` below its conversion: try a value with
  `flows preview <name> --set conversion_threshold=0.005 --wait`, then, for
  a step made with `protect`, run
  `protect --method M --target T [--prefix P] --set conversion_threshold=0.005 --replace`,
  giving the step's other `--set` values again
  ([tune a step](flows-and-rules.md#tune-a-step)); for any other flow,
  change the flow. `flows action <name> block --force` goes live anyway.

#### A run mined no rules

- **Symptom:** `flows get <name>` shows `last_run_status` `zero_rules`, or
  no status yet.
- **Cause:** the run succeeded and found no cluster to block. A rule needs
  a cluster of at least `min_num_el_in_group` events (50 by default) whose
  conversion within `analysis_window` (96h by default) is below
  `conversion_threshold` (0.05 by default). There may not be enough
  traffic yet, or every cohort converts. A flow runs on its `schedule`
  (20m by default); one created or enabled less than two minutes ago runs
  on the worker's next reconcile.
- **Fix:** check `last_run_metrics.rows_total` against the traffic you
  sent, then try a lower bound with
  `docker compose run --rm cli flows preview <name> --set min_num_el_in_group=20 --wait`.
  A preview writes no rule.

#### Field not minable

- **Symptom:** creating or updating a flow answers 400 `FIELD_NOT_MINABLE`,
  message `flow spec validation failed: …`, with a detail on
  `included_fields[<i>]`, issue `not_minable`, message
  `"<name>" is not a minable field of the field table`.
- **Cause:** the name is not in the field table, or flows may not mine it
  (`languages` and `webrtc_local_ips`).
- **Fix:** `docker compose run --rm cli fields` lists every field with its
  `MINABLE` column. Remove or correct the name.

#### Flow invalid or window over the retention

- **Symptom:** doctor reports `retention.invalid_flow` (a flow's
  `last_run_status` is `invalid`: it does not run and its mined rules are
  gone) or `retention.window_over_ttl` (a flow reads a longer window than
  ClickHouse keeps). `retention.ttl_unknown` is info: the server reports
  no TTL it manages, so the windows were not compared.
- **Cause:** a stored flow fails validation, for example after
  `CH_RETENTION_DAYS` was lowered below its `analysis_window`. A new flow
  with such a window is refused at once with 400 `VALIDATION_FAILED` on
  `analysis_window`.
- **Fix:** read `last_error` with
  `docker compose run --rm cli flows get <name>`, then shorten the flow's
  `analysis_window`, or raise `CH_RETENTION_DAYS` and run
  `signalgate migrate` (`docker compose up -d` runs it through `init`).

#### Retention shrink refused

- **Symptom:** after `CH_RETENTION_DAYS` is lowered, `init` (or
  `signalgate migrate`) fails with
  `… would delete older rows that longer flows may read: set CH_RETENTION_ALLOW_SHRINK=true to shorten it, after shortening every longer analysis_window`,
  and `docker compose up -d` stops on the failed `init`.
- **Fix:** shorten every longer `analysis_window` first (a full `PUT` of
  the flow, see [Flows and rules](flows-and-rules.md)). That needs the
  admin plane: if the server is not running, put the old
  `CH_RETENTION_DAYS` back and run `docker compose up -d`. Then lower the
  setting and run `CH_RETENTION_ALLOW_SHRINK=true docker compose up -d`
  once. Shortening the TTL deletes the older rows.

#### Mined rule is read-only

- **Symptom:** a `PATCH` or `DELETE` of a mined rule, or `rules rm` of one,
  answers 409 `RULE_AUTO_READONLY`, message
  `the rule was mined by a flow and is read-only: the flow's next run would overwrite a change. To override it, add a manual allow rule with a higher priority; to remove it, pause or delete the flow`.
- **Fix:** `docker compose run --rm cli rules allow --like <rule id>` adds a
  manual allow that outranks the mined rule. It allows the whole group the
  mined rule matched, the farm's bots included, and it outlives the mined
  rule unless you pass `--expires-at`. To let one customer through, allow
  that user or network instead:

  ```sh
  docker compose run --rm cli rules add --method otp_send --action allow --priority 1001 \
    --pred user_id=equal:<user id> --description "known customer"
  ```

  Pause or delete the flow to remove its rules.

#### Explain finds no check

- **Symptom:** `docker compose run --rm cli explain <check_id>` fails.
- **Answer:** 404 `NOT_YET_VISIBLE`, message
  `the check is not visible yet: the event sink writes checks in batches; retry in a few seconds`,
  for 60 seconds after the time in the `check_id`; 404 `NOT_FOUND`
  (`check not found`) after that; 500 `INTERNAL_ERROR` when the server runs
  with `EVENT_SINK=none` (no check is stored) or cannot read ClickHouse.
  Doctor's round trip reports `round_trip.explain` when its own check is
  not found within 10 seconds.
- **Fix:** retry `NOT_YET_VISIBLE` after a few seconds. For `NOT_FOUND`,
  pass the check's tenant with `--tenant <id>`, and check that the sink
  writes ([ClickHouse unreachable or events dropped](#clickhouse-unreachable-or-events-dropped)).

### Compose and first run

#### Init says already initialised

- **Symptom:** `docker compose logs init` shows these lines, and
  `docker compose run --rm cli credentials show` exits 1:

  ```text
  SignalGate is already initialised: the database has a tenant, so nothing
  was written (SIGNALGATE_INIT_API_KEY applies to a new database only).

  Credentials: /var/lib/signalgate/app/credentials.json is missing: it was forgotten, or this
  database was initialised elsewhere, and init writes it for a new database
  only. Create an API key for your backend with
    docker compose run --rm cli api-keys create --name <name>
  ```

- **Cause:** `init` creates the tenant `default`, its API key and
  `credentials.json` on a new database only. The file was removed with
  `credentials forget`, or the database comes from elsewhere.
  `SIGNALGATE_INIT_API_KEY` applies to a new database only.
- **Fix:** make a key for your backend,
  `docker compose run --rm cli api-keys create --name <name>`, and read the
  collector config with `docker compose run --rm cli collector-config`.
  `init` never writes the file again for this database.

#### ClickHouse does not start

- **Symptom:** the `clickhouse` container never turns healthy (it exits
  and restarts), so `init` never runs (it waits for a healthy ClickHouse)
  and `docker compose up -d --wait` does not succeed.
- **Cause:** on an x86-64 host whose CPU lacks AVX2, the default ClickHouse
  image may not start. On Linux, `grep -c avx2 /proc/cpuinfo` prints 0 on
  such a host.
- **Fix:** set `CH_IMAGE` in `.env` to a ClickHouse 25.8 build made for
  older CPUs. `docker compose logs clickhouse` shows why it stopped.

#### Compose too old

- **Symptom:** `docker compose up` refuses `compose.yml` before it starts
  anything.
- **Cause:** `compose.yml` needs Docker Compose 2.23 or later: its
  healthchecks use `start_interval`, and its ClickHouse config is inline
  (`configs:` with `content`).
- **Fix:** `docker compose version` prints yours. Upgrade Docker Desktop
  or the Compose plugin.

### Doctor itself

#### Doctor and server versions differ

- **Symptom:** doctor warns with `version.mismatch` (the server runs
  another version than this doctor) or `schema.other_build` (the databases
  are at another schema than this doctor's build expects). It skips a check
  as `collector.not_reported`, `clock.not_reported` or
  `worker.not_reported` when a server or worker of another build does not
  report what this doctor reads.
- **Fix:** run the doctor of the server's own image
  (`docker compose run --rm doctor`), or upgrade the server and the binary
  to one release.

#### Doctor skips a check

- **Symptom:** `keyring.no_dir` or `keyring.dir_unreadable` (skipped),
  `keyring.empty_dir` (warn), `worker.unreachable` (skipped, or warn) or
  `worker.metrics` (skipped).
- **Cause:** doctor compares the keyring directory by file names and times
  only (it never opens a key file), and reads the worker's ops listener.
  It found no directory, an empty one, or no worker at the URL.
  `worker.unreachable` is a warning when you named the worker's URL
  (compose does): no worker means no new rules, and expired rules are not
  removed, nor are a paused flow's
  ([Change, pause and delete a flow](flows-and-rules.md#change-pause-and-delete-a-flow)).
- **Fix:** set `SIGNALGATE_RSA_KEYS_DIR` or `--keyring-dir` to the server's
  keyring directory, and `SIGNALGATE_WORKER_OPS_URL` or `--worker-ops-url`
  to the worker's ops listener. `docker compose run --rm doctor` mounts the
  keyring volume read-only and reads the worker at `http://worker:9090`; a
  warning there means the worker is down (`docker compose logs worker`).

#### Doctor has no usable credentials

- **Symptom:** `round_trip.no_credentials` (skipped: no `credentials.json`)
  or `round_trip.credentials` (error: the file has no usable tenant or API
  key). `round_trip.collector_config` (error) means the tenant's collector
  config could not be read or does not seal.
- **Cause:** the round trip uses the tenant and API key of
  `credentials.json` (`SIGNALGATE_CREDENTIALS_FILE`), never its URLs.
- **Fix:** pass `--tenant <id>` and `--api-key-file <path>`, or fix the file
  ([Init says already initialised](#init-says-already-initialised)). Under
  compose, mount the key file into the doctor's container; the image runs
  as uid 65532, so the file must be readable by that user:

  ```sh
  docker compose run --rm -v "$PWD/key.txt:/run/key.txt:ro" doctor --tenant <id> --api-key-file /run/key.txt
  ```

  A collector config that does not seal needs a server restart
  ([Keyring not reloaded](#keyring-not-reloaded)).

#### Round trip refused

- **Symptom:** `round_trip.check` or `round_trip.log`: the sealed
  `/v1/check` or `/v1/log` of method `signalgate.doctor` failed, and the
  message names the status and code. `round_trip.envelope`: the server
  answered an `envelope_error` for an envelope sealed with the tenant's own
  collector config. `round_trip.seal`: sealing an envelope with that config
  failed. A `round_trip.check` of 401 `UNAUTHORIZED` after you revoked the
  bootstrap key means `credentials.json` still holds that key.
- **Fix:** for a revoked bootstrap key, give the doctor a live key
  ([Doctor has no usable credentials](#doctor-has-no-usable-credentials)).
  Otherwise, look the code up in [Integration mistakes](#integration-mistakes)
  or [Data plane](#data-plane), and check `--url` or `SIGNALGATE_URL`
  (inside Compose `http://server:8080`). For `round_trip.envelope`, compare
  the clocks ([Clock skew between hosts](#clock-skew-between-hosts)), then
  reload the keyring ([Keyring not reloaded](#keyring-not-reloaded)). For
  `round_trip.seal`, restart the server (`docker compose restart server`).

## Doctor findings

Every finding id `signalgate doctor` reports, with its severity and the row
that explains it. Each check also has an `ok` finding when it passes. A
check that needs the admin plane's status and could not get it is skipped
as `<check>.not_checked`.

| Finding id | Severity | Row |
|---|---|---|
| `admin.ok` | ok | nothing to do |
| `admin.unauthorized` | error | [Admin token refused](#admin-token-refused) |
| `admin.unreachable` | error | [Admin plane unreachable](#admin-plane-unreachable) |
| `readiness.not_checked`, `version.not_checked`, `schema.not_checked`, `keyring.not_checked`, `envelope_share.not_checked`, `collector.not_checked`, `clock.not_checked`, `retention.not_checked`, `sink.not_checked`, `round_trip.not_checked` | skipped | [Admin plane unreachable](#admin-plane-unreachable) |
| `readiness.ok` | ok | nothing to do |
| `readiness.postgres` | error | [Server not ready](#server-not-ready) |
| `readiness.clickhouse` | error | [ClickHouse unreachable or events dropped](#clickhouse-unreachable-or-events-dropped) |
| `readiness.valkey` | warn | [Server degraded](#server-degraded) |
| `readiness.rule_sync` | error | [Server not ready](#server-not-ready) |
| `readiness.replay_fail_open` | warn | [Server degraded](#server-degraded) |
| `readiness.not_ready` | error | [Server not ready](#server-not-ready) |
| `readiness.valkey_evicting` | warn | [Valkey evicting replay nonces](#valkey-evicting-replay-nonces) |
| `readiness.valkey_near_full` | info | [Valkey evicting replay nonces](#valkey-evicting-replay-nonces) |
| `version.ok` | ok | nothing to do |
| `version.mismatch` | warn | [Doctor and server versions differ](#doctor-and-server-versions-differ) |
| `schema.ok` | ok | nothing to do |
| `schema.not_migrated` | error | [Schema not migrated](#schema-not-migrated) |
| `schema.other_build` | warn | [Doctor and server versions differ](#doctor-and-server-versions-differ) |
| `keyring.ok` | ok | nothing to do |
| `keyring.unreadable` | error | [Admin plane unreachable](#admin-plane-unreachable) |
| `keyring.served_config` | error | [Keyring not reloaded](#keyring-not-reloaded) |
| `keyring.no_dir` | skipped | [Doctor skips a check](#doctor-skips-a-check) |
| `keyring.dir_unreadable` | skipped | [Doctor skips a check](#doctor-skips-a-check) |
| `keyring.empty_dir` | warn | [Doctor skips a check](#doctor-skips-a-check) |
| `keyring.not_reloaded` | warn | [Keyring not reloaded](#keyring-not-reloaded) |
| `envelope_share.ok` | ok | nothing to do |
| `envelope_share.high` | warn | [Many checks without a valid envelope](#many-checks-without-a-valid-envelope) |
| `envelope_share.few_checks` | info | [Many checks without a valid envelope](#many-checks-without-a-valid-envelope) (fewer than 100 checks are too few to judge) |
| `collector.ok` | ok | nothing to do |
| `collector.not_reported` | skipped | [Doctor and server versions differ](#doctor-and-server-versions-differ) |
| `collector.previous_requested` | warn | [Script refused after an upgrade](#script-refused-after-an-upgrade) |
| `collector.no_build` | info | [No script tag in the collector config](#no-script-tag-in-the-collector-config) |
| `clock.ok` | ok | nothing to do |
| `clock.not_reported` | skipped | [Doctor and server versions differ](#doctor-and-server-versions-differ) |
| `clock.skew` | warn, or error above `REPLAY_CLOCK_SKEW` | [Clock skew between hosts](#clock-skew-between-hosts) |
| `retention.ok` | ok | nothing to do |
| `retention.unlisted` | error | [Admin plane unreachable](#admin-plane-unreachable) |
| `retention.invalid_flow` | error | [Flow invalid or window over the retention](#flow-invalid-or-window-over-the-retention) |
| `retention.window_over_ttl` | error | [Flow invalid or window over the retention](#flow-invalid-or-window-over-the-retention) |
| `retention.ttl_unknown` | info | [Flow invalid or window over the retention](#flow-invalid-or-window-over-the-retention) |
| `sink.ok` | ok | nothing to do |
| `sink.dropped` | warn | [ClickHouse unreachable or events dropped](#clickhouse-unreachable-or-events-dropped) |
| `sink.clickhouse_memory` | warn | [ClickHouse hit a memory limit](#clickhouse-hit-a-memory-limit) |
| `worker.ok` | ok | nothing to do |
| `worker.capped` | warn | [Worker near its row cap](#worker-near-its-row-cap) |
| `worker.near_cap` | warn | [Worker near its row cap](#worker-near-its-row-cap) |
| `worker.no_memory_limit` | warn | [Worker near its row cap](#worker-near-its-row-cap) |
| `worker.unhealthy` | error | [Worker unhealthy](#worker-unhealthy) |
| `worker.unreachable` | skipped, or warn when you named the worker's URL | [Doctor skips a check](#doctor-skips-a-check) |
| `worker.metrics` | skipped | [Doctor skips a check](#doctor-skips-a-check) |
| `worker.not_reported` | skipped | [Doctor and server versions differ](#doctor-and-server-versions-differ) |
| `round_trip.ok` | ok | nothing to do |
| `round_trip.no_credentials` | skipped | [Doctor has no usable credentials](#doctor-has-no-usable-credentials) |
| `round_trip.credentials` | error | [Doctor has no usable credentials](#doctor-has-no-usable-credentials) |
| `round_trip.collector_config` | error | [Doctor has no usable credentials](#doctor-has-no-usable-credentials) |
| `round_trip.seal` | error | [Round trip refused](#round-trip-refused) |
| `round_trip.check` | error | [Round trip refused](#round-trip-refused) |
| `round_trip.envelope` | error | [Round trip refused](#round-trip-refused) |
| `round_trip.log` | error | [Round trip refused](#round-trip-refused) |
| `round_trip.explain` | error | [Explain finds no check](#explain-finds-no-check) |

The exit status is 0 without an error finding, 1 with one (with `--strict`,
also with a warning), and 2 for a usage error or a missing or malformed
admin token.
