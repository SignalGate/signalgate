# Changelog

All notable changes to SignalGate Open Source are recorded in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
One version covers every component of a release: the server image and
binaries, the browser collector and the clients.

## [0.1.0] - 2026-12-17

The first release.

### Added

- `signalgate`, one static binary for every role: `serve`, `worker`,
  `migrate`, `bootstrap`, `demo`, `admin`, `token`, `seal`, `send`, `keys`,
  `healthcheck`, `doctor` and `version`, with the browser collector
  embedded.
- `signalgate doctor`: twelve checks of a running deployment (readiness
  and Valkey's evictions, the server's version and schema, the keyring,
  invalid-envelope shares, the clock, retention, dropped events and
  ClickHouse's memory-limit errors, the worker and a sealed round trip),
  each finding with its fix. The admin status counts ClickHouse's
  memory-limit errors since ClickHouse started, with the last one's time,
  and gives Valkey's used memory, its `maxmemory` and the keys it evicted
  since it started.
- The Windows binary keeps secrets to their owner: the directories it keeps
  secrets in and each secret file it writes (the keyring and its keys, the
  admin token, `credentials.json`, `admin export --out`) get an access list
  for the account it runs as, SYSTEM and Administrators whenever Everyone,
  Users or Authenticated Users could read them, a file from the moment it is
  created, and `bootstrap secrets --rotate-admin-token` replaces the
  read-only token as often as it runs. `signalgate token new --out FILE`
  writes a fresh credential to a new file of mode 0400, the same command in
  every shell. A `_FILE` secret or an `--api-key-file` saved as UTF-16, as
  Windows PowerShell 5.1's `>` writes it, is refused with that cause, and a
  UTF-8 byte-order mark is not part of the value. CI builds the server on
  Windows and runs its Windows tests.
- The self-hosting guide's Windows section runs the binaries from
  PowerShell: where the secret files go, the access list to give their
  folder, who can read them and the read grant a service account needs,
  `token new --out` instead of `>`, a restart of `serve` after a key
  change, which stops drain a role, and `127.0.0.1` instead of
  `localhost`. The plain-binary runbook sets `GOMEMLIMIT` for each role.
  Doctor's `keyring.not_reloaded` fix names each way to reload the
  keyring: `docker compose kill -s HUP server` in compose,
  `kill -s HUP <pid>` on Linux or macOS, and a restart of `serve` on
  Windows. The Java and PHP READMEs give the time a refused connect takes
  on Windows as measured on Windows Server 2025.
- The data plane: `POST /v1/check`, a verdict (`allow`, `dry_run_block` or
  `block`) for the step you protect, and `POST /v1/log`, the events the
  worker mines, authenticated with checksummed `sgk_` API keys; a missing or
  broken envelope is a verdict, never an error.
- Rules on request fields after a failed envelope: a check whose envelope
  is missing, does not open or is replayed still meets the rules whose
  every predicate names a request field (`ip`, `method`, `tenant_id`,
  `user_id`), and its verdict is the stricter of the tenant's
  `invalid_envelope_action` and the action those rules resolve to (by
  priority, as with an envelope). A block on an IP or a user holds
  whether or not the caller sends an envelope, an `allow` rule cannot lower
  the tenant's action, a rule that also tests a fingerprint field is not
  applied, and the stored row lists the rules that applied, so explain
  shows them.
- The six clients' warning for a check answered with an `envelope_error`
  names the stricter case: the verdict is the tenant's
  `invalid_envelope_action` or a stricter one from a rule on request
  fields. Each client warns once per code.
- The event sink: checks and events reach ClickHouse off the response path,
  in about one insert a second per table, of up to 10,000 rows, so
  ClickHouse has few parts to merge. A row waits up to 1 s in memory: a
  crash loses that second of rows, a graceful stop writes them.
- Deadlines on the server's Postgres reads. An API-key lookup has 1 s:
  while Postgres stalls, `/v1/check` and `/v1/log` with a key the server
  has not read in the last 5 minutes answer 500 about 1 s in, inside the
  clients' 3 s timeout, and the clients fail open as for any 5xx; the
  other keys answer from the API-key cache (next entry). Each rule
  reload's read has 30 s: one cut off counts in
  `rulesync_reloads_total{outcome="error"}`, the server keeps the rules it
  has, and the next reload runs. Every role's Postgres connection string
  sets `connect_timeout=5`, so opening a connection gives up after 5 s for
  each address the host name resolves to; it sets no `statement_timeout`.
- An API-key cache in each server. A key's row, with its tenant, answers
  from memory for 30 s; the status, expiry and tenant checks still run on
  every call. A key revoke, a tenant change or a tenant delete takes
  effect at once on the server that handled it, and on the other servers
  when its message on the Valkey channel `api_keys_changed` arrives,
  within 30 s at the latest; a change made directly in SQL also takes up
  to 30 s. While a server cannot read Postgres, a key it read in the last
  5 minutes keeps getting verdicts, a key revoked meanwhile on another
  server included; each failed refresh is logged at `WARN`, and other keys
  get 500. Unknown keys are never cached, and their lookups run at most
  about half the Postgres pool at a time, so a flood of them does not
  starve the keys a server has cached. The metric
  `api_key_lookups_total{result}` counts the lookups by result.
- The `sgo1` envelope: the collector's fields encrypted with AES-256-GCM
  under a key wrapped with RSA-OAEP-SHA256 for the server's keyring, bound
  to one tenant and accepted once.
- Flows: rule mining with ECLAT or ClickHouse `GROUP BY CUBE` from the
  conversion of the events you log, each flow on its own schedule and
  budget, in shadow mode (`dry_run_block`) until you take it live, with a
  preview and a blast-radius guard; `protect`, the standard setup: the
  three flows of the `light-medium-high` recipe on one step, created,
  inspected, tuned with `--set`, taken live, paused, resumed and deleted
  together; every flow's `conversion_threshold` defaults to 0.05, and
  `protect --set` lowers it for a step that converts below that by nature;
  manual rules and allow rules.
- A run the blast-radius guard stops only because its rules would block
  more than `max_blocked_fraction` of the loaded events stores none of
  them, but extends the expiry of the flow's live rules it mined again, to
  at most 24 hours after each rule's last save (the last run that stored
  it, or the last change of the flow's action). Expired and deleted rules
  are not brought back, and
  `worker_guard_extensions_total{tenant,flow,result}` counts the
  extensions. A trip on `base_conversion` extends nothing, and that
  includes a flood of events that do not convert large enough to pull
  the window's conversion below `conversion_threshold`.
- The admin plane, `/admin/v1` on loopback, with an `sga_` admin token:
  tenants, API keys, the collector config, the keyring's use, flows,
  previews, rules, explain, evaluate, export and status; `signalgate admin`
  drives it.
- The browser collector, `@signalgate/oss-browser`: 13 device-signal
  detectors, each with a deadline, sealed into an `sgo1` envelope with
  WebCrypto; served by the server at a versioned URL with a Subresource
  Integrity hash.
- Clients for Go (`github.com/SignalGate/signalgate/clients/go`), Node
  (`@signalgate/oss-node`) and Python (`signalgate-oss`), failing open by
  default.
- Clients for Java (`ai.signalgate:signalgate-oss` on Maven Central, package
  `ai.signalgate.oss`), PHP (`signalgate/signalgate-oss` on Packagist) and
  .NET (`SignalGate.Oss` on nuget.org), with the same surface, defaults and
  contract tests as the other three. The release publishes them with the
  others, from the packages its credential-free build job made: the Java
  client's jar, sources jar, javadoc jar and pom signed and uploaded to Maven
  Central, the .NET package pushed through nuget.org's trusted publishing,
  and `clients/php` pushed and tagged in its mirror repository,
  `SignalGate/signalgate-oss-php`, which Packagist follows. The PHP
  client's logs reuse kept-alive connections, on PHP 8.5 across a php-fpm
  worker's requests where pcntl is not loaded, while each check opens a
  connection of its own; its README gives the checks a second one host can
  then make and how to raise it.
- The PHP client on Windows: in a CGI request (`REQUEST_METHOD` in the
  process's environment) it reaches an `http://` server with no proxy, since
  Windows does not tell `HTTP_PROXY`, which a CGI request's `Proxy` header
  sets, from `http_proxy`. Its tests run on Windows, and CI runs them there
  on the latest PHP, within the skip budget.
- `compose.yml`: Postgres, Valkey, ClickHouse, the server and the worker
  from one image, with first-run secrets, migrations and the tenant
  `default`; the container image runs as a non-root user on a distroless
  base. Valkey keeps up to 160 MiB of replay nonces (`maxmemory 160mb` in
  the generated `valkey.conf`, a 256 MiB container), those of about 3,500
  requests a second. A deployment whose `valkey.conf` an earlier build
  wrote keeps its `maxmemory 48mb`. To have it written again from
  `valkey_password`, run `docker compose stop valkey`, then
  `docker run --rm -v signalgate_sg-db-secrets:/db --entrypoint rm valkey/valkey:8.1-alpine /db/valkey.conf`
  (Valkey's own image: the SignalGate image has no `rm`), then
  `docker compose up -d`, which writes it and starts Valkey on it.
- The API document, `docs/api/openapi.yaml`, with a curl example for every
  operation, and examples for Go, Node, Python, Next.js and plain HTTP in
  `examples/`.
- The documentation: the self-hosting and integration guides, flows and
  rules, troubleshooting, the threat model, the architecture document and
  ClickHouse queries in `docs/analytics.sql`. The self-hosting guide's
  Sizing gives what bench runs of the compose stack measured: every
  request of a 300,000-user bench, sent at 1,000 a second (the bench's
  rate, not a ceiling), answered with nothing dropped; ClickHouse's and
  Valkey's peak memory; and ClickHouse's disk use.

[0.1.0]: https://github.com/SignalGate/signalgate/releases/tag/v0.1.0
