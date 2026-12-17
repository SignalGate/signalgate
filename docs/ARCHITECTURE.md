# SignalGate Open Source: Architecture

This document is a map: the code, its tests, the API document and the guides are the reference, and it links them rather than restating them.

Related: [README](../README.md) · [Self-hosting guide](self-hosting.md) · [Integration guide](integration.md) · [Flows and rules](flows-and-rules.md) · [OpenAPI for both planes](api/openapi.yaml) · [Troubleshooting](troubleshooting.md) · [Threat model](threat-model.md) · [CONTRIBUTING](../CONTRIBUTING.md)

## 1. Executive summary

SignalGate Open Source is a self-hosted anti-abuse engine for three attacks that share one shape: SMS pumping and OTP abuse, fake signups, and free-trial abuse. In each one, many requests come from a small number of automated device setups and almost never reach the step a real user reaches next (entering the code, verifying the email, paying). The engine has two halves:

- **An open browser collector** (`collector/browser`, npm `@signalgate/oss-browser`) reads device signals in the page and seals them into one opaque `sgo1.` envelope string, which your page sends to your own backend with the request. It makes no network calls of its own.
- **Rules mined per deployment from your own traffic.** Your backend logs each protected action (`method`, for example `signup`) and each later success (`target_method`, for example `signup_verified`). The worker groups the logged events into device cohorts by field values and writes a rule for every cohort whose conversion rate is below the flow's threshold. Conversion is measured per cohort, never by joining user IDs.

The process runs as three planes, all in one binary (`cmd/signalgate`):

1. **Data plane** (`signalgate serve`, `internal/server/dataplane`): authenticates the `sgk_` API key, opens the envelope (`internal/envelope`), evaluates the in-memory rule index (`internal/engine`) and answers `allow`, `dry_run_block` or `block` with a `check_id`. Events and checks go to ClickHouse asynchronously (`internal/sink`). A check costs about 1.6 ms of server time on one core, nearly all of it the envelope's RSA decryption (section 7.1).
2. **Mining plane** (`signalgate worker`, `internal/worker/...`): runs every enabled flow on its schedule, finds low-conversion cohorts with ECLAT or CUBE, UPSERTs auto rules into Postgres and publishes an invalidation so the server reloads them. A new flow starts in shadow mode (its rules answer `dry_run_block`, which your app lets through) until one `PATCH` to `action: block` switches its live rules at once.
3. **Operator plane** (the admin listener of `signalgate serve`, `internal/server/admin`, loopback by default): the `/admin/v1` API behind a static `sga_` token, the `signalgate admin` CLI, `signalgate doctor`, and each process's ops listener (`/metrics`, plus `/healthz` on the worker).

**What it is not.** There is no web UI or monitoring view, no cross-tenant intelligence, no ID-linked conversion, no managed hosting and no challenges: it returns a verdict, and your app decides what to do with it ([What it is not](../README.md#what-it-is-not)).

**Limits to know before you start** (details in sections 5 and 7 and the [threat model](threat-model.md)):

- The collector and its config are public, so anyone can mint a valid envelope (`signalgate seal` does). The envelope keeps fingerprint values out of your logs and makes a captured envelope short-lived and single-use; it does not prove that a real browser sent the request. Detection comes from the mined rules.
- A conversion counts only when the target event reaches `/v1/log` with a fresh envelope from the same browser. Server-side signals with no envelope, such as a payment webhook or an SMS delivery receipt, cannot be attributed to a cohort.
- The supplied compose file runs one server and one worker on one host. Its container memory limits add up to 4,608 MiB, 4.5 GiB (ClickHouse 2 GiB, the worker 1.5 GiB, the server 512 MiB, Postgres 256 MiB, Valkey 256 MiB); it sets no CPU limit. The server has no rate limit of its own: put a reverse proxy in front of the data port, and let browsers reach only the collector script through it (section 2.2).

**A standalone product.** SignalGate Open Source has its own API, packages, collector, credentials and releases, and promises compatibility with no other API. Names that could collide with other packages carry an `oss` marker (for example `signalgate-oss`, `@signalgate/oss-node` and the browser global `SignalGateOSS`); [The clients](integration.md#the-clients) lists every package name.

**Quickstart.** The [README](../README.md#quickstart) starts the stack with Docker Compose 2.23 or newer and runs the demo.

## 2. High-level architecture
### 2.1 Context
```mermaid
flowchart LR
  subgraph USER["End-user browser"]
    COL["collector/browser<br/>@signalgate/oss-browser"]
  end
  subgraph APP["Your application"]
    BE["Your backend<br/>with an OSS client (clients/python, node, go,<br/>java, php or dotnet) or plain HTTP"]
  end
  subgraph SG["SignalGate Open Source (docker compose)"]
    SRV["signalgate serve<br/>data :8080 · admin :8081 · ops :9090"]
    WRK["signalgate worker<br/>rule mining · ops :9090"]
    PG[("Postgres<br/>tenants, api_keys, key_usage,<br/>flow_specs, flow_previews, rules")]
    CH[("ClickHouse, database signalgate<br/>events, checks")]
    VK[("Valkey<br/>nonces, pub/sub channels")]
  end
  OP["Operator<br/>signalgate admin, signalgate doctor, curl"]

  SRV -->|"GET /v1/collector/X.Y.Z.js (script-tag path)"| COL
  COL -->|"sgo1 envelope string, sent with your request"| BE
  BE -->|"POST /v1/check, POST /v1/log, Bearer sgk_"| SRV
  SRV -->|"check_id, action, envelope_error"| BE
  OP -->|"/admin/v1, Bearer sga_, loopback"| SRV
  SRV -->|"async batch insert: checks, events; explain reads checks"| CH
  SRV -->|"keys, tenants, rules, key usage, admin writes"| PG
  SRV -->|"SET nonce NX, PUBLISH rule_invalidation, flows_changed and api_keys_changed"| VK
  VK -->|"rule_invalidation, api_keys_changed"| SRV
  VK -->|"flows_changed"| WRK
  WRK -->|"SELECT events"| CH
  WRK -->|"read flow_specs, UPSERT rules, write flow_previews and run status"| PG
  WRK -->|"PUBLISH rule_invalidation"| VK
```

- The collector makes no network calls of its own. You bundle the npm package, or load the script the server serves at an immutable, versioned URL (section 10.5) through the tag with an SRI hash that `bootstrap init` and `signalgate admin collector-config` print. The server calls only its datastores (no telemetry, ADR-19), and the clients call only the `base_url` you pass them.
- Your backend calls `/v1/check` before the protected action and `/v1/log` for both the action and its later success. `/v1/log` writes to `signalgate.events`, the only table the worker mines; `/v1/check` writes to `signalgate.checks`, which the worker never reads (explain reads it back). Keeping the two apart stops verdicts from feeding back into mining.
- **Server and worker share data only** (ADR-3): Postgres tables, the ClickHouse table `events` and two Valkey channels, with every type they share defined once in `internal/core`. Neither process calls the other over the network, and neither imports the other's packages.

### 2.2 Containers and processes
`compose.yml` runs every SignalGate service from one release image, each with its own subcommand, beside Postgres, Valkey and ClickHouse. `compose.yml` and its comments are the reference: [What runs](self-hosting.md#what-runs) lists the services in start order, and section 8.4 lists the compose settings. Server and worker always run in separate containers (ADR-4): mining is the memory-heavy part, and a worker that hits its memory limit must not take `/v1/check` down with it.

**Listeners.** `signalgate serve` opens three listeners and `signalgate worker` only the ops one: data (`SIGNALGATE_ADDR`, the routes of section 10.1), admin (`SIGNALGATE_ADMIN_ADDR`, `/admin/v1`) and ops (`OPS_ADDR`, `/metrics` and the worker's `/healthz`). Their defaults are in section 8.2, and the compose ports in [Ports](self-hosting.md#ports).

- The admin API is a superuser API, so it gets its own port, and opening the data port can never expose it (ADR-5).
- Boot refuses a non-loopback admin or ops address unless `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`, and in dev mode (`SIGNALGATE_ENV=dev`) every listener must be loopback whatever that flag says. Compose sets the flag in `server` and `worker`, because a container has to bind all its interfaces for port publishing and in-network scraping; it then publishes the admin port on host loopback only and never publishes ops.

**What to expose.** Browsers need only the collector script, `/v1/collector/…`. Your backends call `/v1/check` and `/v1/log` over your internal network, or through a proxy restricted to them. Never proxy the admin port or the ops port. The proxy in front of the data port terminates TLS, caps bodies at 64 KiB as the server does and applies the rate limit the server does not have ([Expose it through a TLS proxy](self-hosting.md#expose-it-through-a-tls-proxy)).

**Volumes and network.** Secrets live in three named volumes, split so that each service sees only what it needs, beside two data volumes ([Volumes and backups](self-hosting.md#volumes-and-backups)). The keyring is never mounted into `cli`, `demo` or `worker`: the demo seals envelopes with its tenant's public collector config, fetched from the admin API. Every service but `secrets` joins the compose network `signalgate` (section 2.1 draws the traffic on it), which a containerised app joins to call `http://server:8080`.

### 2.3 Repository layout
One Go module (`github.com/SignalGate/signalgate`) builds one static binary from `cmd/signalgate`. The Go client is a nested module, so importing it never pulls the server's dependencies; `examples/go` is a module of its own as well.

`internal/` holds every package of the binary, each with its subsection in section 4, and `migrations/` the Postgres and ClickHouse migrations the binary embeds. `collector/browser` is the browser collector and `clients/` holds the six server clients. `docs/` holds this document, the guides, `api/openapi.yaml` and the recipes the CLI embeds; `examples/` the integrations; `testdata/` the shared contract fixtures, the one test-only RSA key and the fixtures of the repository checks; `scripts/` the release-version script; `.github/` the workflows. The root holds the compose files, `.env.example`, the `Dockerfile`, the `Makefile`, the release and lint configs, and the policy files.

Each client and the collector ship byte-identical copies of the root `LICENSE` and `NOTICE` (`TestLegalFiles_PackageCopies` in `internal/ci`). The binary's `THIRD_PARTY_NOTICES` is generated by `make notices` and never committed; the collector's own, for the md5 code it vendors, is a committed file of its package.

### 2.4 Technology stack
Versions live in `go.mod`, the `package.json` files, `pyproject.toml`, the Java client's `pom.xml`, the PHP client's `composer.json`, the .NET client's project files, `compose.yml` and the `Dockerfile`. This table names each choice and why.

| Area | Choice | Why |
|---|---|---|
| Language | Go; the Go client keeps a Go 1.22 floor | one static binary for server, worker and CLI, in a distroless image |
| HTTP | Gin | its route table lets a test check every route against the OpenAPI file |
| Postgres driver | pgx | transactions and `FOR SHARE` locks for the rules UPSERT; advisory locks for migrations |
| ClickHouse driver | clickhouse-go | batch inserts for the sink; streamed scans for the miners |
| Valkey client | go-redis | Valkey speaks the Redis protocol and is BSD-licensed; plain Redis works too, so the variables stay `REDIS_*` |
| Rule index and miner sets | RoaringBitmap/roaring | cheap exact-match lookups in the engine and itemset intersections in ECLAT |
| Migrations | golang-migrate | migrations embedded in the binary, so setup needs no extra step |
| IDs | google/uuid (`NewV7`) | a time-ordered `check_id` narrows the explain query to one or two daily partitions |
| Logs and metrics | `log/slog`; Prometheus text from `internal/obs` | no metrics client dependency |
| Tests | testify, testcontainers-go, kin-openapi | throwaway datastores; every handler test's requests and answers validated against `docs/api/openapi.yaml` |
| Collector | TypeScript, tsup, vitest, playwright-core | ESM, CJS and an IIFE from one source; no build time embedded, so the SRI hash is reproducible |
| Clients | each runtime's own HTTP stack, plus `requests` in Python | `requests` is the only third-party runtime dependency of any client |
| Datastores | Postgres, Valkey and ClickHouse, at the images `compose.yml` names, which the tests also start | config and rules; nonces and pub/sub; columnar events and CUBE pushdown |
| Image | distroless static, nonroot, linux/amd64 and linux/arm64 | no shell or package manager; health checks use `signalgate healthcheck` |
| CI and release | GitHub Actions, GoReleaser | section 7a |

## 3. Core concepts and domain model

This section defines the nouns the rest of the document uses. Each concept names the package that owns it and the guide that explains its use; section 4 goes deeper per package, and section 10 gives the byte-level and column-level contracts.
```mermaid
flowchart LR
  ADM["admin token sga_<br/>one per deployment, superuser"]
  T["tenant<br/>id · collector_id · invalid_envelope_action"]
  K["API key sgk_<br/>only the SHA-256 hash is stored"]
  CC["collector config sgc1_<br/>{v, kid, spki, cid}"]
  F["flow<br/>method → target_method"]
  R["rule<br/>auto or manual"]
  EV[("events<br/>written by /v1/log, mined")]
  CK[("checks<br/>written by /v1/check, never mined")]
  ADM -- "manages every tenant" --> T
  T --> K
  T --> CC
  T --> F
  EV -- "read by the worker" --> F
  F -- "UPSERT auto rules" --> R
  R -- "evaluated on tenant:method" --> CK
```
### 3.1 Tenant
- A tenant is a namespace for API keys, flows, rules and events: a row of `tenants` (store in `internal/storage`, formats in `internal/core/tenant`). `bootstrap init` creates `default`, and the CLI's `--tenant` defaults to it, so a single-app install never has to name a tenant.
- `collector_id` is a random, unique and public id. It is copied into the tenant's collector config and sealed inside every envelope, which is how the server tells one tenant's pages from another's (section 3.5).
- `invalid_envelope_action` (`dry_run_block` by default, or `block`) is the verdict a check gets when its envelope is missing or bad, unless a rule on request fields gives a stricter one (section 3.15).
- Deleting a tenant revokes its keys and removes its flows and rules in one transaction, with no worker needed; a deleted id or `collector_id` is never handed out again. The API document describes every tenant route.
- **In v0.1, tenants are namespaces, not security boundaries** (ADR-6). The admin plane takes the tenant only from the URL path, the data plane only from the API key, and every by-id SQL statement also filters on `tenant_id`. The only admin credential is a superuser over every tenant (section 3.3).
### 3.2 API key
- A tenant's data-plane credential: `sgk_` followed by 32 random bytes and their CRC32 checksum (section 10.6), generated and checked only in `internal/core/credential`, whose package comment gives the format and why it carries a checksum. Documented example values are refused although their checksum is valid.
- `api_keys` (`internal/storage`) stores only the SHA-256 hash and a display prefix; the raw key is shown once. A tenant's last key may be revoked, because a leaked key must always be revocable.
- `internal/server/middleware` checks the format offline, then looks the hash up with its tenant through `middleware.KeyCache`, which reads Postgres when the key is not cached or its row is older than 30 s, and keeps revoked and expired rows too; the status, expiry and tenant checks run on every call. Every refusal is a 401, and every well-formed key that fails gets the same message, so the body never tells whether a well-formed key exists; the cache's timing, and its answers while Postgres cannot be read or its slots are taken, can tell a caller who already has a key whether the server has read it ([threat model](threat-model.md#what-the-data-plane-tells-a-caller)). A failed lookup is a 500: the data plane fails closed here, it never allows, except that a key read in the last 5 minutes answers from the cache when its refresh fails (counted as `stale`). A lookup has 1 s (`middleware.KeyLookupTimeout`), so a stalled Postgres fails it closed too, inside the clients' 3 s timeout.
- A revoke, a tenant change or a tenant delete drops the tenant's cached keys on the server that handled it before it answers, and the `api_keys_changed` message (section 10.11) drops them on the other servers; a server that misses it reads the key again within 30 s.
### 3.3 Admin token
- One static bearer for the whole deployment: `sga_` with the API key's construction (`internal/core/credential`), a superuser over all tenants, accepted only on the admin listener (section 2.2, ADR-5).
- It comes from `bootstrap secrets` (the `admin_token` file on the `sg-app-secrets` volume) or from `SIGNALGATE_ADMIN_TOKEN` or `SIGNALGATE_ADMIN_TOKEN_FILE`. `serve` refuses to boot on a value that fails the credential check and compares the bearer with it in constant time; in dev mode only, an unset token makes `serve` print an ephemeral one.
- The admin middleware in `internal/server/middleware` turns it into a principal and checks it against the path tenant on every `/admin/v1` route, the one place a narrower token would plug in. [The admin token](self-hosting.md#the-admin-token) gives the rotation steps.
### 3.4 Collector config
- `sgc1_` plus the base64url of `{"v":1,"kid":"…","spki":"…","cid":"…"}`: the newest RSA-2048 public key of the deployment's keyring, its id (the first 8 bytes of its SHA-256, ADR-8) and the tenant's `collector_id`. `internal/core/collectorconfig` encodes and checks it; its package comment gives the canonical form.
- **It is public by design**, like a publishable key. `bootstrap init` writes it to `credentials.json`, and `GET /admin/v1/tenants/{tenant}/collector-config` serves it with a ready script tag. `createCollector({config})` requires it (there is no built-in key or server address) and checks it as the server decodes it.
- Private keys never leave the server: they are `<kid hex>.pem` files in `SIGNALGATE_RSA_KEYS_DIR`, loaded by the keyring in `internal/envelope` at start and on `SIGHUP`, and the newest is the file with the latest modification time. Every key in the ring opens envelopes until `signalgate keys retire` removes it ([The RSA keyring](self-hosting.md#the-rsa-keyring)).
### 3.5 The `sgo1` envelope
The collector produces the envelope; your backend forwards it unparsed; `internal/envelope` opens it, and `signalgate seal` builds one for tests and demos.
- `sgo1.` plus the unpadded base64url of a blob laid out in section 10.4. The clear-text tag rejects a foreign shape before any crypto runs, and the `kid`, a hash of the public key (ADR-8), names the keyring key that opens it, so an envelope sealed for another deployment fails as `ENVELOPE_KEY_UNKNOWN`.
- The inner JSON is exactly `{cid, ts, nonce, fp}`, decoded strictly: an unknown or repeated member refuses the whole envelope. `fp` maps field names to values (section 3.7), and `cid` must match the API key's tenant, else `ENVELOPE_TENANT_MISMATCH`.
- **The envelope is friction, not proof** (ADR-7). It keeps fingerprint values out of your logs, binds each envelope to one tenant and, with section 3.6, makes it single-use and short-lived. It does not stop forgery, because the config is public; detection comes from the mined rules ([threat model](threat-model.md#the-envelope-is-friction-not-proof)).
### 3.6 Replay protection
- After decryption and the `cid` check, the replay guard (`internal/envelope`) accepts an inner `ts` at most `REPLAY_MAX_AGE` (5m) old and at most `REPLAY_CLOCK_SKEW` (30s) ahead, then claims the nonce in Valkey with `SET … NX` under a tenant-scoped key (section 10.11). The key's TTL is derived, never configured, as `REPLAY_MAX_AGE + REPLAY_CLOCK_SKEW + 1s`: an envelope stamped at the edge of the allowed skew stays age-valid that long after its first use.
- `/v1/check` and `/v1/log` share one nonce space, so every call needs its own envelope (section 3.15).
- **The guard fails open.** If Valkey fails or a claim takes over 1 s at runtime, the request proceeds, `replay_fail_open_total` counts it and `/readyz` answers degraded (section 7.5). A Valkey that answers pings but refuses writes reads ready until the next claim fails. Outside dev mode, Valkey unreachable at boot is fatal for `serve` and `worker`.
- The request's own `timestamp` must be within 10 minutes of server time, else 422 `TIMESTAMP_OUT_OF_WINDOW`. It checks the integrator's clock and keeps partitions close to receive time; it runs before the envelope is opened, so a refused request spends no nonce, and it is never compared with `ts`. [Replay and tenant binding](threat-model.md#replay-and-tenant-binding) has the rest.
### 3.7 Event and the field table
- An Event is one unit of input for the engine and the miners: the request's `user_id`, canonical `ip`, `method` and `timestamp`, the API key's tenant and the envelope's `fp` fields, assembled by `internal/server/dataplane` into the server-only type in `internal/model`. `custom` is kept for analytics and never matched by rules.
- The canonical field table exists once, in `internal/core/fields`: one row per browser field with its name, type, ClickHouse column, `minable` flag and numeric range (section 10.7). `ip`, `method`, `tenant_id` and `user_id` are request fields, not rows; rules may name them too. `signalgate admin fields` lists both, and the export `testdata/fields.json` beside the package feeds the Go and TypeScript tests.
- **Named keys end to end:** the collector's `fp` key, the Event JSON tag, the ClickHouse column and the rule field are one string, and tests fail when a name lacks its tag or column. `fp` passes through the table as an allowlist: a value of the wrong type or range refuses the whole envelope (`ENVELOPE_FIELD_INVALID`), and unknown or server-set names are dropped and counted.
- **One text form.** The engine compares every value as a string, and a float is rendered as ClickHouse's `toString` renders it (`internal/core/fields/text.go`), so a miner's value and the engine's agree. A field is *missing* when it is NULL, `''` or an empty array. The miners also read the string `[]` as missing in any column, the engine only in the array fields, so a `missing` rule mined from such rows can only under-block.
- **Arrays are not minable in v0.1**: the string a miner reads for `languages` or `webrtc_local_ips` differs from the one the engine matches. Mine `languages_length` instead; both arrays stay usable in manual rules.
### 3.8 `method` and `target_method`
- `method` names the step you protect (for example `signup`); `target_method` names the event that shows the step really succeeded (for example `signup_verified`). Both are strings you choose, trimmed, and they must differ (`internal/core/flowspec`).
- A flow mines the `events` rows of either method. Its rules belong to `method`: the engine evaluates them on `/v1/check` calls with that method, in the partition `tenant:method`.
- Only `/v1/log` writes to `events`, so log the protected step as well as checking it.
- **Target events must arrive through `/v1/log` with a fresh envelope from the same browser.** One your backend logs by itself (a payment webhook, a delivery receipt) has no envelope, lands in the missing-value cohort, and makes the real browsers' clusters look as if they never convert; tying it to a browser would take an ID join (ADR-1). [How flows and rules fit together](flows-and-rules.md#how-flows-and-rules-fit-together) gives the operator's view.
### 3.9 Flow
- A flow is a named mining job of one tenant: a row of `flow_specs`, keyed by tenant and name, that holds the spec JSON, `enabled` and the last run's status, error and metrics. The spec is decoded, defaulted and validated once, in `internal/core/flowspec`, for the admin API and the worker alike; section 3.21 gives the defaults and bounds.
- The worker runs one runner per `(tenant, flow)` (`internal/worker/flow`) and honours the stored `strategy`, `schedule`, `included_fields`, `wall_clock_budget` and `rule_lifespan` (ADR-14). `method` is fixed at create, because auto rules belong to their `tenant:method` partition; a `PUT` that changes `action` takes the go-live path of section 3.16.
- **Pausing removes rules through the worker; deleting does not need it.** A pause changes only `flow_specs`, and the worker's next reconcile soft-deletes the flow's auto rules, so with no worker running they match until they expire. A delete soft-deletes them in its own admin transaction.
- [Flows](flows-and-rules.md#flows) covers creating, running, changing, pausing and deleting a flow, and every `last_run_status`; `guard_tripped` is the guard of section 3.18.
### 3.10 Cohort conversion
- For a cluster C (the events that share a set of field values) inside `analysis_window`:
  `conversion(C) = count(target_method events in C) / count(method events in C)`
- C becomes a rule when `conversion(C) < conversion_threshold` and C holds at least `min_num_el_in_group` events of the two methods together. A cluster with no `method` events has no defined ratio and never becomes a rule.
- `internal/worker/eclat` evaluates this on roaring bitmaps in memory; `internal/worker/cube` evaluates it in the `HAVING` clause of one ClickHouse `GROUP BY CUBE` query. The emission test is therefore written twice, in Go and in SQL, and a T1 conversion-parity test in `internal/worker/dataset` keeps the two equal. Only the run-level ratios in RunMetrics (section 3.19) come from one shared helper.
- The miners never select `user_id` and never link a `method` event to a `target_method` event (ADR-1). `user_id` only keys the deterministic sampling of an ECLAT load over `MAX_DATASET_ROWS` (section 4.24); CUBE runs are never sampled.
- Missing values are a bucket of their own and are emitted with the `missing` operator, never as `equal ''`.
### 3.11 Rule
- A rule is a row of `rules` (section 10.9): an `auto` or `manual` rule on one tenant and one `method`, with `predicates` (at most one per field, all of which must match), an `action`, a `priority`, an optional `expiration_time` and, for an auto rule, its `source_flow`. Its Go type is in `internal/core/rule`.
- **Auto rules** are written only by the worker (`internal/worker/store`), in one transaction per run, under an UPSERT identity that includes `source_flow`: two flows that mine the same predicates own two rows, and a rule mined again keeps its id. `action` and `priority` come from the flow row at save time (section 4.25).
- **Manual rules** go through the admin API (section 10.8, and [Manual rules](flows-and-rules.md#manual-rules)), which lists auto rules but refuses to change them (409 `RULE_AUTO_READONLY`), because the next run would overwrite the change.
- Every rule write publishes its `tenant:method` on `rule_invalidation`, and `internal/rulesync` rebuilds that engine partition and swaps it in atomically (ADR-2), with a full reload every 60 seconds as the fallback. A rule stops matching at its `expiration_time` without waiting for a reload.
### 3.12 Predicate operators
`internal/engine` compiles each predicate once, at load, and indexes it by class: `equal` and `in` in a roaring inverted index, `mask` in a CIDR list, `prefix`, `regex`, `gt` and `lt` in a linear scan, and `missing` checked only for fields the event lacks.

- [Predicates](flows-and-rules.md#predicates) gives each operator's match, API shape and `--pred` form. A predicate names a field of the field table or a request field (`ip`, `method`, `tenant_id`, `user_id`), and only `missing` matches an absent field.
- A write is compiled through the engine before it is stored. At load, a stored rule that does not compile (an unknown action or operator, an unknown field, a bad value) is dropped whole and counted in `rules_invalid_total{reason}`: a broken predicate never widens a rule into matching on fewer fields.
- **Canonical IPs.** The request `ip` must be exactly one IP literal without a zone; it is stored, mined and matched in compressed lower-case form, with an IPv4-mapped address unmapped (`::ffff:192.0.2.4` becomes `192.0.2.4`). `ip` values of `equal` and `in` are normalised the same way at write time, and a `mask` is stored masked, an IPv4-mapped prefix as its IPv4 form, so one rule covers both forms that dual-stack servers report.
### 3.13 Verdicts and resolution
- There are exactly three actions, `allow`, `dry_run_block` and `block`, the same in the Postgres `CHECK`, the engine, both APIs and the clients (ADR-11).
- `internal/engine` resolves the matched rules: the highest `priority` wins; on equal priority the stricter action wins (`block` over `dry_run_block` over `allow`); no match means `allow`.
- **Only `block` blocks.** `dry_run_block` is a shadow verdict that your application treats as allow (section 3.16), and the clients treat an unknown future action as allow, with a warning.
- **A false positive is fixed with an allow rule, not by deleting** (ADR-17). A manual rule's priority range (up to 10000) outranks every flow's (up to 1000), so a manual `allow` can always sit strictly above an auto block, while an auto rule cannot be deleted and would be mined again anyway. [Fix a false positive](flows-and-rules.md#fix-a-false-positive) gives the steps.
### 3.14 `check_id`
- Every 200 answer of `/v1/check` carries `check_id`, a UUIDv7 that `internal/server/dataplane` generates once the request has passed its checks and writes with the check row to `checks`. Log it next to your own request.
- Explain (`GET /admin/v1/tenants/{tenant}/checks/{check_id}`, CLI `signalgate admin explain`) is a one-row lookup: the time inside the UUIDv7 bounds the ClickHouse query to one daily partition (two around midnight UTC), so it needs no extra index (ADR-9). [Explain a verdict](integration.md#explain-a-verdict) gives its answer and its time bounds.
- The data-plane answer never lists matched rules: an application that echoes it to a browser would give attackers a rule oracle.
### 3.15 `envelope_error` and `invalid_envelope_action`
- **A bad envelope is a verdict, not an error** (ADR-10). Every envelope failure an end user can cause, from a missing envelope through the replay guard, gets the normal answer: on `/v1/check` a 200 with the tenant's `invalid_envelope_action` and the reason in `envelope_error`, on `/v1/log` a 202. On `/v1/check` only the rules whose every predicate names a request field (`ip`, `method`, `tenant_id`, `user_id`) still apply, because the server has those fields without the envelope: the verdict is the stricter of the tenant's action and the one those rules resolve to (`engine.Stricter`), so a manual block on an IP or a user holds when the envelope is stripped, broken or replayed, and an `allow` rule cannot lower the tenant's action. A rule that also tests a fingerprint field is not applied, since its `missing` predicates would match the empty event by accident. The row lists the rules that applied, and explain shows them.
- Why: anyone can omit, garble or replay an envelope. If that produced a 4xx, the clients would raise, and the obvious handling (catch and allow, since real users with skewed clocks hit the same errors) would turn a bad envelope into a free bypass that needs no crypto at all.
- The four codes that reveal only public facts are returned as they are; the rest collapse to `INVALID_PAYLOAD` or `REQUEST_REJECTED` (section 10.2). The raw code always goes to the access log and the stored row. Caller bugs that no end user can cause stay 4xx, and the clients replace an envelope over 48 KiB so that it never draws a 413 (section 10.1).
- `/v1/log` stores such an event with no fingerprint fields, so traffic without a valid envelope is a cohort the miners see. A replay-guard rejection is counted but not stored, because a client's log retry resends the same envelope after a lost answer.
- `invalid_envelope_action` applies only to an envelope that is missing or does not open. An envelope that opens is evaluated as usual, whatever fingerprint it seals, the empty `{}` included, and a replay gets the same verdict as a missing envelope.
- Keep `dry_run_block` until you know the share of real users without a valid envelope, which `/admin/v1/status` and `signalgate doctor` report, then switch to `block`. [`envelope_error`](integration.md#envelope_error) lists the codes and their usual causes.
### 3.16 Shadow mode
- New flows default to `action: dry_run_block`, which the docs call shadow mode (ADR-15). Its rules are mined, stored and evaluated exactly like live ones: `/v1/check` returns `dry_run_block`, your application allows, and the would-be blocks are recorded in `checks` for review.
- Going live is one `PATCH {"action":"block"}` on the flow (`internal/server/admin`). One transaction updates the flow spec and then the `action` of the flow's live auto rules, and their `tenant:method` invalidations are published, so the change applies at the next partition reload instead of the next run. A run already in flight cannot revert it, because the worker's UPSERT reads `action` from the flow row. While the guard is tripped, going live is refused (section 3.18).
- [Shadow mode and going live](flows-and-rules.md#shadow-mode-and-going-live) gives the review steps and the commands.
### 3.17 Preview
- A preview is one mining pass of a stored flow, enabled or paused, optionally with a partial spec override, filed as the flow's row of `flow_previews` by `POST /admin/v1/tenants/{tenant}/flows/{name}/preview`. It never writes rules, never publishes an invalidation and never touches the flow's `last_run_*`.
- `internal/worker/flow` runs it under the same mine slots, strategy registry and capped load as a scheduled run (section 4.24), and `internal/worker/store` writes its status and result: the RunMetrics, what the guard would decide and the strongest candidate rules (section 10.12). A newer request supersedes an older one, because the final write lands only while `requested_at` is unchanged.
- [Preview](flows-and-rules.md#preview) covers the CLI, the override rules and the statuses.
### 3.18 Blast-radius guard
- After mining and before the UPSERT, every scheduled run checks its RunMetrics (section 3.19) in `internal/worker/flow`. It stores **none** of its rules and ends `guard_tripped` when either condition holds:
  - `base_conversion < conversion_threshold`: the whole population converts below the threshold, which usually means a misspelled `target_method` or target events that are never stored (section 3.15);
  - `prediction_if_block.blocked_fraction > max_blocked_fraction`: the mined rules would block more than that share of the events the run loaded.
- When `blocked_fraction` alone held, the run extends the flow's live auto rules it mined again (the UPSERT identity of section 3.11): their expiry becomes `GREATEST(expiration_time, LEAST(now() + rule_lifespan, updated_at + 24 hours))`, and nothing else of the row changes, `updated_at` included. `updated_at` is the last UPSERT of the row or the last change of the flow's action (section 3.16), so trips alone never keep a rule more than 24 hours past its last save, and a flood that leaves `base_conversion` at or above `conversion_threshold` no longer ends a flow's earned protection after one `rule_lifespan`. A larger flood of events that do not convert trips `base_conversion` too and extends nothing. Expired and soft-deleted rows stay as they are; the write reads the flow row `FOR SHARE` as the UPSERT does, and publishes the partition when a row changed. A failed extension is logged and counted, and the run stays `guard_tripped`. Any other trip writes and publishes nothing.
- The guard exists because shadow mode would otherwise hide a flow that blocks everyone until the moment it goes live (ADR-16). It does not depend on the rule count, so a misspelled target shows before anyone goes live, and a sampled run's ratios are compared as they are. While the last run is tripped, going live answers 409 `GUARD_TRIPPED` unless `?force=true` is given.
- [The blast-radius guard](flows-and-rules.md#the-blast-radius-guard) gives the rest: strict comparisons, the counters, and what a tripped run leaves in place.
### 3.19 RunMetrics
`internal/core/runmetrics` defines the JSON written to `flow_specs.last_run_metrics` by every scheduled run that ends `ok`, `zero_rules` or `guard_tripped`; any other outcome leaves the previous value, so compare its `computed_at` with `last_run_at`. A preview writes the same shape under `metrics` in `flow_previews.result`. It is the main signal for tuning a flow, and the guard reads it. [Run status and metrics](flows-and-rules.md#run-status-and-metrics) explains each member, and section 10.12 gives the shape.

`rules_mined` counts the rules the run emitted, before the store's write-time checks (the comment of `rules.go` in `internal/worker/store`). `blocked_fraction` and the choice of `ok` over `zero_rules` count them too, so a run whose every rule the store drops ends `ok` with no rule written, which `worker_rules_rejected_total` shows. A ratio with a zero denominator is `null`, never infinity, except `blocked_fraction`, which is then 0. A sampled run's counts are the sample's; multiply by `1/sample_rate` to estimate the window's.
### 3.20 Retention
- `events` and `checks` are partitioned by day and expire by TTL in whole parts after `CH_RETENTION_DAYS`, so a row lives N to N+1 days. Partitions follow receive time, because the request `timestamp` is bounded (section 3.6).
- Only `bootstrap init` and `signalgate migrate` reconcile the TTL to the setting (`internal/migrate`), and a shorter TTL needs `CH_RETENTION_ALLOW_SHRINK=true`, because it deletes data that longer flows read.
- A flow's `analysis_window` may not exceed `CH_RETENTION_DAYS` days (90d when it is 0). Both processes check the configured value, never the table's effective TTL, so they apply the same bound (ADR-13), and a stored flow that no longer fits is skipped as `invalid` and loses its auto rules. With `CH_MANAGE_SCHEMA=false` or `CH_RETENTION_DAYS=0`, keep the setting no larger than the real TTL: `serve` warns at boot when they differ, and `signalgate doctor` reports a longer window. [Retention](self-hosting.md#retention) gives the operator's steps.
### 3.21 Flow defaults and bounds
`internal/core/flowspec` applies these defaults and enforces these bounds, for the admin API and the worker loader alike. A doc test parses the block below against that package, so change both in one pull request. Every bound is final from v0.1.0: tightening one later would make existing stored flows fail validation. A key the spec does not have is refused (`unknown_field`), and JSON `null` is read as absent.

<!-- defaults:begin -->
| field | default | bound |
|---|---|---|
| `strategy` | `eclat` | a registered strategy: `eclat` \| `cube` |
| `schedule` | `20m` | 1m–24h |
| `wall_clock_budget` | `15m` at the default `schedule`; otherwise `min(0.75 × schedule, schedule − 30s)`, clamped to [10s, 2h], derived after `schedule` | [10s, 2h], and `wall_clock_budget` + 20s < `schedule` |
| `included_fields` | the 14 fields of the medium flow (section 3.22); none for `cube` | non-empty, ≤ 20, every name a `minable` field of the field table (else 400 `FIELD_NOT_MINABLE`), no name twice; `cube`: required, ≤ 8 |
| `rule_lifespan` | 1.5 × `schedule`, clamped to [1h, 30d] | [`schedule`, 30d] |
| `analysis_window` | `96h` | (0, `CH_RETENTION_DAYS`]; (0, 90d] when `CH_RETENTION_DAYS=0` |
| `conversion_threshold` | `0.05` | [0, 1] |
| `min_num_el_in_group` | `50` | [10, 1e6] |
| `max_itemset_size` | `7` | [1, 20] |
| `max_divisions_per_field` | `100` | [1, 100] |
| `inner_pool_size` | `4` | [1, 64] |
| `max_num_rules_flow` | `1000` | [1, 10000] |
| `max_blocked_fraction` | `0.2` | [0.01, 1] |
| `action` | `dry_run_block` | `block` \| `dry_run_block` |
| `priority` | `20` | 0–1000 |
| `enabled` | `true` | `true` \| `false` |
| `method` | required | ≤ 128 characters of valid UTF-8, trimmed, ≠ `target_method`; immutable after create |
| `target_method` | required | ≤ 128 characters of valid UTF-8, trimmed, ≠ `method` |
<!-- defaults:end -->

`enabled` is a column of `flow_specs`, not a key of the stored spec: it is optional on create and required on `PUT`. `cube` ignores `max_divisions_per_field` and `inner_pool_size`. [Spec fields](flows-and-rules.md#spec-fields) says what each field controls.
### 3.22 Recommended setup: light, medium and high
The recommended way to protect one step is three flows on the same `method` / `target_method` pair, created from the recipe `docs/recipes/light-medium-high.yaml` by `signalgate admin protect`, the recipe's command (ADR-14). `protect status`, `live`, `shadow`, `pause`, `resume` and `delete` act on the step's three flows together. Like `flows apply`, which applies any recipe, `protect` stays client-side: the server has no recipe or step concept. A fast `cube` flow (light) and two wider `eclat` flows (medium and high) run in parallel with one priority and one action, because the recipe sets only `strategy`, `schedule`, `wall_clock_budget` and `included_fields`, and every other key takes its default; the step-level keys (`conversion_threshold`, `min_num_el_in_group`, `analysis_window`, `max_blocked_fraction` and `max_num_rules_flow`) take theirs unless `protect --set` gives them, the same value to all three flows. The recipe file is the reference for the three specs, and [the flows guide's recipe section](flows-and-rules.md#the-three-flows-of-a-protected-step) covers flow names, re-runs and recipes of your own. Light's cube rules are the coarsest; the per-flow guard (section 3.18) and shadow mode catch an over-broad one before go-live. A single flow with every default is the minimal alternative: its defaults equal the medium flow.

## 4. Components

This section has one subsection per package, as built: what the package does, the one invariant a change to it can break, and where the rest lives. Sections 4.1 to 4.18 cover the binary, the shared core, the server packages and the operator tooling; 4.19 to 4.25 the worker; 4.26 the browser collector; 4.27 the six clients; 4.28 to 4.36 the remaining packages. Everything under `internal/` may change in any 0.x release (section 9): navigate by package path, and treat the Go identifiers named here as descriptive unless section 9 lists them. Each package's tests sit beside it and their names state its other promises. Tests are tiered T0 (unit, no Docker), T1 (testcontainers) and T2 (the compose smoke), as defined in section 7.7.

The `serve` process at a glance. `internal/app` builds all of it from the configuration that `internal/config` loads, and `internal/obs` serves `/metrics` on the ops listener:
```mermaid
flowchart LR
  MW["internal/server/middleware"] --> DP["internal/server/dataplane<br/>:8080"]
  MW --> AD["internal/server/admin<br/>127.0.0.1:8081"]
  DP --> EN["internal/envelope"]
  DP --> EG["internal/engine"]
  DP --> SK["internal/sink"]
  AD --> ST["internal/storage"]
  RS["internal/rulesync"] -- "Reload / ReloadAll" --> EG
  RS --> ST
  EN -- "nonce SET NX" --> VK[("Valkey")]
  AD -- "publish tenant:method, flows_changed, api_keys_changed" --> VK
  VK -- "rule_invalidation" --> RS
  VK -- "api_keys_changed" --> MW
  ST --> PG[("Postgres")]
  SK -- "batch insert" --> CH[("ClickHouse")]
  AD -- "explain read" --> CH
```

### 4.1 `cmd/signalgate`
The only `main` package of the product. It hands the first argument's subcommand to the package that owns it and turns the result into an exit status: 0, 1 when a role fails, 2 for a usage error. No business logic lives here, and every SignalGate compose service runs this one binary. `signalgate --help` lists the subcommands; each is tested in its owning package, and the T2 smoke runs the binary whole (section 4.34). The invariant: every value a usage error echoes passes through `internal/cli/redact`, so a URL with a password or a misplaced credential prints as `<redacted>` (`TestRun_UsageErrorsEchoNoSecret`).

### 4.2 `internal/app`
Turns the loaded configuration into a running `serve`, `worker` or `migrate` process: it opens the Postgres, ClickHouse and Valkey clients, loads the keyring, builds the stores, engine, rule sync, sink and handlers, binds the listeners, and owns signal handling and the shutdown order (`shutdownPlan` in `internal/app/shutdown.go`). It is plain constructor wiring. Boot refuses any unmet precondition and applies no migration ([troubleshooting](troubleshooting.md#start-up-readiness-and-the-worker)). The invariant: every HTTP server has a 5 s header timeout, 10 s read and write timeouts and a 60 s idle timeout, and no router trusts a forwarded header (`newHTTPServer`, `newRouter`). The cross-package T1 tests live here.

### 4.3 `internal/core`
The one Go copy of every contract the server, the worker and the CLI share, with no I/O and no server or worker import: `internal/core/flowspec` (section 3.21), `internal/core/fields`, `internal/core/credential` (section 10.6), `internal/core/collectorconfig`, `internal/core/rule` (with the `rule_invalidation` grammar), `internal/core/runmetrics` (section 3.19), `internal/core/preview` and `internal/core/tenant`. Each pins its contract with fixtures under its `testdata/`. The invariant: no other package redefines a rule, a flow spec or the field table, and the admin plane and the worker's loader run the same `Decode` and `Validate` under the same `Limits`, so a spec the API stores is a spec the worker runs.

### 4.4 `internal/server/dataplane`
The handlers of the data listener and nothing else: `POST /v1/check`, `POST /v1/log`, the collector script, `/healthz` and `/readyz` (`docs/api/openapi.yaml`, section 10.1). Both calls run one order: the API key (section 4.6), the 64 KiB body, the timestamp window, then the envelope (section 4.8). The invariant: 4xx answers are reserved for caller bugs no end user can cause (section 10.2), so a missing or unusable envelope is a verdict with the tenant's `invalid_envelope_action`, never an error (ADR-10, `TestCheck_EnvelopeFailuresAreVerdicts`), made stricter only by the rules on request fields (section 3.15, `TestCheck_RequestFieldBlockHoldsWithoutAnEnvelope`). The answer never names the matched rules or the tenant. Its test harness checks every request and answer against the API document.

### 4.5 `internal/server/admin`
`/admin/v1` on the admin listener; the data listener never mounts it. Routes, bodies and error codes are in `docs/api/openapi.yaml` (section 10.8); what flow, preview and rule writes do is in the [flows and rules guide](flows-and-rules.md), and explain in section 6.9. The invariant: every route runs behind `middleware.AdminAuth` and the 1 MiB body limit and calls `middleware.Authorize` with the path tenant before it touches a store, and every by-id statement carries that tenant (ADR-6; `TestRoutes_RequireTheAdminToken`, `TestRoutes_CallAuthorize`). Invalidations are published after the commit; a failed publish is logged, and the periodic syncs pick the change up. A key revoke, a tenant change and a tenant delete also drop the tenant's keys from this process's key cache before they answer (`admin.KeyCache`, `TestKeyWrites_DropTheTenantsCachedKeys`, `TestRunServe_KeyChangesApplyAtOnceWithoutValkey`).

### 4.6 `internal/server/middleware`
The HTTP handling both listeners share, always in this order: `RequestID`, `AccessLog`, `Recovery`, the authentication (`APIKeyAuth` for `sgk_` keys, `AdminAuth` for the `sga_` token), `BodyLimit` (64 KiB data, 1 MiB admin), then the handler. The invariant: authentication runs first, so an unauthenticated request never costs a body read or an RSA operation (`TestIntake_AuthBeforeBody`). A well-formed key that is refused gets one 401 whatever the reason, and a lookup error, or a lookup still unanswered after 1 s, fails closed with 500 (`TestAPIKeyAuth_OneAnswerForEveryRefusal`, `TestAPIKeyAuth_StalledLookupFailsClosedAtTheDeadline`). `KeyCache` sits in front of the store: a row is fresh for 30 s, a failed refresh answers with a row read less than 5 minutes ago, one read per key hash runs at a time, and the reads of keys that are not cached take one of a fixed number of slots, about half the Postgres pool, which a refresh never needs (`TestKeyCache_AFailedRefreshAnswersFromTheCacheForFiveMinutes`, `TestKeyCache_UncachedReadsAreCapped`); a read that raced an invalidation is not kept (`TestKeyCache_AReadThatRacesAnInvalidationIsNotKept`). The access log never writes the `Authorization` header, a body or a device value (`TestAccessLog_NeverWritesSecrets`); the [threat model](threat-model.md#what-the-data-plane-tells-a-caller) states what a caller learns.

### 4.7 `internal/engine`
In-memory rule evaluation, partitioned by `tenant:method`: an atomic pointer to the partition map gives lock-free reads, and a reload swaps in a copied map (ADR-2). A rule matches when all its predicates hit; resolution follows section 3.13. Each matched rule carries `RequestOnly`, recorded at build time: every predicate names a request field (`fields.IsRequestField`), which is what the data plane keeps after an envelope failure (section 3.15). `CompiledPredicate` with its index class is the extension point (section 9.1), and section 7.1 gives the measured costs. The invariant: a rule is rejected whole at build time, never widened, so it can never match on fewer fields than it has; each rejection is logged once and counted in `rules_invalid_total` (`BuildRuleSet` in `internal/engine/index.go`, `TestBuildRuleSet_InvalidPredicateDropsWholeRule`).

### 4.8 `internal/envelope`
Opens and seals `sgo1` envelopes (layout in section 10.4, open order in the package comment) and holds the keyring and the replay guard (section 3.6). Every failure is an `*Error` whose raw code is logged and maps to a public code (section 10.2). A Valkey failure fails only the nonce check open, counted. The invariant: no key is built in, and `LoadDir` refuses the committed test-only key (`TestLoadDir_RefusesTheTestOnlyKey`). The envelope makes a capture single-use and binds it to one tenant; it does not prove a real browser produced it (section 7.3). `internal/envelope/envelopetest` gives tests a keypair and a sealer.

### 4.9 `internal/storage`
The server's Postgres access over one pgx pool, one store per table, plus `RuleCache`, the Valkey client of `rule_invalidation` and `api_keys_changed`. The worker's writes live in `internal/worker/store`, the row types in `internal/model` (section 4.30). The invariant: every by-id statement carries `AND tenant_id=$t`, and an API-key or flow create locks the live tenant row, so it cannot race a tenant delete (ADR-6, `TestByIDStatements_CarryTenant`). An action change locks the flow row before its auto rules, the lock order section 4.25 relies on. API keys are stored only as a SHA-256 hash and a display prefix (section 3.2).

### 4.10 `internal/rulesync`
Keeps the engine equal to the enabled rules in Postgres on three triggers: a full load at start, a `rule_invalidation` message (grammar in `internal/core/rule`) and a full reload every 60 seconds, which bounds staleness when a message or the subscription is lost (section 6.4). A partial reload of a partition left with no live rules keeps an empty set under its key until the next full reload. Each fetch has 30 s (`rulesync.ReloadTimeout`), under the 60-second interval: the triggers share one loop, and a fetch Postgres never answers would otherwise hold every later reload. The invariant: the engine is swapped only after a successful fetch, so a failed reload, a timed-out one included, keeps the previous rules and the next trigger runs, and `/readyz` stays 503 until the first full load succeeds (`TestHandleInvalidation_FailedReloadKeepsRules`, `TestRun_HungReloadTimesOutAndTheNextOneRuns`, `TestRunServe_NotReadyUntilTheFirstRuleLoad`).

### 4.11 `internal/sink`
Asynchronous ClickHouse writes of check rows (`checks`) and event rows (`events`): one bounded queue per table, a batch by size or interval, three retries, then a drop; `Noop` serves `EVENT_SINK=none` (ADR-12; settings in section 8.2). The invariant: a send never blocks a request, and every accepted row is written or counted once in `events_dropped_total{reason}` (`TestSink_FullQueueNeverBlocksASend`, `TestSink_ConcurrentSendsAndCloseAccountForEveryRow`). Delivery is at least once, and a batch keeps one deduplication token across its retries (`TestClickHouseSink_RetriedBatchIsStoredOnce`). There is no disk spool, so an outage longer than the retry budget loses rows, and a crash loses the rows still queued, uncounted.

### 4.12 `internal/migrate`
Applies the embedded `migrations/postgres` and `migrations/clickhouse` with golang-migrate, forward-only, reconciles the ClickHouse TTL to `CH_RETENTION_DAYS` (operators: [Retention](self-hosting.md#retention)), and gives `serve` and `worker` the schema-version checks they refuse to start on. Callers: `signalgate migrate` and `bootstrap init`. The invariant: `Run` holds one Postgres advisory lock for the whole run; golang-migrate's ClickHouse driver locks within one process only, so this lock is what keeps two hosts from applying a ClickHouse migration twice (`TestRun_HoldsTheLockThroughClickHouseAndTheReconcile`). A shorter TTL deletes data, so the reconcile refuses it without `CH_RETENTION_ALLOW_SHRINK=true`; the `analysis_window` bound follows the setting, never the TTL (section 3.20). Section 10a covers schema evolution.

### 4.13 `internal/bootstrap`
The two first-run one-shots: `bootstrap secrets` writes every missing secret before the databases start, and `bootstrap init` applies the migrations and, on a database with no tenant, creates the tenant `default`, one API key and `credentials.json`, then prints the next steps. The self-hosting guide's [The first run](self-hosting.md#the-first-run) is the operator's account, and section 6.7 the data flow. The invariant: both are idempotent, and `secrets` never replaces an existing secret except through `--rotate-admin-token` (`TestWriteSecrets_SecondRunChangesNothing`, `TestBootstrap_InitTwiceThenServe`). An advisory lock serialises concurrent inits. `compose_test.go` here checks `compose.yml`'s images, secret paths and network, and that `.env.example` lists its settings.

### 4.14 `internal/demo`
The end-to-end proof behind `signalgate demo`: a throwaway `demo-` tenant, seeded human and bot traffic through `/v1/log`, one mined flow and two real verdicts through `/v1/check`, each explained. The README's [Demo](../README.md#demo) shows a run, and section 6.8 the steps; the package comment and `signalgate demo --help` give the seed traffic and the flow. The invariant: it talks to the server over HTTP only, seals every envelope with the tenant's public collector config as a browser would, and never touches tenant `default` (`TestDemo_AgainstServeAndWorker`). Without `--keep` it deletes its tenant when it ends, Ctrl-C included. Its CUBE flow with action `block` is a demo-only choice.

### 4.15 `internal/cli`
The operator subcommands that are not a long-running role: `admin` (a thin client of `/admin/v1` through `internal/adminclient`, section 4.29), `token`, `seal`, `send`, `keys`, `healthcheck` and `version`. Each command's `--help` lists its commands and flags, and the [flows and rules guide](flows-and-rules.md#the-admin-cli) shows `admin` at work; `protect`, the recipe's command, and `flows apply --recipe` read the recipe that `docs/recipes` embeds (section 3.22); both stay client-side. The invariant: credentials and ids typed in are checked offline before any request (`TestAdmin_ValuesThatMayBeSecretsAreCheckedOffline`), and every usage error or refusal prints through `internal/cli/redact`, where a value holding `@`, `://`, `sga_` or `sgk_` prints as `<redacted>` (`TestCLI_RefusedURLsHideTheirPassword`).

### 4.16 `internal/obs`
Metrics, logging setup and the ops listener's handler for both processes: `M`, a process-global set of counters, gauges and histograms with fixed label sets, its own Prometheus text encoder (no client library), `OpsHandler` (`/metrics` for both roles, `/healthz` for the worker) and `SetupLogger`. The metric names are listed once, in the self-hosting guide's [Metrics](self-hosting.md#metrics) tables, and the logs are described under [Logs](self-hosting.md#logs). The invariant: labels are limited to tenants, flows, kids, versions and fixed enums, so the number of series stays bounded (`TestRegistered_PinsEveryNameAndLabelSet`). Each role creates its fixed-enum series at 0 at boot.

### 4.17 `internal/config`
The single reader of the environment: every variable of section 8 is read through one function, `readEnv`, and no other package calls `os.Getenv` (`TestEnvironment_ReadOnlyByConfig`); the `readEnv` comment says how the doc test of section 4.35 finds the variables. It has `Common` plus one section and loader per role; section 8.2 is the reference. A malformed value is an error that names the variable and never prints a secret. The invariant: the admin and ops listeners must be loopback unless `SIGNALGATE_ADMIN_ALLOW_REMOTE=true` (in dev mode, always), and the admin token must pass `credential.Check`, required outside dev mode (`TestLoadServer_AdminAddr`, `TestValidateSecurityConfig_AdminToken`).

### 4.18 `internal/testinfra`
Starts the throwaway Postgres, Valkey and ClickHouse that the T1 tests run against, with testcontainers and the images compose pins; each Docker-backed package composes the starters it needs in its own `TestMain`. The invariant: T1 needs only Docker, no sibling checkout and no hand-run services, and the package is imported only from tests. Where no Docker daemon answers (`ProbeDocker`), a T1 package starts no container: its tests that need one skip with one reason and its other tests run. `make test-short` skips those tests too, and the skip budget (section 4.33) holds a full run to `testdata/ci/skip-baseline.json`, which lists none of them, so a full run needs Docker. [CONTRIBUTING](../CONTRIBUTING.md#build-and-test) gives each tier's command.

### 4.19 `internal/worker/flow`: the orchestrator
The worker's flow lifecycle is one package: the orchestrator, the runners, the mine slots, the blast-radius guard, the preview dispatcher and the Postgres flow loader; section 4.20 covers one run. `Orchestrator` keeps one runner per enabled, valid row of `flow_specs`, reconciles every 10 seconds and at once on each `flows_changed` message, and runs pending previews (section 3.17) on the mine slots. The invariant: a removed flow's auto rules are soft-deleted, and the full reload published, only after its runner has returned, so no UPSERT of that runner lands afterwards. The pass and its failure handling are the type comment in `orchestrator.go`.

### 4.20 `internal/worker/flow`: the runner
`Runner` runs one flow on its `schedule` until cancelled. Each tick snapshots the spec once, takes a mine slot, mines under `wall_clock_budget`, applies the blast-radius guard (section 3.18) before any write, saves (after a trip on `blocked_fraction` alone, extends the rules it mined again instead), publishes and writes the run status of `internal/core/runmetrics` (section 3.19). The invariant: saving (or extending) and publishing share one 20-second context (`flowspec.PersistWindow`) derived from the runner context, never from the budget context or a background one, so a cancelled runner cannot keep writing; this is why `internal/core/flowspec` requires `wall_clock_budget + 20 s < schedule`. Why a run trips or mines nothing is in the flows guide's [blast-radius guard](flows-and-rules.md#the-blast-radius-guard).

### 4.21 `internal/worker/strategy`
The one place where a mining algorithm is declared. `Strategy.Run(ctx, spec)` owns its data access and returns `RunResult{Rules, Metrics, Stats}`, with `Metrics` filled even for zero rules. `Registry` maps a strategy name to its implementation, and `Registry.Check`, run at boot, requires its keys to be exactly `flowspec.Strategies()`; section 4a.3 adds a strategy. The invariant: `Run` returns promptly when its context ends, because the runner cannot pre-empt it, and a strategy that ignores its context overruns the budget and holds its mine slot. This is an internal, unstable interface (section 9).

### 4.22 `internal/worker/eclat`
The in-memory ECLAT strategy (`New(source)`). It loads the window through `dataset.DataSource`, builds an inverted index of roaring bitmaps and releases the rows, buckets each field into at most `max_divisions_per_field` equi-frequency buckets, and searches depth first on a worker pool, emitting each candidate that converts below `conversion_threshold` without exploring its subtree; a last pass keeps only minimal rules. The invariant: identical input gives byte-identical predicates unless `max_num_rules_flow` cuts the search, so a rule mined again keeps its row (section 4.25). `TestRowFootprint_WithinBytesPerRow` holds its memory to the row cap's per-row cost (section 4.24).

### 4.23 `internal/worker/cube`
Pushes the whole search into ClickHouse as one `GROUP BY CUBE` query over the included fields, whose `HAVING` keeps the groups of at least `min_num_el_in_group` events that convert below `conversion_threshold`; a second query counts the rows the emitted rules match (`prediction_method` `ch_replay`). It is not sampled, its rules are not minimal, and a cube flow lists at most 8 fields because the query evaluates 2^N grouping sets before `HAVING` (`flowspec.MaxCubeFields`). The invariant: column names are checked against the identifier pattern and the field table before they are interpolated, and values are always bound parameters.

### 4.24 `internal/worker/dataset`
Defines `Dataset` and the `DataSource` port, and implements it on ClickHouse for ECLAT: a `count()`, then one query of the included fields and a per-row target flag for the tenant, both methods and `analysis_window` in UTC. It also holds the connection opener, the transient-retry helper and the per-query memory limit that cube uses too. The invariant: a load over the row cap is sampled by a hash of `user_id` for both methods alike, never cut by a bare `LIMIT`, which would drop target rows unevenly and push every conversion toward 0 (`sampling.go`). The self-hosting guide's [Sizing](self-hosting.md#sizing) derives the cap.

### 4.25 `internal/worker/store`
Every Postgres and Valkey write the worker makes, behind the ports of section 9.2: the rules UPSERT and prune, the extension of a guard trip (section 3.18), the cascade soft-delete, the run status, the `invalid` mark, the preview results, the `rule_invalidation` publisher and the `flows_changed` subscriber. The UPSERT identity and resurrection are section 3.11 and the comment of `rules.go`. The invariant: the UPSERT transaction reads the flow's enabled row `FOR SHARE` and takes its action and priority (the extension reads it the same way and changes only the expiry), and the admin `PATCH` locks `flow_specs` first and `rules` second, the same order, so a run that started before a go-live or a rollback never puts the old action back.

### 4.26 `collector/browser`
The open browser collector, npm `@signalgate/oss-browser`, and the Go package that embeds its build into the binary. It runs 13 detectors, maps their output to field-table names and seals an `sgo1` envelope (section 10.4) that your backend forwards unread; anyone can run it and mint envelopes (section 7.3). Its [README](../collector/browser/README.md) holds the options, what `collect()` does and how `make collector` builds the embedded `dist/`. The invariant: each detector runs against its own deadline and a failure drops only its own fields, so `collect()` always settles and rejects only with `SignalGateOSSError`.

### 4.27 `clients/`: the six server clients
Six thin server-side clients of the two data-plane calls, each with its README: [`clients/python`](../clients/python/README.md), [`clients/node`](../clients/node/README.md), [`clients/go`](../clients/go/README.md), [`clients/java`](../clients/java/README.md), [`clients/php`](../clients/php/README.md) and [`clients/dotnet`](../clients/dotnet/README.md). They share one surface, one set of defaults and the fixtures of `testdata/contract/clients/`, and carry the server's version (ADR-18); all but Go's carried a publish guard until the first release (section 4.32). Their options are section 8.5. The integration guide's [clients](integration.md#the-clients) and [shared behaviour](integration.md#shared-behaviour) are their reference. The invariant: a wire change lands in the server, the fixtures and all six clients in one pull request ([CONTRIBUTING](../CONTRIBUTING.md#changing-the-data-plane-contract), section 4a.5), and `make test-clients-t1` runs every client against a real `serve`.

### 4.28 `internal/doctor`
`signalgate doctor` checks a running deployment and prints a fix for each finding. Its checks, sources and exit codes are the self-hosting guide's [`signalgate doctor`](self-hosting.md#signalgate-doctor), and troubleshooting's [Doctor findings](troubleshooting.md#doctor-findings) maps each finding to its fix.

### 4.29 `internal/adminclient`
The HTTP client of the operator commands: the admin plane for `signalgate admin`, the `keys retire` guard, `demo` and `doctor`, and the data plane for `send`, `healthcheck`, `demo` and `doctor`. It sends one bearer per client, never follows a redirect, bounds every request and every answer, and decodes the `{ok, data, error}` envelope. `internal/adminclient/adminclienttest` is a fake server of either plane for its callers' tests, which checks every exchange against `docs/api/openapi.yaml`. The invariant: no error of this package holds a secret; `ParseBaseURL` refuses a URL that holds an `@`, `sga_` or `sgk_`, and no message prints the URL.

### 4.30 `internal/model`
The server-side models: `Event`, the fully assembled event that flows through the engine to the sink (the request fields, one fingerprint field per field-table row and a check's server-set fields), and the row types of the stores (`Tenant`, `APIKey`, `FlowSpecRow`, `FlowPreviewRow`). `Event.FieldValue` gives the one value the engine matches and the miners mine, with NULL, `''` and an empty array absent. The invariant: each fingerprint field's JSON tag is its field-table name, `internal/envelope` fills the fingerprint fields, and the request fields come only from the outer body and the API key.

### 4.31 `internal/server/apitest`
The test-only package that holds the server's tests to the API document, `docs/api/openapi.yaml` (section 10), with kin-openapi: its checks look an exchange up among the paths of one listener and match the route, method, status, headers and body, and its loaders read the contract fixtures of `testdata/contract`. It also holds the lint that `make lint-openapi` runs. The invariant: only tests import it (`TestImportedByTestsOnly`).

### 4.32 `internal/release`
The release plumbing, never linked into the `signalgate` binary: `FillPrevious` fills the collector's previous-minor slot from the npm package `collector/browser/previous.lock` pins, `CollectorAsset` writes `collector-X.Y.Z.js` and its SRI `.sha384`, and `PublishGuards` reports the marks that kept the packages unpublished until the first release, and would stop every publish job if one came back (section 7a.3). `scripts/set-version.sh` writes the release version and checks it against the tag. Two more scripts are steps of the release, and this package's tests run them with a throwaway signing key, a stand-in for curl and local repositories: `scripts/maven-central.sh` signs the Java client's files with the primary key, writes their checksums, bundles them in the Maven layout, uploads the bundle to the Central Publisher API and waits until it is published, and `scripts/php-mirror.sh` pushes `clients/php`, with its own history, to the mirror repository Packagist follows, as a fast-forward, and tags it. The invariant: `TestVersions_Agree` reads the seventeen version declarations through `scripts/set-version.sh --list` and pins no value, so the release commit passes every suite with no other edit.

### 4.33 `internal/ci` and `internal/disclosure`
The repository checks that the Makefile and CI run (section 7a), through one dev-only command, `internal/ci/cmd/sgci`, never part of the image or the release binaries. `internal/ci` holds the skip budget, the root guard, the DCO check, the licence check (`make licenses`, whose allowed licences the Makefile names), the notices, the release-config lint and the workflow rules; `internal/disclosure` is the public disclosure scan (`make scan`). Each package comment lists its rules. The invariant: a scan hit names its rule and place and shows only the matched length, and no canary of a real value is committed.

### 4.34 `internal/smoke`
The T2 compose smoke, `make smoke`, against an image `make image` built. It brings `compose.yml` up twice on the same volumes and checks the services, ports, secrets, demo, `doctor --strict`, key and admin-token rotations and logs, as CONTRIBUTING's [Build and test](../CONTRIBUTING.md#build-and-test) lists. The stack test is behind the build tag `smoke`; the preflight's check for the fixed names has an untagged T0 test. The invariant: the preflight refuses to start while any object of the fixed-name project exists, and the copy of the secret volumes is removed right after its last use, or by the test's cleanup after a failed step. An interrupted run leaves the stack and that copy behind; CONTRIBUTING gives the commands that remove them.

### 4.35 `internal/doccheck`
The test-only package that holds the documents to the code; it has no code of its own (`doc.go` only). Its tests read `README.md`, the guides, this file, `docs/api/openapi.yaml` and the package READMEs, and fail a named test when they drift from the packages, the Makefile, the compose files, the fixtures or a built binary's `--help`: the links and anchors, the numbered section references, the `make` targets and `signalgate` commands with their flags, the settings tables of sections 8.2 and 8.4, the self-hosting guide's metric tables, the messages troubleshooting quotes, and the flow defaults of section 3.21.

### 4.36 `internal/fsperm`
Keeps the files that hold a secret private on Windows, where a mode such as 0400 sets only the read-only attribute and a file takes its folder's access list. `RestrictFile` and `RestrictDir` give a file or directory that Everyone, `BUILTIN\Users` or Authenticated Users can read a protected access list: full control for the account the process runs as, SYSTEM and Administrators, inherited by what is created in a directory. `CreatePrivate` and `CreateTemp` create a file with that list already in place when its directory would let such a group read it, since a handle opened before the list is set keeps its access. On Linux and macOS the restrictions do nothing, since the modes already do the job, and the two create functions are `os.OpenFile` with `O_EXCL` and mode 0600, and `os.CreateTemp`. `internal/bootstrap` restricts the database, app and keyring directories, new or existing, the folder of `credentials.json` only when it creates it, and every secret it keeps, and creates every file it stages with `CreateTemp`; `internal/envelope` restricts the keyring directory and each new key; `internal/cli` writes `token new --out` and `admin export --out` with `CreatePrivate`. The invariant: an access list that lets no broad group read is left as it is, so a read grant an administrator gives a service account survives new keys and re-runs (`TestWindowsRestrict_KeepsANamedGrant`). The `TestWindows…` tests read the access lists back; CI's `server-windows` job runs them.

## 4a. Common changes

Each recipe lists the files to touch and the tests that must change or stay green. A change lands as one pull request with the docs (this file included) updated in the same pull request.

### 4a.1 Add a field end to end
1. **Field table.** Add a row to the `table` of `internal/core/fields/fields.go`: `row(name, type)` for a string or bool, or `intRow`/`floatRow` with the column's range for a number; all of these are minable. Use `rowNotMinable` for an array field, because the miners read `toString`, which does not match the engine's joined value. Another column width needs a new range in `fields.go` and in `TestTable_Ranges`, a constant in `collector/browser/src/fields.ts`, and a converter in `internal/sink/rows.go`. Then run `make fields-json` to rewrite `internal/core/fields/testdata/fields.json`, which the Go and collector tests read.
2. **Event.** Add the field to `Event` in `internal/model/event.go` with the same JSON tag, in its detector group at the row's position, and a case in `FieldValue`. The Event's fingerprint fields, `FIELD_TYPES` and `FIELD_RANGES` follow the table's order, and `eventColumns` follows the DDL's. `internal/envelope` fills the field by name (`Fields.Into`), with no code change.
3. **Collector.** Produce the value in its detector under `collector/browser/src/detectors/` and add it to that detector's output type in `src/types.ts`; a new detector also goes into `getAllDetectors()` and `DETECTOR_NAMES` at the same position. Emit the value under the field-table name in `src/event-mapper.ts` with `put` (omit-empty), or with `putHash` for a hash (16-hex truncation); a hash also goes in `HASH_FIELDS` of `tests/event-fields.test.ts`. Add its type and range to `src/fields.ts`.
4. **Schema.** Before v0.1.0 is released, add the column to both `CREATE TABLE` statements (`events` and `checks`) of `migrations/clickhouse/000001_init.up.sql`, in its detector group and before `envelope_error` (section 10a). From v0.1.0 on, add it in a new file (section 4a.6). The column type follows the field type as `columnTypeOf` in `internal/sink/field_table_test.go` maps it.
5. **Sink.** Add the column to `eventColumns` and the value to `eventRow` in `internal/sink/rows.go`; `checkColumns` is `eventColumns` plus the server-set tail, so this one edit covers both tables. Also set the field in `fullEvent` (`internal/sink/clickhouse_integration_test.go`), so that the T1 `TestClickHouseSink_WritesEventsAndChecks` binds a value of the column's type.
6. **Fixtures.** Give the field a sample value in `sampleFields` (`internal/envelope/vectors_test.go`) and in `collector/browser/tests/helpers/known-raw.ts`, with its expected mapped value in `tests/event-fields.test.ts`. Then regenerate the vectors that carry every field: `make envelope-vectors` and `make collector-vectors`.
7. **Tests.** The copies of the table are compared by `TestFieldsJSON_MatchesTable`, `TestEvent_FingerprintFieldTable`, `TestFieldValue_CoversEveryEngineField`, `TestFieldTable_MatchesSchemaColumns`, `TestEventColumns_BrowserPartIsTheFieldTable`, `TestVectors_EveryFieldIsSampled`, the collector's `tests/event-fields.test.ts` and, for a minable field, the T1 `TestEncodingParity_EveryMinableField`. Counts that move with the row are pinned in `TestTable_Minable`, `TestTable_TypeCounts`, the collector's `tests/collector.test.ts` and `tests/api.test.ts`, and the column-count tests of `internal/sink`. A float row also goes in the lists of `TestFieldValue_FloatFieldsRenderAsClickHouse`, `internal/sink/float_text_test.go` and `parityFloatText` of `internal/worker/dataset`.
8. **Docs.** No document lists the rows: section 10.7 points to `fields.go` and `fields.json`, and `GET /admin/v1/schema/fields` serves the new row with no extra code. Update the field count where section 11 gives it.

### 4a.2 Add a predicate operator
1. **Vocabulary.** Add the operator to `Operators()` in `internal/core/rule/rule.go` and give it a stored-value rule in `ParsePredicate` (`internal/core/rule/validate.go`): no value, a JSON array of strings in `value` (through `ParseInValues`), or a non-empty `value`. Add a case to `internal/core/rule/testdata/predicate-validate.v1.json`, and append the operator, in `Operators()` order, to `operators` in `rule-contract.v1.json`. A new kind of invalid value needs a `Reason` in `Reasons()` with an invalid fixture case (`TestReasons_FixtureCoversEveryReason`). Serve pre-registers every reason (`internal/app/series.go`), so also add the series to `TestPreRegisteredSeries_Pinned`. No migration: `rules.predicates` is JSONB with no CHECK on the operator (section 10.9).
2. **Engine.** Implement `CompiledPredicate` in `internal/engine/predicate.go` with a case in `compileParsed` (its default compiles to `missing`). Place it in an index class in `internal/engine/index.go`: exact (`equal`, `in`), CIDR list (`mask`) or scan (`prefix`, `regex`, `gt`, `lt`). A scan operator also needs a case in `compileRule`: `BuildRuleSet` sends every operator it does not name to the scan class, and a scan entry without a matcher panics in `MatchAt`. Give the fixture a valid case with `match` and `no_match` values for `TestBuildRuleSet_PredicateFixtureVerdicts`. An operator that must match an absent field changes the `missing` class instead. A predicate that fails to compile drops its whole rule and counts in `rules_invalid_total`; it never widens the rule.
3. **Admin and CLI.** `parsePredicate` (`internal/server/admin/rules.go`) checks the API shape and canonicalises `ip` and `mask` values, then compiles through `engine.CompilePredicate`, so the value rule lives only in core. A value-taking operator needs admin code only if it applies to `ip`; another shape needs a branch in `parsePredicate` and in `viewPredicate`, which renders stored predicates. Add the operator to the `Operator` enum and the matching branch of `PredicateInput` in `docs/api/openapi.yaml`. `signalgate admin rules add --pred` takes the list from `rule.Operators()`; another shape needs a case in `parsePreds` (`internal/cli/adminrules.go`), the `--pred` line of `AdminUsage` (`internal/cli/admin.go`), `formatStoredPredicates` (`adminflows.go`) and a CLI test.
4. **Miners.** Only if a miner should emit it. ECLAT (`internal/worker/eclat`): an `Item` (`candidate.go`) with its row bitmap in the inverted index (`itemFor`, `inverted_index.go`), emitted by `candidateToRule` (`miner.go`). CUBE: emit it in `rowToRule` and render it in `buildBlockCountSQL` (`internal/worker/cube/sql.go`), which refuses any operator it cannot render, and update the list in `TestBuildBlockCountSQL_RefusesWhatItCannotRender`.
5. **Tests.** `TestParsePredicate_FixtureVerdicts` and `TestBuildRuleSet_PredicateFixtureVerdicts` (the shared fixture), `TestRuleContract_StructsMatchFixture`, the engine's compile and match tests, `TestCreateRule_InvalidPredicates` and a valid case in `TestCreateRule`, `TestDoc_VocabularyIsTheCode`, the `export` round trip (`TestExport`), `TestBuildBlockCountSQL_*` when CUBE emits it, and, for a mined operator, the T1 `TestEncodingParity_EveryMinableField` and `TestRuleStats_BothStrategiesAgreeWithTheEngine` (`internal/worker/dataset`) extended to it.
6. **Docs.** No test checks these, so update them by hand wherever they list the operators: sections 3.12, 9.1 and 11, the Predicates table of `docs/flows-and-rules.md` (its API shape and `--pred` columns), and the `Operator` description in `docs/api/openapi.yaml`.

### 4a.3 Add a mining strategy
1. Create `internal/worker/<name>` implementing `strategy.Strategy`. It returns `RunResult` with metrics from `internal/core/runmetrics.ComputeRunMetricsFromCounts` and `Stats` per rule, computes per-cluster conversion itself as in section 3.10, honours its context (a deadline error when it cannot return partial rules), emits `missing` for absent values, and sets `source_flow` and `expiration_time` on every rule.
2. Add the name to `flowspec.Strategies()` and its constant in `internal/core/flowspec/flowspec.go`, and register the implementation in `newStrategyRegistry` in `internal/app/worker.go`. The worker refuses to start when the registry and `Strategies()` differ, and the flow `strategy` enum and the preview pick the name up from them.
3. Put strategy-specific bounds (like cube's 8-field cap) in `Validate` (`internal/core/flowspec/validate.go`), list the name in the `strategy` enum of `docs/api/openapi.yaml`, and update the defaults block of section 3.21 if a default changes.
4. Tests: unit tests in the new package; `TestRegistry_KeysAreTheFlowSpecStrategies`, `TestNewStrategyRegistry_HasEveryFlowSpecStrategy`, `TestValidate_Strategies` and `TestDoc_FlowSpecIsTheCode`; and the T1 tests of `internal/worker/dataset` extended to the new strategy: `TestGolden_NullAndEmpty_BothMinersEmitMissing`, `TestEncodingParity_EveryMinableField`, `TestConversionParity_BothMinersEmitTheSameClusters` and `TestRuleStats_BothStrategiesAgreeWithTheEngine`.

### 4a.4 Add an admin route
1. Add the handler in `internal/server/admin` and its route in `Register` (`admin.go`), under `/admin/v1/tenants/:tenant/…` for a tenant's resource. The handler calls `middleware.Authorize` with the path tenant (`middleware.AllTenants` on a deployment-wide route) before any store call, and every by-id statement in `internal/storage` carries `AND tenant_id=$t` (ADR-6). Decode with `middleware.DecodeJSON`, answer through `middleware.Abort` and the `{ok, data, error}` envelope, use 201/200/204 and `{items, next_cursor}` pages, and use only codes of the stable list (section 10.8).
2. Publish `tenant:method` after rule writes and `flows_changed` after flow writes, after the commit; after a write that changes what the data plane's key lookup reads (an API key's state, the tenant's row), call `keysChanged`.
3. Document the path, its schemas and every answer in `docs/api/openapi.yaml`, with a curl example in its description. The OpenAPI document is the list of routes; sections 10.1 and 10.8 point to it.
4. Add the matching `signalgate admin …` command in `internal/cli` (`admincmds.go`, `adminflows.go` or `adminrules.go`) and its line in `AdminUsage`, with both output formats.
5. Tests: handler tests through the harness that checks each request and answer against the document; `TestRegister_Routes`, `TestRoutes_RequireTheAdminToken`, `TestRoutes_CallAuthorize` and `TestRoutes_BodyLimit`; `TestRequests_RequiredMembersAgreeWithTheDocument`; `TestOpenAPI_Lint`; and the CLI test against `adminclienttest`.

### 4a.5 Change the data-plane contract
From v0.1.0 `/v1` changes additively only: a new optional request field, a new response key, or a new error code. A breaking change ships as `/v2`, served next to `/v1` for at least two minor releases. One pull request touches all of the following:
1. `docs/api/openapi.yaml`: the request or response schema, or the error table.
2. `testdata/contract/dataplane/`: one fixture per new error row (say whether its code is sanitised), listed in `fixtureFiles` of `internal/server/dataplane/fixtures_test.go`; a new validation rule of an existing row is a new case in that row's file (for a request field, `errors-400-validation-failed.v1.json`). `testdata/contract/clients/`: the new request, answer and, where a server is needed, T1 scenario cases. Add the field's validation to `TestIntake_Validation`.
3. The fixture loaders are strict, so a new request field or answer key goes into each of them: `ClientEvent` (or `ClientResult`) in `internal/server/apitest/clientfixtures.go`, and the member lists and event mapping of `clients/go/fixtures_test.go`, `clients/node/test/contract.ts`, `clients/python/tests/_contract.py`, `clients/java/src/test/java/ai/signalgate/oss/Fixtures.java`, `clients/php/tests/Support/Contract.php` and `clients/dotnet/tests/SignalGate.Oss.Tests/Support/Fixtures.cs`.
4. `internal/server/dataplane`: decoding and validation in `parseRequest` (`request.go`), which `intake` runs for both `/v1/check` and `/v1/log`, so a new field and its 400 apply to both calls; the answer in `ingest.go`; plus `internal/model` if the field reaches the `Event`.
5. The six clients' event and result models and their encoders (`models.go` and `wire.go` in Go; `types.ts`, `result.ts` and `wire.ts` in Node; `_models.py` and `_wire.py` in Python; `Event`, `CheckResult` and `Wire` in Java, PHP and .NET), so that a field is sent only when the caller sets it. Clients ignore unknown answer keys, and the server ignores unknown request fields.
6. **Docs.** `CHANGELOG.md`; section 10.2 when an error row or a validation changes (for a stored field, also section 10.10); [The request](integration.md#the-request) and [The event](integration.md#the-event) in the integration guide; and, where a language differs, the event section of its client README.
7. **Tests.** `TestFixtures_OnePerRow`, `TestRequests_RequiredMembersAgreeWithTheDocument`, each client's contract test, and `make test-clients-t1`, which runs every client against a real `serve` built from the same commit.

For an optional field that is only validated and never stored, items 1 to 7 are the whole change. A stored field also needs items 8 to 10.

8. **Event and columns.** Both calls share one body (section 10.1), so `/v1/log` stores the field too. Add it to `Event` in `internal/model` before `Custom`, because every field after `Custom` must be a field-table row, and copy it from `request` in `assemble` (`ingest.go`). Add its column to both tables among the leading request columns: in `000001_init.up.sql` while v0.1.0 is unreleased (as in section 4a.1 step 4), and in a new file from v0.1.0 on (section 4a.6). Add the matching entry to the request block of `eventColumns` and `eventRow` (`internal/sink/rows.go`), of `requestColumns` (`internal/sink/field_table_test.go`) and of `realColumns` (`internal/sink/clickhouse_custom_test.go`).
9. **Not from the envelope.** List its JSON name in `serverSet` of `internal/envelope/inner.go`, so that an envelope cannot set it (`TestServerSetNames_AreTheEventsOtherNames`), and check the stored value in `TestClientFixture_RequestsReachTheServer`. A request field is never a field-table row: rows are the envelope's `fp` allowlist and the collector's fields.
10. **Rules, if they may match it.** Add it to `requestFields` in `internal/core/fields/fields.go` with a case in `FieldValue`, accept it at the top level of the evaluate body (`internal/server/admin/evaluate.go` and its schema), and run `make fields-json`. Update `TestLookup_AndPredicateFields`, `TestFieldValue_CoversEveryEngineField`, `TestIsPredicateField_IsTheFieldValueSet` and the collector's `request_fields` pin in `tests/event-fields.test.ts`. Then update each list or count of the request fields: sections 3.7, 3.12 and 11, "Choosing fields and a strategy" and "Predicates" in `docs/flows-and-rules.md`, the predicates `description` of `docs/api/openapi.yaml`, the unknown-field message of `parsePredicate`, and the comments on the `fields` package, `RequestFields` and `FieldValue`.

### 4a.6 Add a PG or CH migration
1. **Postgres.** Add the next numbered file in `migrations/postgres/` (changes after v0.1.0 start at `000002`). Migrations are forward-only. Update the stores that read the new objects, `TestFS_HoldsTheBaselineOnly`, the schema pins in `migrations/postgres/embed_test.go` and `internal/migrate` (`TestBaseline_*`), and keep `TestByIDStatements_CarryTenant` green for every new by-id statement. The first later Postgres migration also moves the tests that pin version 1 to `PostgresSchemaVersion()`, in `internal/migrate` and in `internal/app` (`migrate_test.go`, `admin_test.go`).
2. **ClickHouse.** Add the next file in `migrations/clickhouse/`. Only add columns, with `ADD COLUMN … AFTER <column>` in both `events` and `checks`, so that the column lands where `eventColumns` puts it (before `envelope_error`, or among the request columns), never after the server-set tail; update `internal/sink/rows.go` in the same pull request. Never edit the TTL in a migration: the retention reconcile owns it. Update `TestFS_HoldsTheInitOnly` and the layout pins in `migrations/clickhouse/embed_test.go`. The sink's column-list tests and the `TestInit_*` pins parse only `000001_init.up.sql`, so the first later migration must make them read the schema after every embedded file, keeping `envelope_error` last in `eventColumns`.
3. Both directories are embedded Go packages, applied by `signalgate migrate` or `bootstrap init` under the shared advisory lock. The schema version a build expects is derived from the embedded files, and `serve` and `worker` refuse to start on any other, so run `migrate` before starting the new version.
4. Tests: the T1 suites apply the in-repo migrations to fresh testcontainers through `internal/testinfra`, and `TestApplyClickHouse_RefusesAForeignDatabase` stays green. The first later ClickHouse migration moves the tests that pin version 1 or build a synthetic `000002` (`withV2`, `withVersion2`) to `ClickHouseSchemaVersion()` and `ClickHouseSchemaVersion()+1`, in `internal/migrate` and `internal/app`. It also changes the hand-applied schema of section 10a and of the [self-hosting guide](self-hosting.md#external-datastores) to run every file of `migrations/clickhouse` in order and record the highest version, and with them `TestCheckClickHouse_AcceptsTheDocumentedHandApply` and `TestApplyClickHouse_ShippedDDLMatchesAHandApply`, which apply only `000001` by hand today.

### 4a.7 Rotate the RSA keyring
The operator's steps are in [The RSA keyring](self-hosting.md#the-rsa-keyring) of the self-hosting guide, and section 6.6 shows the calls.
1. `docker compose run --rm keys rotate` adds a new `<kid>.pem` to `sg-keyring`, which becomes the newest key. Run the `docker compose kill -s HUP server` it prints, and the server reloads the ring without a restart, opening envelopes of both kids. `signalgate doctor` reports the gap between the two steps (`keyring` check).
2. Re-copy the collector config (`docker compose run --rm cli collector-config`) into every app, and rebuild apps that bundle `@signalgate/oss-browser`: they bake the config in at build time.
3. Wait until `docker compose run --rm cli keys` (`GET /admin/v1/keys`) shows no recent use of the old kid; `envelopes_opened_total{kid}` shows the same trend.
4. `docker compose run --rm keys retire <kid>`, then the SIGHUP again. Retire never removes the newest key and, without `--force`, refuses a kid used in the last 7 days or since the server started, one the server still names as newest, and any kid when it cannot ask the server. Pages still sealing for a retired kid get the `ENVELOPE_KEY_UNKNOWN` verdict.

### 4a.8 Add an event sink
1. **Sink.** Implement `sink.Sink` (`SendCheck`, `SendEvent`, `Close(ctx) error`) in `internal/sink`, and a `QueueDepth() int` method, which the status and `sink_queue_depth` read. A send only enqueues: it never blocks the request and never returns an error to the handler. Every accepted row is written or counted once in `events_dropped_total{reason}` under a reason of `DropReasons()`; `Close` drains within the context's deadline, may be called twice, and counts a send after it.
2. **Config and wiring.** Add the value to the `EVENT_SINK` values `LoadServer` accepts (`internal/config/server.go`), with any connection settings it needs (secrets also accept `_FILE`). Construct the sink in the `EVENT_SINK` switch of `RunServe` (`internal/app/serve.go`), with an `admin.CheckReader` for explain or `sink.NoChecks`. Ports are never nil (section 9.2).
3. **Docs.** Update the `EVENT_SINK` row in section 8, `.env.example`, section 9.1, and `docs/api/openapi.yaml` if the status schema changes. The worker, the preview and explain read ClickHouse `events` and `checks`, so a sink that does not write them gives verdicts only, like `none`; say so in its section 8 note.
4. **Tests.** A full queue never blocks a send; retry and drop accounting with a fake writer; drain and the deadline on shutdown; a send after `Close` (as `TestSink_*` does for ClickHouse); `TestLoadServer_EventSinkRejectsUnknown`; `TestPreRegisteredSeries_Pinned`; and a T1 test against the real backend through `internal/testinfra` when it can start it.

## 5. Design decisions and rationale

Each record gives the decision, its reason and, where they matter, the options weighed and not taken. Names and defaults are the ones in sections 3 and 8; paths are package paths in this repository.

### 5.1 ADR-1: Learn from logged traffic, with no feedback endpoint

- **Decision.** The only training input is what the integrator already sends to `POST /v1/log`: events for a flow's `method` and `target_method`. The worker mines rules for fingerprint clusters whose conversion falls below `conversion_threshold` (section 3.10).
- **Why.** Abuse labels are rare and late: an integrator seldom knows which signup was fake, so a "report fraud" endpoint would stay nearly empty. The cost is cohort-level conversion: `user_id` is never mined (section 7.2), and a conversion only the backend sees cannot be attributed.
- **Rejected.** A label endpoint (sparse, delayed, needs a model lifecycle) and mining `checks` (verdicts would flow back into the rules that produced them).

### 5.2 ADR-2: An in-memory rule index, swapped atomically

- **Decision.** `internal/engine` compiles each `tenant:method` partition's rules into indexes by operator class (section 3.12), behind an atomic pointer: a reload builds a new map and swaps it in, so readers take no lock. A predicate that does not compile drops its whole rule; it never widens it.
- **Why.** `/v1/check` has a budget of a few milliseconds while rules change at any time. A check costs about 7 µs at 10,000 mined rules (section 7.1).
- **Rejected.** Per-check reads from Postgres or Valkey (a network hop on the hot path) and a read-write lock around one index (large reloads would stall checks).

### 5.3 ADR-3: Server and worker share data, never calls

- **Decision.** No network calls between them. The contract is the Postgres tables `flow_specs`, `flow_previews` and `rules`, the ClickHouse table `events`, and the Valkey channels `rule_invalidation` and `flows_changed` (section 10.11). Every shared type has one Go copy in `internal/core`.
- **Why.** The server is latency-bound and the worker is a memory-hungry batch process, so either must restart without the other. A lost message only delays an update: the periodic reloads (every 60 seconds in the server, every 10 seconds in the worker) repair it. One binary keeps both at one version.
- **Rejected.** The worker calling an admin API (couples availability, needs credentials), a message queue (one more service) and separate Go modules with copied types (they drift).

### 5.4 ADR-4: One binary, separate processes

- **Decision.** One module, one static binary `signalgate` (`cmd/signalgate`, section 4.1) whose subcommands `signalgate --help` lists, and one image. `serve` and `worker` always run as separate processes. `clients/go` is a nested module with no requirements.
- **Why.** Self-hosters want one artefact to pull and version, and the CLI and bootstrap reuse the real stores and crypto code. A worker that runs out of memory while mining cannot take `/v1/check` down.
- **Rejected.** Two binaries or images (more to pull and document), one process doing both (a mining spike would kill verdicts) and the Go client in the root module (importers would download Gin, pgx and clickhouse-go).

### 5.5 ADR-5: A static admin token on its own loopback listener

- **Decision.** One bearer token (`sga_`, section 10.6), checked in `internal/core/credential`. The admin plane has its own listener, `SIGNALGATE_ADMIN_ADDR` (default `127.0.0.1:8081`), and a non-loopback admin or ops address needs `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`.
- **Why.** With no web UI, the admin API is the management surface, and in v0.1 a cross-tenant superuser. End-user browsers must reach the data plane, so its port is often public; publishing it never publishes the admin API.
- **Rejected.** Signed tokens (a key and expiry to manage, for a superuser either way), mutual TLS (too much setup on a laptop) and admin routes on the data port (one proxy rule from the internet).

### 5.6 ADR-6: The tenant comes from the path, and every by-id statement checks it

- **Decision.** `internal/server/admin` takes the tenant only from `/admin/v1/tenants/{tenant}/…`, and every by-id statement in `internal/storage` carries it, so a foreign id is 404 `NOT_FOUND`. A tenant delete is one transaction that revokes its keys, removes its flows and soft-deletes its rules, so a deleted tenant has no live rule even while the worker is down.
- **Why.** By-id operations are where cross-tenant bugs hide, and with the v0.1 superuser token this is a correctness rule.
- **Rejected.** A tenant field in bodies or queries (two sources of truth) and a single hidden tenant (setups that front several apps lose separation).

### 5.7 ADR-7: One encryption layer, named keys and a public tenant binding

- **Decision.** `internal/envelope` opens one RSA-OAEP plus AES-256-GCM layer (section 10.4); its inner JSON carries named fields, the tenant's `cid` (checked against the API key) and the replay guard's `ts` and `nonce` (section 3.6).
- **Why.** The collector runs on the attacker's machine, so its keys are public. The envelope keeps fingerprints out of app logs and binds pages to their tenant, but is friction, not proof: `signalgate seal` mints valid envelopes, so detection rests on the mined rules.
- **Rejected.** Plaintext JSON, keys derived from page values (no secrecy), an AAD tenant binding (a mismatch looks like corruption) and X25519 or HPKE (uneven WebCrypto support).

### 5.8 ADR-8: Per-deployment keys, key-hash kids and no built-in key

- **Decision.** `bootstrap secrets` generates an RSA-2048 key per deployment into `SIGNALGATE_RSA_KEYS_DIR`. The kid is the first 8 bytes of SHA-256 over the public key. The keyring accepts every key it holds; the collector config names the newest. The loader refuses the tests' keypair in `testdata/keys`.
- **Why.** A built-in key would be valid in every installation. A key-hash kid makes another deployment's config fail as `ENVELOPE_KEY_UNKNOWN`, not as an opaque decrypt error. Retiring is guarded because bundled apps carry the config from build time (section 6.6).
- **Rejected.** Short sequential key ids (independent deployments would reuse them) and a default key (valid everywhere).

### 5.9 ADR-9: An owned `/v1` contract with a server `check_id` and a fixed error table

- **Decision.** Both calls take `{user_id, ip, method, timestamp, envelope?, custom?}` (section 10.1), and `/v1/check` answers the action and a server-drawn UUIDv7 `check_id`. A 4xx means a caller bug (section 10.2). `docs/api/openapi.yaml` and `testdata/contract/` pin the shapes.
- **Why.** The repository ships its own clients, and every change after the first user costs a deprecation cycle (section 10.13). A server id makes explain a one-row lookup.
- **Rejected.** Caller-chosen ids (not unique), matched rule ids (an oracle when echoed to a browser), a generic events endpoint or gRPC (loses the two-curl hello world) and receive time instead of `timestamp`.

### 5.10 ADR-10: A bad envelope is a verdict, not an error

- **Decision.** On `/v1/check`, every envelope failure an end user can cause returns 200 with the tenant's `invalid_envelope_action` (`dry_run_block` by default) and an `envelope_error` code, sanitised as in section 10.2. The rules whose every predicate names a request field still apply and can only make that verdict stricter; a rule that also tests a fingerprint field is not applied. `/v1/log` stores such an event without fingerprint fields, except a replay-guard refusal (section 3.15).
- **Why.** If a bad envelope produced a 4xx, the natural integration (catch the error and allow, since real users with odd clocks hit it too) would make it a free bypass. As a verdict, traffic without a valid envelope is a cohort the miners can see. The request fields come from the request and the API key, not the envelope, so a manual block on an IP or a user must not be undone by leaving the envelope out; the event has no fingerprint, so a rule that tests one would match on its absence by accident.
- **Rejected.** A 4xx (loud, but bypassable), allowing a bad envelope (the same bypass, silently), skipping every rule after a failure (stripping the envelope then undid a manual IP or user block), a minimum fingerprint (a forger seals a few constant values; an empty fingerprint is a legitimate output) and storing the first verdict on the nonce (a second Valkey write on every check, for a replay that already gets no more than a missing envelope).

### 5.11 ADR-11: Exactly three verdicts

- **Decision.** `allow | dry_run_block | block` in `internal/engine`, the Postgres CHECK, both APIs and the clients. The highest priority wins, a tie goes to the stricter action, and no match is `allow`. A stored rule with another action is rejected at load. The clients treat an unknown future action as allow, with a warning.
- **Why.** The verdict is the integrator's contract, and a state with no effect, or a number to threshold, invites misuse. Only `block` blocks; shadow mode is simply the `dry_run_block` verdict.
- **Rejected.** An alert-only fourth action (no server-side effect) and a score (a threshold on it would turn shadow mode into real blocks).

### 5.12 ADR-12: ClickHouse as the direct sink, with bounded retry

- **Decision.** `internal/sink` batches rows in memory into `events` and `checks`, one bounded queue per table (`SINK_BUFFER`). An insert carries at most 10,000 rows, and a partial batch waits 1 s after the table's last insert, so up to 10,000 rows a second a table gets about one insert a second. A failed insert is retried three times under one deduplication token, then dropped and counted. `EVENT_SINK=none` selects a real no-op sink.
- **Why.** Every check and log becomes a row, mining needs columnar scans over days, and the hot path must not wait for the write. A ClickHouse outage never fails a verdict; lost rows show in `events_dropped_total{reason}`. Delivery is at least once (section 5.21).
- **Rejected.** A stream or log shipper in between (another service to run) and a disk spool for outages (more code).

### 5.13 ADR-13: Daily partitions, a TTL, and windows no longer than retention

- **Decision.** `migrations/clickhouse` creates both tables with one partition per UTC day and a TTL that drops whole parts (section 10.10). Only `signalgate migrate` and `bootstrap init` apply `CH_RETENTION_DAYS`, and shortening needs `CH_RETENTION_ALLOW_SHRINK=true`. The flow API rejects an `analysis_window` longer than the retention.
- **Why.** A self-hoster's first production failure would otherwise be a full disk. Daily parts keep data N to N+1 days (a retention change has a caveat, section 5.21), and the bounded `timestamp` keeps a bad client clock from creating far-future partitions.
- **Rejected.** Monthly partitions (30 to 61 days kept), manual partition drops and a reconcile inside `serve` (every restart could alter tables).

### 5.14 ADR-14: A general flow spec, with no tiers, plus a recipe

- **Decision.** The worker runs one runner per `(tenant, flow)` and honours the stored spec, validated once in `internal/core/flowspec`. The light, medium and high setup (section 3.22) is the file `docs/recipes/light-medium-high.yaml`, which `signalgate admin protect`, the recipe's command, expands client-side into three ordinary flows, as `flows apply --recipe` does ([the recipe](flows-and-rules.md#the-three-flows-of-a-protected-step)). `protect` finds a step's flows by their names, so it stays client-side too.
- **Why.** Abuse shows on different time scales, and a server that silently overrides half of a stored spec confuses API users: what is stored is what runs. Bounds are final at v0.1.0, because tightening one later would skip stored flows.
- **Rejected.** Tiers in the server and a server-side recipe flag (the orchestration would move into server code).

### 5.15 ADR-15: Shadow mode by default, and preview instead of drafts

- **Decision.** A new flow defaults to `action: dry_run_block`: its rules are live but return `dry_run_block`, and would-block verdicts land in `checks` (section 3.16). A preview, with an optional partial override, asks the worker for one pass that stores its metrics and top candidate rules and writes no rule (section 3.17). Going live is one `PATCH {"action": "block"}` (section 6.5).
- **Why.** A flow mined on unfamiliar traffic can block real users, so operators need to see the effect before anyone is affected.
- **Rejected.** Shadow mode alone (no way to try a variant on history) and a multi-stage dry-run pipeline (pays off only with a web UI).

### 5.16 ADR-16: A blast-radius guard on every run

- **Decision.** A run persists none of its rules and ends `guard_tripped` when `base_conversion < conversion_threshold`, or when `prediction_if_block.blocked_fraction > max_blocked_fraction` (default 0.2; section 3.18). While the last run is tripped, going live answers 409 `GUARD_TRIPPED` unless forced. When `blocked_fraction` alone held, the run extends the expiry of the flow's live rules it mined again, to at most 24 hours after each rule's last save (its last UPSERT or the last change of the flow's action).
- **Why.** A misspelled `target_method`, or conversions that are never stored, make every cluster look like it never converts, so the miner would block everyone, and shadow mode would hide it until go-live. The tripped run's metrics and `last_error` show why. Without the extension, a flood that pushes the blocked share over the bound would turn learning off and let the rules earned before it lapse within one `rule_lifespan` (an hour for the recipe's light and medium flows); the 24-hour cap keeps trips alone from holding a rule, poisoned or not, any longer, and a `base_conversion` trip extends nothing, because the earlier rules may be as wrong as the run's. The extension therefore covers only a flood that leaves `base_conversion` at or above `conversion_threshold`: a flood of events that do not convert, large enough to pull it below, trips both conditions, and the earned rules lapse as before.
- **Rejected.** Reporting the numbers without acting on them (easy to miss in shadow mode), capping only the rule count (says nothing about impact), and a guard on the share of target events the rules would block (it passes exactly the integration that logs its target without an envelope, where that share is about 0).

### 5.17 ADR-17: A manual allow beats an auto block

- **Decision.** Auto rules are read-only through the API (409 `RULE_AUTO_READONLY`). A false positive is fixed with a manual `allow` rule above the flow's priority (manual default 100, flow default 20); `signalgate admin rules allow --like <id>` derives one from an auto rule.
- **Why.** Deleting an auto rule does not survive the next run: its UPSERT resurrects the rule when the cluster reappears. At equal priority the stricter action wins, so an allow at the flow's priority loses to its block.
- **Rejected.** Editable or deletable auto rules (they fight the UPSERT).

### 5.18 ADR-18: Clients in the monorepo, released in lockstep, with no default host

- **Decision.** The six clients under `clients/` live beside the server in this one repository, all at one version and tested against shared fixtures (section 4.27). One tag releases them, each to its registry (section 7a.3). The base URL is required, never read from a variable (section 8.5).
- **Why.** A wire change must land in the server, the collector and the clients together (section 4a.5), and users' data must go only where the operator says.
- **Rejected.** Per-client releases (a version matrix), one repository per client (wire changes would span repositories) and plain HTTP only (each integrator rebuilds fail-open, section 7.6).

### 5.19 ADR-19: No telemetry

- **Decision.** The server and the worker connect only to Postgres, Valkey and ClickHouse. The collector makes no request of its own (STUN only when `stunServers` lists servers), and the clients call only their base URL. The README's [Network calls](../README.md#network-calls) section lists every connection. There is no update check.
- **Why.** An anti-abuse service handles IPs and device data, and the people who self-host it often do so for privacy. Maintainers see adoption only through public signals.
- **Rejected.** An opt-in version ping with a documented payload.

### 5.20 ADR-20: Apache-2.0

- **Decision.** Apache-2.0 for the whole repository, with `NOTICE` and `TRADEMARK.md` (the name and logo are not licensed). Each package directory (the clients and `collector/browser`) carries byte-identical copies of `LICENSE` and `NOTICE`. Contributions use a DCO sign-off, with no CLA. `make notices` generates `THIRD_PARTY_NOTICES`, which is never committed (section 7a.3).
- **Why.** Many legal teams ban copyleft, and contributors need a simple inbound licence. Released versions stay Apache-2.0.
- **Rejected.** AGPL-3.0 with a CLA (adoption friction) and source-available licences (not open source by the OSI definition).

### 5.21 Known limitations and tech debt

- **One worker, no HA.** Run exactly one `signalgate worker`, since nothing elects a leader, and treat several `serve` processes on one set of datastores as untested in v0.1, with status counts kept per process ([self-hosting guide](self-hosting.md#sizing)).
- **No rate limiting.** Put a reverse proxy in front of the data plane, because every envelope that passes the size bounds costs one RSA decryption ([threat model](threat-model.md#denial-of-service-one-rsa-decryption-per-envelope)).
- **Dependencies on the hot path.** The API-key lookup reads Postgres for a key not cached or cached more than 30 s ago and fails closed (500), after at most 1 s when Postgres stalls, unless the server read the key in the last 5 minutes, while a Valkey failure makes the replay guard fail open (`replay_fail_open_total`) and `/readyz` report `degraded`, a state any answered readiness ping clears, even from a Valkey that refuses writes.
- **Cohort-level only, and arrays are not minable.** Conversion is attributed per fingerprint cluster, so server-side conversions cannot be used, and `languages` and `webrtc_local_ips` are `minable: false`, though they work in manual rules.
- **Envelope limits.** The envelope is friction, not proof (section 5.7), and a page without HTTPS or `localhost` has no WebCrypto, so its checks get the `ENVELOPE_MISSING` verdict ([troubleshooting](troubleshooting.md#no-webcrypto-on-the-page)).
- **Retries and propagation.** There is no idempotency key, so a retried check with the same envelope gets `envelope_error: REQUEST_REJECTED` and a retried log is answered 202 and not stored (section 3.15), and a rule reaches the engine on its pub/sub message or at worst after the full reload every 60s.
- **The sink is at least once.** A retried batch is stored twice when more than 10,000 blocks (the table's `non_replicated_deduplication_window`) were inserted between its attempts, when deduplication is off for the sink's user or on a database without that setting, and a batch counted as dropped after an unclear attempt or at shutdown may have been stored all the same.
- **Explain and evaluate.** Explain sees a check only once the sink has flushed it (404 `NOT_YET_VISIBLE` for 60 s), answers 500 without ClickHouse, and can miss a check whose server stalled longer than the 1 s nonce claim timeout plus a fixed 5 s slack (`ExplainSlack`) before drawing its `check_id`, and evaluate shows a new rule only once its partition reloads.
- **Flows without a worker.** Only a running worker removes a paused or `invalid` flow's auto rules, and a failed cascade soft-delete is not retried, so use `DELETE` or `PATCH {"action": "dry_run_block"}` when the worker may be down ([flows guide](flows-and-rules.md#change-pause-and-delete-a-flow)).
- **Recipe apply.** `signalgate admin flows apply` has no `--force`, so a `--replace` that would take a tripped flow to `block` fails with 409 `GUARD_TRIPPED`, and `--replace` returns a live flow to shadow mode ([the recipe](flows-and-rules.md#the-advanced-form-flows-apply-and-your-own-recipe)).
- **Retention.** A retention change reaches a stored part only at its next merge, because the reconcile sets `materialize_ttl_after_modify = 0` ([self-hosting guide](self-hosting.md#retention)).
- **Nothing is purged.** Soft-deleted rules and deleted tenants stay as rows, and v0.1 keeps them forever.
- **ClickHouse layout and images.** The sort key `(tenant_id, method, timestamp, user_id)` has not been benchmarked against alternatives, and no ClickHouse image but the default `clickhouse/clickhouse-server:25.8` (`CH_IMAGE`) is tested.
- **Operator scope.** Tenants are namespaces, not security boundaries, because the admin token acts on every tenant.
- **Compose scope.** `compose.yml` runs its own Postgres, Valkey and ClickHouse with no switch for external ones, and every container on its `signalgate` network reaches the admin port and both ops ports ([self-hosting guide](self-hosting.md#connect-your-apps-containers)).
- **`credentials.json` is a first-run record.** `init` writes it for a new database only, so its URLs and collector config go stale after a change of the public URL or a key rotation, while `signalgate admin collector-config` follows the running server ([self-hosting guide](self-hosting.md#credentialsjson-keeps-its-first-url)).
- **Datastore connections.** `CH_HOST` takes no IPv6 literal in v0.1, with or without brackets, because `migrate`, the boot check and the worker join host and port without brackets and the sink with them, so use a host name (the Valkey and private-CA limits are in the [self-hosting guide](self-hosting.md#external-datastores) and section 8.3).
- **Replay after a Valkey restart.** The compose Valkey keeps the nonces in memory only, so after a restart an envelope sealed in the last 5m31s can be opened once more ([self-hosting guide](self-hosting.md#when-a-datastore-is-down)).
- **Mining edge cases.** For a string field whose real value is the literal `[]`, the miners use the missing-value bucket while the engine reads the value as present, so a mined `missing` rule does not match it (it can only under-block).
- **Near-unique fields and rule poisoning.** A flow over several near-unique fields can need a lower `MAX_DATASET_ROWS` ([self-hosting guide](self-hosting.md#sizing)), and copies of real users' values that never convert can push a cluster below `conversion_threshold` ([threat model](threat-model.md#poisoning-the-rules)).
- **Going live after a guard trip.** The refusal reads only the flow's `last_run_status`, so a later run that ends `error`, `timeout` or `invalid` lifts a `guard_tripped` refusal too ([flows guide](flows-and-rules.md#the-blast-radius-guard)).
- **Dual-stack names in the Node and Java clients.** A Node check with a `checkTimeoutMs` of 500 or less fails open where the IPv6 path drops packets, and a Java check fails open at its deadline where the first address the JVM resolves drops packets ([Node](../clients/node/README.md#configuration), [Java](../clients/java/README.md#proxies-tls-and-the-network)).
- **Name lookups that never answer.** A lookup the system resolver never answers goes on in the background in the Python, Java and .NET clients, and holds `check` and `close` on a PHP build where `CURLOPT_QUICK_EXIT` is not defined (each client README).

## 6. Data flows

The diagrams show the order of calls the code keeps. Participants are package paths or compose services.

### 6.1 `/v1/check`

The integrator's backend passes the browser's envelope through untouched. Only caller bugs return a 4xx; every envelope problem is folded into the verdict, and after one only the rules on request fields apply (ADR-10). The clients raise on a 4xx and fail open on timeouts and 5xx.

```mermaid
sequenceDiagram
  participant B as Browser (collector/browser)
  participant A as Your backend and client
  participant M as internal/server/middleware
  participant PG as Postgres
  participant D as internal/server/dataplane
  participant E as internal/envelope
  participant V as Valkey
  participant G as internal/engine
  participant K as internal/sink
  B->>A: request with an sgo1 envelope
  A->>M: POST /v1/check, Bearer sgk_ key, JSON body
  M->>PG: the key by its SHA-256 hash, with its tenant, collector_id and invalid_envelope_action
  Note over M,D: 4xx only here: 401 key, 413 over 64 KiB, 415 not JSON, 400 fields, 422 timestamp window
  D->>E: open: tag, size bounds, base64url, kid, RSA-OAEP, AES-256-GCM with AAD, inflate, strict inner decode, cid
  E->>V: SET NX of the nonce key, TTL 5m31s, at most 1 s (only after the cid check)
  D->>G: Evaluate(tenant, method, event) gives the action and the matched rules
  alt envelope opened
    Note over D: action is the engine's, the row lists every matched rule
  else missing, or refused at any step
    Note over D: keep the rules on request fields only, action is Stricter(invalid_envelope_action, theirs), envelope_error is the public code
  end
  Note over D: check_id is a fresh UUIDv7, drawn after the envelope step
  D-->>A: 200 with check_id, action, processing_time_us, envelope_error
  D-)K: SendCheck(row), batched into the checks table
```

`internal/app` builds the data listener's middleware chain: `RequestID`, `AccessLog`, `Recovery`, then `APIKeyAuth` on the two routes. `processing_time_us` is measured from `RequestID`, so it includes the key lookup, which has at most 1 s. The nonce claim ignores the request's cancellation, so a client that hangs up after sending the body still claims its nonce; a Valkey error, or a claim slower than 1 s, fails open (section 7.6). The answers and their error codes are in `docs/api/openapi.yaml` and section 10.2.

### 6.2 `/v1/log`

`/v1/log` runs the same authentication, body checks, timestamp window, envelope opening and replay guard as `/v1/check`, evaluates nothing and answers 202 `{"ok": true}`. Its rows are the only input to mining, and the target step is logged the same way, with a new envelope from the same browser.

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as Your backend (client log queue)
  participant D as internal/server/dataplane
  participant E as internal/envelope
  participant CH as ClickHouse events
  B->>A: method step with a fresh envelope
  A-)D: POST /v1/log (1000 ms per attempt, up to 3 retries)
  D->>E: open the envelope, replay guard
  E-->>D: fingerprint fields by name, or a raw code and no fingerprint fields
  D-->>A: 202 ok
  alt not a replay-guard refusal
    D-)CH: SendEvent, batched by internal/sink
  else replay-guard refusal
    Note over D: counted in envelopes_rejected_total, not stored
  end
```

The clients' log queue, its retries and its drops are in the integration guide's [Shared behaviour](integration.md#shared-behaviour).

### 6.3 One mining run (ECLAT and CUBE)

`internal/worker/flow` keeps one runner per enabled, valid flow. Each tick takes a mine slot, runs the flow's strategy from `internal/worker/strategy` under `wall_clock_budget`, gives the slot back, then saves and publishes within its own 20 s.

```mermaid
sequenceDiagram
  participant R as internal/worker/flow (runner)
  participant S as internal/worker/eclat or cube
  participant CH as ClickHouse events
  participant ST as internal/worker/store (Postgres)
  participant V as Valkey
  R->>R: take a MAX_CONCURRENT_MINES slot (the wait is not part of the budget)
  R->>S: Run(spec snapshot) under wall_clock_budget
  alt strategy eclat
    S->>CH: count() of the window, then the load of included_fields, sampled by user over the row cap
    S->>S: roaring bitmaps of row ids, depth-first search, emit below threshold, prune supersets
  else strategy cube
    S->>CH: one GROUP BY CUBE query with HAVING, then one count of the events the rules would block
  end
  S-->>R: rules and RunMetrics, then the slot is released
  alt guard condition met
    opt blocked_fraction alone, within 20 s
      R->>ST: extend the expiry of the flow's live rules mined again (flow row read FOR SHARE), at most 24 h after their last save
      R->>V: PUBLISH rule_invalidation "tenant:method" when a rule changed
    end
    R->>ST: status guard_tripped with RunMetrics, none of the run's rules stored
  else save, within 20 s
    R->>ST: UpsertAutoRules in one transaction (action and priority from the flow row, read FOR SHARE), then prune expired rules
    R->>V: PUBLISH rule_invalidation "tenant:method"
    R->>ST: status ok or zero_rules with RunMetrics
  end
```

The load, the sampling and the missing-value bucket are in `internal/worker/dataset`; the UPSERT identity, the resurrection and the `FOR SHARE` read in `internal/worker/store` (sections 4.24 and 4.25). A run that its budget cut after it found rules saves them (status `ok`, counted as outcome `partial`): ECLAT returns what it found so far, while a cut CUBE query fails, so a cut run with no rule, and any cut CUBE run, ends as `timeout`. The statuses, and the cases that discard a run with no write, are in the flows guide's [Run status and metrics](flows-and-rules.md#run-status-and-metrics).

### 6.4 Rule propagation

Anything that changes rules publishes the affected partition after its commit: the worker after an UPSERT, the admin plane after a manual rule write or a change of a flow's action. `internal/rulesync` in the server reloads that partition. A pause's cascade, a flow delete and a tenant delete publish `"*"` instead.

```mermaid
sequenceDiagram
  participant W as worker or admin write
  participant PG as Postgres rules
  participant V as Valkey rule_invalidation
  participant RS as internal/rulesync
  participant G as internal/engine
  W->>V: after the commit, PUBLISH "tenant:method" (best effort)
  V-->>RS: exactly "*" is a full reload, "tenant:method" a partial one, anything else is ignored
  RS->>PG: the enabled, live, unexpired rules of that partition
  RS->>G: Reload(partition), atomic swap
  RS->>G: also every 60s: every enabled rule from Postgres, ReloadAll
```

The message grammar is in `internal/core/rule` (`ParseInvalidation`). Publishing is best effort: a failed publish or a broken subscription only delays an update until the periodic full reload, and an unconfirmed subscription is tried again on later sync ticks without holding that reload up. The first full load that succeeds gates `/readyz` (section 7.5).

### 6.5 Flow lifecycle

Create in shadow mode, try variants with preview, go live with one PATCH; a pause removes the flow's rules.

```mermaid
sequenceDiagram
  participant Op as Operator (signalgate admin)
  participant AD as internal/server/admin
  participant PG as Postgres
  participant V as Valkey
  participant W as worker
  Op->>AD: POST /admin/v1/tenants/{tenant}/flows with name, method, target_method
  AD->>PG: flowspec Defaults and Validate (dry_run_block, enabled), insert into flow_specs, 201
  AD->>V: PUBLISH flows_changed
  V-->>W: reconcile now, spawn the runner, fast first tick, shadow rules
  Op->>AD: POST .../flows/{name}/preview with an override, 201 pending, stored in flow_previews with requested_at
  W->>PG: one pass, result written only if requested_at still matches
  Op->>AD: PATCH .../flows/{name} action block (CLI flows action NAME block)
  alt last run guard_tripped and no force=true
    AD-->>Op: 409 GUARD_TRIPPED
  else go live
    AD->>PG: one transaction, the spec action first, then the action of the live auto rules
    AD->>V: PUBLISH "tenant:method" and flows_changed
  end
  Op->>AD: PATCH .../flows/{name} enabled false (CLI flows disable NAME)
  AD->>V: PUBLISH flows_changed
  W->>W: the loader drops the flow, cancel the runner, wait for it to exit
  W->>PG: soft-delete the auto rules of tenant and source_flow
  W->>V: PUBLISH "*"
  Op->>AD: DELETE .../flows/{name}, 204
  AD->>PG: one transaction, soft-delete the auto rules, delete from flow_specs (flow_previews cascades)
  AD->>V: PUBLISH "*" and flows_changed
```

The go-live PATCH (ADR-15) takes effect at the next partial reload, without waiting for a mining run, and a run in flight cannot write the old action back, because the UPSERT reads the action from the flow row. A pause is not a soft stop: the cascade soft-deletes every auto rule the flow produced, only while a worker runs (section 5.21), and re-enabling mines from the start. `GET /admin/v1/tenants/{tenant}/flows/{name}/preview` reads the stored result; a lost `flows_changed` message only delays a preview or a reconcile until the worker's next periodic pass, at most 10 seconds later. The operator's side is in the flows guide's [Preview](flows-and-rules.md#preview), [Shadow mode and going live](flows-and-rules.md#shadow-mode-and-going-live) and [Change, pause and delete a flow](flows-and-rules.md#change-pause-and-delete-a-flow).

### 6.6 Keyring rotation

Rotation adds a key without breaking pages that still carry the old config; retirement waits until the old kid is no longer used.

```mermaid
sequenceDiagram
  participant Op as Operator
  participant KS as keys service (signalgate keys)
  participant KR as sg-keyring volume
  participant S as server (internal/envelope)
  participant App as Your app build
  Op->>KS: docker compose run --rm keys rotate
  KS->>KR: write a new key file, then print docker compose kill -s HUP server
  Op->>S: SIGHUP, the server reloads the ring (old and new keys)
  Op->>App: re-copy the sgc1_ config from GET /admin/v1/tenants/{tenant}/collector-config, rebuild
  Op->>S: watch GET /admin/v1/keys until the old kid shows no recent use
  Op->>KS: keys retire OLD_KID, which first reads GET /admin/v1/keys
  alt newest local key, named by the server, opened in the last 7 days, or the server cannot be asked
    KS-->>Op: refuse (only --force skips the question)
  else unused
    KS->>KR: remove the old key file
    Op->>S: SIGHUP
  end
```

Until it is signalled, the server keeps the ring it loaded and keeps naming the old kid in the collector config; a reload that fails keeps the loaded ring. The server writes each key's last use to Postgres (`key_usage`) once a minute and at shutdown, which is what `GET /admin/v1/keys` and the `keys retire` guard read. Retirement is guarded because bundled apps carry the config from build time (ADR-8). The operator's steps and the guard's refusals are in the self-hosting guide's [The RSA keyring](self-hosting.md#the-rsa-keyring).

### 6.7 First run (bootstrap)

`docker compose up -d --wait` runs two idempotent one-shot steps of `internal/bootstrap` (section 4.13) around the datastores. `secrets`, as user 0 with no network and before the datastores, writes only the secrets that are missing; `init`, once Postgres and ClickHouse are healthy, applies the migrations and, on a database with no tenant, creates the tenant `default`, its API key and `credentials.json`. `serve` and `worker` never migrate: they refuse a schema that is not at their build's version (section 7.6). The order of the services, what each step writes and the settings of `init` are in the self-hosting guide's [What runs](self-hosting.md#what-runs) and [The first run](self-hosting.md#the-first-run).

### 6.8 The demo

`signalgate demo` (`internal/demo`, section 4.14) is the end-to-end proof of a running deployment. On a throwaway tenant it sends seeded human and bot traffic through `/v1/log` in real envelopes, lets the worker mine one flow from it, and shows a fresh bot blocked and a fresh human allowed through `/v1/check`, each explained by `check_id`. It talks to the two planes over HTTP only and never touches tenant `default`, the databases or the keyring. It waits for rules in the engine's partition of `/admin/v1/status`, not in the rules API, because the engine reloads after Postgres. The README's [Demo](../README.md#demo) shows a run; the package's comments and `signalgate demo --help` give the traffic, the flow and the flags.

### 6.9 Explain by `check_id`

Explain (`signalgate admin explain <check_id>`) answers "why this verdict" from one `checks` row.

```mermaid
sequenceDiagram
  participant Op as Operator
  participant AD as internal/server/admin
  participant CH as ClickHouse checks
  participant PG as Postgres rules
  Op->>AD: GET /admin/v1/tenants/{tenant}/checks/{check_id}
  AD->>CH: tenant, check_id, timestamp from t minus (10 min + 6 s) to t plus 10 min, LIMIT 1
  alt no row and t less than 60 s ago
    AD-->>Op: 404 NOT_YET_VISIBLE, retry
  else no row later
    AD-->>Op: 404 NOT_FOUND
  else row found
    AD->>PG: the definitions of the matched rule ids, tenant-scoped, soft-deleted ones included
    AD-->>Op: verdict, envelope_error, rule ids, definitions, source flows, matched field values
  end
```

`t` is the time inside the UUIDv7. Bounding the stored `timestamp` around it lets ClickHouse read one daily partition (two near midnight UTC) with no index on `check_id`; `ExplainBounds` (`internal/server/admin`) says why the span is 10 minutes wide on each side, plus the nonce claim's timeout and a slack below. The answers and their errors are in `docs/api/openapi.yaml` and the troubleshooting guide's [Explain finds no check](troubleshooting.md#explain-finds-no-check). The other admin routes are synchronous reads and writes (section 10.8).

## 7. Non-functional aspects

### 7.1 Performance

- **Measured check cost.** On one core of an 8-core arm64 Mac (darwin/arm64, Go 1.26.1), `/v1/check` through the handler with a real envelope open takes about 1.6 ms of server time, nearly all of it the RSA-2048 open (1.53 to 1.56 ms per open of a full fingerprint). With 8 goroutines that host serves about 2,800 checks a second. The figures leave out the Valkey nonce claim, the Postgres key lookup and the network, which a real check adds. `make bench` reruns the benchmarks (`BENCHTIME=1x` for a quick run); they record numbers and gate nothing.
- **What the server reports.** Every check answer and row carries `processing_time_us`, measured from the first middleware, so it includes the key lookup; `check_latency_seconds` is the same figure as a histogram.
- **Engine cost** (`internal/engine`, ADR-2). A request touches only its own `tenant:method` partition, found with one map lookup behind an atomic pointer: readers never lock, and a reload builds a new index and swaps the pointer. Rules of the miners' shape (`equal` and `in`, one map probe per indexed field) cost 0.5 to 0.7 µs at 10 rules, 1.2 µs at 1,000 and 7 µs at 10,000. A mixed shape (a quarter each of `mask`, `prefix`, `regex` and `equal`), whose scanned predicates are checked one at a time, costs 31 µs at 1,000 rules and 0.3 ms at 10,000. Both miners emit only `equal`, `in` and `missing`, so scanned predicates normally come from manual rules.
- **RSA cost.** Opening the envelope is the only asymmetric operation and sets the per-request CPU floor. Every cheaper refusal comes first, and a browser cannot call the data plane's two routes, so every RSA operation is paid for by a request your own backend chose to forward. The threat model's [Denial of service](threat-model.md#denial-of-service-one-rsa-decryption-per-envelope) gives the order of the refusals.
- **Sink batching** (`internal/sink`, section 5.12). Checks and events go to two bounded queues flushed as batched ClickHouse inserts, off the response path; a full queue or a failed insert drops and counts the row, and the request is never delayed. Because the request `timestamp` is bounded to plus or minus 10 minutes, a batch touches at most two daily partitions, far below ClickHouse's limit of 100 partitions per insert.

### 7.2 Scalability and limits

- **Deployment shape.** One `serve` and one `worker` process in separate containers, so a worker memory spike cannot take verdicts down (ADR-4). v0.1 targets evaluation and small-to-medium volume: no HA and no Kubernetes packaging. The worker has no leader election, so exactly one worker runs per deployment (section 5.21).
- **Worker concurrency** (`internal/worker/flow`). A process-wide semaphore of `MAX_CONCURRENT_MINES` bounds the mining runs and previews that execute at once. A run waits for a slot outside its budget, holds it only while the strategy mines, and saves and publishes after giving it back; the flow-spec rule `wall_clock_budget + 20s < schedule` leaves those 20 s before the next tick. The ClickHouse pool and the per-query memory limit are in the self-hosting guide's [Sizing](self-hosting.md#sizing).
- **Row cap and sampling** (`internal/worker/dataset`). ECLAT loads its window into memory, capped at `MAX_DATASET_ROWS` or at a cap derived from `GOMEMLIMIT`, as the guide's Sizing gives it. Above the cap the loader keeps the events of a deterministic subset of users on both methods alike (`cityHash64(user_id) % k = 0`, `k = ceil(count / cap)`) and divides the group-size floor by k for that run, so a cluster needs the same real support as in a complete run; it never uses a bare `LIMIT`. A sampled load still more than a quarter over the cap fails with status `error`.
- **CUBE and worker memory.** CUBE runs inside ClickHouse, is neither sampled nor capped, and takes at most 8 `included_fields`, because it builds 2^N grouping sets. `GOMEMLIMIT` is only the Go runtime's soft limit; the hard bound is the container's memory limit, past which the worker is killed and compose restarts it (section 7.6).
- **Compose sizing.** The compose memory limits are Postgres 256 MiB, Valkey 256 MiB (its `maxmemory` 160 MiB, the nonces of about 3,500 requests a second), ClickHouse 2 GiB (`SG_CH_MEM_LIMIT`), server 512 MiB (`SG_SERVER_MEM_LIMIT`, with `GOMEMLIMIT` 400MiB from `SG_SERVER_GOMEMLIMIT`) and worker 1536 MiB (`SG_WORKER_MEM_LIMIT`, with `GOMEMLIMIT` 1200MiB from `SG_WORKER_GOMEMLIMIT`): 4,608 MiB in all. ClickHouse runs a low-resource configuration on the pinned image `clickhouse/clickhouse-server:25.8`, and its disk grows with event volume times `CH_RETENTION_DAYS`.
- **What breaks first.** Measured once, on the compose stack on an Apple M1 Pro at 1,000 requests a second over 300,000 users (run `bench-fix-1` in the self-hosting guide's [Measured capacity](self-hosting.md#measured-capacity)), nothing in the stack broke. ClickHouse's memory came nearest its limit: 75% of its cap while it took 1,000 rows a second, 80% while the flows mined and 94% under large queries over the stored checks. Next came the ECLAT row cap (468,461 of 672,164 rows, 70%; doctor warns at 80%), then server CPU (2.5 of 8 cores; no check was sent while the ECLAT flows mined, on up to 7.7 of them), Valkey (27% of `maxmemory`) and the sink queues (at most 1,026 rows waiting in a 60-second stage of 1,000 checks a second, against 10,000 a table). The mining slots were already contended: with one step of three flows, the high flow's first run waited 6 s for one of the two slots and a light run 197 s, longer than its 2-minute schedule. The bench's window held only its 7.8 minutes of logs; at a sustained 1,000 logs a second for one step, the default 96h window passes the row cap within about 11 minutes, and later ECLAT runs are sampled. Outside the stack, a PHP host's local ports bound the checks it makes to one server address (about 470 a second with Linux's defaults), because the PHP client opens a connection for each check. Past the load the bench reached, this is the expected order, not a measurement. (1) Long ECLAT flows hit the row cap: memory stays bounded and precision drops (`worker_dataset_rows_sampled_total`, the run's `capped`). (2) Many flows share two mining slots, so runs start late (`worker_flow_run_duration_seconds{step="slot_wait"}`). (3) ClickHouse: its memory, already the nearest limit at the bench's load, under more rows a second, heavy queries or CUBE over long windows; then its disk as retention fills. (4) Server CPU, one RSA unwrap per envelope. (5) Under extreme request rates Valkey evicts the nonces closest to expiry, which shortens the replay window instead of crashing. (6) A slow ClickHouse fills the sink queues (`sink_queue_depth`): a table's queue holds `SINK_BUFFER` (10,000) rows and its flusher a batch of up to 10,000 more while it inserts, so a burst larger than both is dropped; while an insert is stuck, only the queue's free room absorbs a burst.

### 7.3 Security and threat model

This section holds the design; [`docs/threat-model.md`](threat-model.md) is the full model (who is trusted, replay and tenant binding, keys, the admin token, what the data plane says, denial of service, privacy, SRI and what it does not do). Send vulnerability reports privately, as [`SECURITY.md`](../SECURITY.md) says.

- **The envelope is friction, not proof** (`internal/envelope`, section 3.5). The collector's source is readable, its config (`sgc1_`) is public by design, and `signalgate seal` mints valid envelopes from any public config. The envelope ties a request to one deployment (`kid`) and one tenant (`cid`, section 3.6), makes it single-use and short-lived, and makes the cleartext header tamper-evident (AAD), but it does not prove that a real browser produced it. Detection comes from the rules mined from your own traffic, and a missing or broken envelope is a policy decision (`invalid_envelope_action`, ADR-10) that the rules on request fields can only make stricter.
- **Trust.** The `sga_` admin token is a cross-tenant superuser on a loopback listener (section 3.3, ADR-5): tenants are namespaces, not security boundaries. Whoever holds the admin token or the keyring volume controls the deployment. No key or token ships in the repository or the image.
- **What a caller learns.** Probe-able envelope failures collapse to two generic public codes (section 10.2). A check answer never lists matched rules, since echoed to a browser it would be a rule oracle; explain is admin-only.
- **Not defended against.** An attacker who mints envelopes with human-looking values, or drives real devices, is stopped only if the mined rules separate them. There is no built-in rate limiting.

### 7.4 Privacy

- **Network calls.** The server and worker connect only to Postgres, Valkey and ClickHouse. The collector makes no request of its own, and its WebRTC detector contacts STUN servers only when `stunServers` lists them (default `[]`). The clients call only the base URL you pass, with no default host (each client's proxy rule is in section 8.5). There is no telemetry, install ping, version check or beacon (ADR-19); the README's [Network calls](../README.md#network-calls) section lists every connection each component opens.
- **What is stored where.** The threat model's [Privacy and retention](threat-model.md#privacy-and-retention) gives each store's contents, personal data and lifetime, and how to delete one user's rows. It leaves out the logs: the access log never holds a credential, a body, a fingerprint value, a user id or an IP, but the warning about a dropped rule may quote its stored predicate value (a CIDR, for example).

### 7.5 Observability

Metrics are Prometheus text on each process's ops listener, `OPS_ADDR` (default `127.0.0.1:9090`; `:9090` in compose, never published), rendered by a hand-written registry in `internal/obs` with no client library. Serve's ops listener serves `/metrics` only; the worker's serves `/metrics` and `/healthz`. The self-hosting guide's [Metrics](self-hosting.md#metrics) tables are the one list of metric names; `TestSelfHosting_MetricNames` holds them to the registry.

- **Labels.** The comments of the `Metrics` struct in `internal/obs` give each fixed label's values, or the function that lists them (`envelope.Reasons()`, `rule.Reasons()`), and `internal/worker/eclat` the prune reasons of `worker_candidates_pruned_total`. Labels name only tenants, flows, kids, versions and fixed enums, so the series stay bounded. `envelopes_opened_total{kid}` counts every envelope a key decrypted, also one a later step refused: a kid that opens envelopes is in use. The candidate counters count the ECLAT search only (CUBE reports neither). For a zero-rule ECLAT run, a processed count that did not move means no one-field cluster reached the support floor; candidates processed with none emitted means none fell below `conversion_threshold` (or each one that did was pruned as `invalid_predicate`).
- **Zero series.** The fixed-label series exist at 0 from boot, as the guide says; the histograms, the gauges and the labels that name a tenant, a flow, a kid or a collector version are never pre-registered. `sink_queue_depth` counts the rows not yet written: those queued and those of a batch a flusher holds, being inserted or waiting for a retry. The clients keep their own counters, read with `metrics()` (section 7.6).
- **Health.** The self-hosting guide's [Health and status](self-hosting.md#health-and-status) gives each probe's answers. `GET /readyz` answers 503 `{"status":"not_ready"}` until Postgres answers at the expected schema version and the first full rule load has succeeded (a failed first load is retried at the next full reload, every 60 seconds). While the replay guard fails open, or Valkey does not answer a ping, it answers 200 `{"status":"degraded"}`, not 503: a 503 would make a proxy pull the server and turn weakened replay protection into none at all. The worker's ops `/healthz` reads a reconcile heartbeat that moves only on a pass that loaded the flows.
- **`GET /admin/v1/status`** (`?tenant=` keeps one tenant's engine partitions and share) has thirteen members: `version`, `uptime_s`, `time`, `ready`, `checks`, `schema`, `replay_fail_open`, `valkey`, `replay`, `sink`, `engine`, `collector` and `tenants`; the API document and `statusData` (`internal/server/admin`) give their fields. The dependency checks run at the same time, each within 2 s, inside the route's 3 s, and a dependency that is down is reported in a 200. The engine block reads the in-memory index, so it shows what verdicts actually use. The tenant shares and the collector requests are counted in this process's memory and start over at every restart. The status raises no flag of its own; `doctor` judges the numbers.
- **`signalgate doctor`** (`internal/doctor`, section 4.28) reads the admin plane, the data plane, the worker's ops listener, the keyring directory's file names and `credentials.json`, and never opens a key file. The self-hosting guide's [`signalgate doctor`](self-hosting.md#signalgate-doctor) lists its twelve checks and its exit codes, and the troubleshooting guide's [Doctor findings](troubleshooting.md#doctor-findings) maps each finding to its fix.
- **Logs.** `log/slog`, JSON by default, one record per line with `service` and `version` (the guide's [Logs](self-hosting.md#logs)). The access log (`internal/server/middleware`) writes every failure and a sample of the successes: every answer of 400 or more, every refused envelope, and 1 in 100 of the other answers. Analysis uses [`docs/analytics.sql`](analytics.sql) (named ClickHouse queries) and per-check explain; for charts, point your own monitoring at `/metrics` or the ClickHouse tables. No web UI ships with the repository.

### 7.6 Reliability

Each failure is either folded into a verdict or fails in the direction the table states. The self-hosting guide's [When a datastore is down](self-hosting.md#when-a-datastore-is-down) and the integration guide's [Errors and fail-open](integration.md#errors-and-fail-open) give the operator's and the integrator's view.

| Condition | Behaviour | Signal |
|---|---|---|
| Postgres down | a key read in the last 5 minutes **answers from the key cache** (once its 30 s are up, each failed refresh is logged at `WARN`), a key revoked meanwhile on another server included; any other key's lookup fails: **500 `INTERNAL_ERROR`, fail closed** at the server; the clients fail open on a 5xx by default | `api_key_lookups_total{result}`, 5xx rate, `/readyz` 503 `not_ready` |
| Postgres stalls | the API-key lookup gives up after 1 s: a key read in the last 5 minutes then answers from the cache, any other gets the same **500, fail closed**, inside the clients' 3 s timeout; a rule reload gives up after 30 s and keeps the loaded rules; a new connection gives up after 5 s for each address the host resolves to (`connect_timeout` in the DSN) | `api_key_lookups_total{result}`, 5xx rate, `rulesync_reloads_total{outcome="error"}`, `/readyz` 503 `not_ready` |
| Valkey down at runtime, or restarted | the replay guard **fails open**; rule changes wait for the full reload every 60 seconds, flow changes for the worker's reconcile and key changes made on another server for the key cache's 30 s; after a restart an envelope from the last 5m31s can be replayed once | `replay_fail_open_total`, `/readyz` 200 `degraded` |
| ClickHouse down or slow | verdicts unaffected; inserts get the bounded retry of section 5.12, then are **dropped and counted**; explain answers 500; runs end `error`, or `timeout` when the budget runs out inside a query | `events_dropped_total{reason}`, `sink_queue_depth`, `worker_ch_transient_retries_total{operation}` |
| A missing secret or key, a dependency unreachable or not migrated, or a listener that cannot open, at boot | `serve` and `worker` refuse to start (the guide's [Run](self-hosting.md#run) lists when); in dev mode both run without Valkey | log, container exit |
| Bad, missing, replayed or foreign envelope | **200 verdict** with the tenant's `invalid_envelope_action`, or a stricter one from the rules on request fields (section 3.15), and `envelope_error` | `envelopes_rejected_total{reason}`, `doctor`'s `envelope_share` |
| Collector detector throws or misses its deadline | only that detector's fields are dropped, and `collect()` still settles | the browser console |
| Client timeout, network error, 5xx | `check` fails open (allow) with no retry; `log` retries, never throws, and drops when its queue is full | the client's `metrics()` |
| Worker down or out of memory | verdicts continue on the loaded rules; auto rules stop matching at their `expiration_time`, so an outage longer than `rule_lifespan` ends that flow's protection | worker ops `/healthz`; compose restarts it |
| Rule reload fails or takes over 30 s; a stored rule is invalid | the engine keeps its last good index, and the next reload runs; a bad rule is dropped whole, never widened | `rulesync_reloads_total{outcome="error"}`, `rules_invalid_total{reason}` |
| Keyring reload on `SIGHUP` fails | the server keeps the ring it loaded | log |
| Stored flow fails validation | status `invalid`, cascaded like a pause, so its protection ends | `worker_specs_rejected_total{reason}` |
| A run would block too much | the run saves none of its rules and ends `guard_tripped` (ADR-16); on `blocked_fraction` alone it extends the flow's rules it mined again, for at most 24 hours after their last save | `worker_guard_tripped_total{tenant,flow,reason}`, `worker_guard_extensions_total{tenant,flow,result}` |
| Graceful stop | HTTP shutdown, then the sink drains and the rows left are dropped as `shutdown` (the guide's [Logs](self-hosting.md#logs) gives the order and the timeouts) | `events_dropped_total{reason="shutdown"}` |

### 7.7 Testing

Every shipped component ships with its tests; they pin invariants such as the UPSERT resurrection, ECLAT's superset pruning, the conversion formula and the parity of ECLAT and CUBE on one fixture. Four tiers:

- **T0 unit**, with no Docker: the Go unit tests (`make test-short`), the collector's and the six clients' suites, the `testdata/contract/` fixtures and golden vectors, and the API document's lint.
- **T1 integration**: `internal/testinfra` starts Postgres 16, Valkey 8.1 and ClickHouse 25.8 with testcontainers and applies the in-repo migrations (`make test`); each client runs against a real `serve` (`make test-clients-t1`, `TestClients_T1`); the shipped collector runs in a real browser (`make test-collector-browser`).
- **T2 compose smoke**: `make image && make smoke`, the `compose.yml` stack from no volumes, then on the kept ones (`internal/smoke`, section 4.34).
- **T3 scenario benchmark**: precision, recall and blocked-human rate on scenario files; not in v0.1.

CONTRIBUTING's [Build and test](../CONTRIBUTING.md#build-and-test) gives each part's toolchain and commands, and section 7a.3 the CI job that runs each.

- **Docker.** Where Docker is not reachable, the Docker-backed tests skip, and the skip budget fails a budgeted run (`make test-budget`, CI) in which they do; `make test-short` (`-short`) skips them. `make vet` also vets the tagged files (`clientst1` for the T1 harness, `smoke` for the stack test), which the default build leaves out.
- **Skip budget.** `make test-budget` runs every suite one after another and checks each report with `sgci skip-budget` against `testdata/ci/skip-baseline.json`, which names each test a suite may skip on each platform and why. A skip it does not name, a failure, and a report that cannot be read or holds no test fail the run; `-short` runs are not budgeted. A test that checks less on an older runtime is no skip, and the budget sees it pass: on PHP 8.1 and 8.2 the stalled-lookup and trace tests check only what those releases can promise, so the PHP 8.1 leg's green says nothing about those bounds.
- **The real browser.** `make test-collector-browser` serves the built collector under a strict CSP to a headless Chrome through `playwright-core`, opens each envelope with the test key and checks that the page made no other request. It downloads no browser, and `npm test` does not run it.
- **Measured once on an arm64 host** (Docker 29 with a warm build cache): the image build 19 s, `make smoke` 59 s, `make test-clients-t1` 35 s in a fresh clone (27 s with its installs in place), `make test-collector-browser` 12.2 s.

## 7a. Development workflow

### 7a.1 Build and run from source

- **Build.** `make collector` builds the browser collector into `collector/browser/dist` (Node 20 or later); run it before `make build`, which writes `bin/signalgate`. The binary embeds `dist/` and `previous/` (`collector/browser/embed.go`). Without a collector build `dist/` holds only `.gitkeep`: the module still builds, vets and tests, `/v1/collector/...` answers 503 `COLLECTOR_NOT_BUILT`, and `signalgate version --require-collector` fails. `make collector` first runs `make collector-clean`, because the binary refuses a file in `previous/` that the release did not put there.
- **The image and the tree.** `make image` builds `signalgate-local:0.1.0-dev` inside Docker, with no local Node or Go. `compose.yml` pulls the released image and has no `build:`; `SG_IMAGE` runs the image `make image` built instead. The self-hosting guide's [Build or download](self-hosting.md#build-or-download) and [`make image` and `SG_IMAGE`](self-hosting.md#make-image-and-sg_image) give the commands.

### 7a.2 Tests, fixtures and the API document

- **Test tiers.** Section 7.7 defines them, and CONTRIBUTING's [Build and test](../CONTRIBUTING.md#build-and-test) gives the commands. A new skip needs an entry in `testdata/ci/skip-baseline.json` with its reason.
- **Keypair and golden vectors.** `testdata/keys` holds the only keypair the tests accept, under its kid, which `envelope.TestOnlyKID` and `disclosure.TestOnlyKID` name (a test keeps the two equal). `make envelope-vectors`, `make collector-vectors`, `make config-vectors` and `make fields-json` rewrite the golden files; the Makefile's comments say what each rewrites and when.
- **Contract fixtures.** `testdata/contract/dataplane/` holds one file per data-plane error row and integration mistake, and `testdata/contract/clients/` the golden requests, the answers as the clients meet them, and the T1 scenarios. The server's handler tests read both and every client's tests read `testdata/contract/clients/`, so a wire change lands in one pull request across the server, the six clients and the fixtures, additively (section 10.13 and CONTRIBUTING's [Changing the data-plane contract](../CONTRIBUTING.md#changing-the-data-plane-contract)). A T1 runner fails, never skips, when `SIGNALGATE_T1_RESULTS` is unset.
- **OpenAPI.** `docs/api/openapi.yaml` (OpenAPI 3.1.0) is hand-written and covers both planes. `TestRoutes_AreTheDocumentedOnes` (`internal/server/dataplane`) and `TestRegister_Routes` (`internal/server/admin`) fail on a route the document lacks. The data plane's test also sends each route the document secures a request without a key and expects 401, and `TestRoutes_RequireTheAdminToken` does that for every admin route. The handler tests of both planes validate every documented request and answer against it through `internal/server/apitest` (section 4.31), and `make lint-openapi` runs `TestOpenAPI_Lint`, whose rules that package lists.
- **Documents.** The doc tests of `internal/doccheck` (section 4.35) hold `README.md`, the guides, this file, the API document and the package READMEs to the code, and run with every Go suite. Two Docker-backed tests run what the documents tell an operator to run: `TestAnalyticsQueries` (`internal/sink`) every query of `docs/analytics.sql`, and `TestCheckClickHouse_AcceptsTheDocumentedHandApply` (`internal/migrate`) the statements that section 10a and the self-hosting guide give for recording the ClickHouse schema version by hand.

### 7a.3 CI and release

The three workflows of `.github/workflows/` run `make` targets, which also run locally. Their house rules, the decisions neither actionlint nor zizmor expresses, are listed in the doc comment of `LintWorkflows` (`internal/ci`, section 4.33): `make lint-workflows` runs actionlint, then those rules (as does `TestWorkflows`).

- **`ci.yml`** runs on every pull request and on pushes to `main`. Neither trigger has a path filter, since a filtered-out workflow leaves its required checks pending. Its job `ci-ok` needs every other job, runs `if: always()` and fails on any result but success or skipped, so every job of `ci.yml` is required through `ci-ok`. A matrix job's bare id is never required: it would wait for ever. No job reads a secret, so pull requests from forks run every check.
- **Path filters.** The `changes` job runs `dorny/paths-filter`, whose outputs choose which path-filtered jobs run: `server-windows`, `collector`, the seven `clients-*` jobs (the PHP client's two, on Linux and on Windows, share its filter), `clients-t1`, `openapi`, `licenses` and `vuln`. Every filter holds, beside the job's own sources, the shared paths that build `sgci`, which the client and collector jobs run for their skip budget. `changes`, `fmt-vet-lint`, `go-t0`, `go-t1`, `disclosure` and `ci-ok` run on every change, since the root module's tests read files all over the tree. A path-filtered job needs `changes` alone, so no job's filter can skip another.
- **Lint and disclosure.** On every pull request `fmt-vet-lint` runs `make ci-fmt-vet` (gofmt, the vets, `go mod tidy -diff` and `make lint-workflows`), zizmor (its official action, pinned to a commit; any finding fails) and `make lint`. `disclosure` runs `make scan` (rules in `internal/disclosure`), gitleaks, `make root-guard` and, on a pull request, `make dco`. `licenses` holds every module the binary links to the allowlist of `internal/ci`: MIT, MIT-0, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC and PostgreSQL. `vuln` runs govulncheck, npm audit and pip-audit; nothing audits the Java, PHP and .NET clients, whose only package dependencies are test dependencies pinned to exact releases.
- **`smoke.yml`** runs `make image`, then `make smoke`, on pull requests to `main` and by hand, on `ubuntu-24.04` and `ubuntu-24.04-arm`.
- **Proven only on GitHub.** Only GitHub exercises the arm64 and Windows legs, the path filter against the required checks, OIDC, environments, rulesets, GHCR, cosign and the publishes (Maven Central's validation of the bundle and the key, nuget.org's trusted publishing, the App's push to the mirror and Packagist's update from it among them); zizmor runs in CI alone.

**Release.** `make set-version VERSION=X.Y.Z` writes the version into every declaration that `scripts/set-version.sh` names; the release commit is tagged `vX.Y.Z`. `release.yml` runs on `v*` tags only and runs its jobs in this order, each needing the one before:

1. `parity`: `make release-check`, the gate that every declaration equals the tag's version.
2. `binaries`: the binaries, archives and checksums (GoReleaser), and every package (`make release-packages`): the npm tarballs, the Python dists, the Java client's jar, sources jar, javadoc jar and pom (built on its release floor, Java 17) and the .NET client's package (packed with `IsPackable=true` while its guard stands, as the npm and PyPI packages are built while theirs stand); it holds no credential and publishes nothing.
3. `image`: the multi-arch image with an SBOM and provenance, pushed to GHCR and signed keyless with cosign (verified as [The release image](self-hosting.md#the-release-image) shows).
4. `npm`: `@signalgate/oss-browser` and `@signalgate/oss-node`, as packed, with provenance.
5. `pypi`: `signalgate-oss`, as built, through its trusted publisher.
6. `maven`: `ai.signalgate:signalgate-oss`, as built, through `scripts/maven-central.sh`: each file signed with the primary key of the signing key (Central checks signatures against a primary key only), with its MD5 and SHA-1, bundled in the Maven layout and uploaded to the Central Publisher API as an automatic deployment; the job waits up to three hours for `PUBLISHED` (Central can take over an hour) and fails on `FAILED`. It holds the signing key and its passphrase and the Central Portal user token, and no OIDC token.
7. `nuget`: `SignalGate.Oss`, as packed, pushed with the short-lived key that nuget.org's trusted publishing gives `NuGet/login` for the job's OIDC token; it holds no stored key.
8. `php-mirror`: `clients/php` of the release commit, pushed by `scripts/php-mirror.sh` to the main of the mirror repository `SignalGate/signalgate-oss-php` and tagged `vX.Y.Z` there, with a GitHub App token for that repository alone. The mirror's history is `clients/php`'s own (one commit per first-parent change, the same on every run), so each release fast-forwards it; nothing is forced, a diverged mirror or a tag at another commit fails the job, and Packagist, which follows the mirror as `signalgate/signalgate-oss`, takes the version from the tag.
9. `go-tag`: `clients/go/vX.Y.Z` on the same commit, pushed with a GitHub App token.
10. `github-release`: the archives, the checksums, `compose.yml` and the collector asset with its sha384.

Every publish job, `image` to `github-release`, runs in the GitHub environment `release` and starts with `make publish-guard`, which fails while any of the six packages keeps its publish guard (`PublishGuards`, `internal/release`), so nothing was published until the first release's commit removed all six, and a guard put back stops every publish job (section 4.32). Only the publish jobs hold a credential or may request an OIDC token, and none but `image`, whose Docker build compiles the binary and the collector, installs or builds anything (a script of `scripts/` that a publish step runs is held to the same rule). A pre-release (`vX.Y.Z-rc.N`) is a pre-release on every registry: npm's dist-tag `next`, no `X.Y` or `latest` image tag, a pre-release version on PyPI, Maven Central and nuget.org, which order it below the final release, a tag Packagist reads as one, and a GitHub pre-release. A re-run of `maven` after a publish uploads nothing (the same jar on Maven Central passes, another fails it), `nuget` skips a version nuget.org holds, and `php-mirror` pushes nothing for a release the mirror holds; `npm`, `pypi`, `go-tag` and `github-release` fail on what they published already, so re-run only the failed jobs. A final release below the highest one published (a patch of an older minor) is not supported yet. The `release` environment, its secrets, the rulesets, the mirror repository and the registries' publishing settings are outside the repository.

### 7a.4 Variables of the build, the tests and CI

The Makefile's comments give the variables its targets take (`VERSION`, `IMAGE`, `IMAGE_VERSION`, `SKIP_PLATFORM`, `BENCHTIME`, `SCAN_ARGS`, `TAG`, `NOTICES` and the others). Six are read outside it: `SG_IMAGE`, the image of every SignalGate service in compose and in the smoke (`make smoke` sets it from `IMAGE`); `SIGNALGATE_T1_SCENARIOS` and `SIGNALGATE_T1_RESULTS`, which `TestClients_T1` sets for each client's T1 runner; and the repository variables `OSS_ROOT_COMMIT`, the root commit `make root-guard` requires once it is set, `RELEASE_APP_ID`, the GitHub App that pushes `clients/go/v*` and the PHP mirror, and `MAVEN_GPG_KEY_ID`, the primary key that signs the Java client.

## 8. Configuration reference

This section is the configuration reference of the server: every variable the `signalgate` binary reads, the settings of `compose.yml` and the variables the examples read. The options of the six clients and of the browser collector live in their READMEs (sections 8.5 and 8.6). The guides link here instead of repeating it.

### 8.1 How settings are read

- **One package reads the environment.** Outside tests, `internal/config` is the only package of the module that reads the environment, with one loader per role (`LoadServer`, `LoadWorker`, `LoadMigrate` and the rest) and every read through one function, `readEnv`. `TestEnvironment_ReadOnlyByConfig` enforces the first rule, and `TestArchitecture_ConfigurationReference` holds the variables `readEnv` reads equal to the rows of section 8.2. `seal`, `token` and `version` read no variable, and `PORT` is not read. The programs in `examples/` read their own variables (section 8.7), and libraries read theirs (section 8.3).
- **Checked at start.** A malformed value stops the process with an error that names the variable; only an unset or empty variable takes its default, a malformed one never does. Booleans take the forms Go's `strconv.ParseBool` accepts, and durations are Go durations such as `90s` or `5m`.
- **No secret in an error.** A refused port or `DB_SSL_MODE` value is not printed at all, and any other refused value that holds `@`, `://`, `sga_` or `sgk_` prints as `<redacted>` (`internal/cli/redact`).
- **Secrets inline or from a file.** `DB_PASSWORD`, `CH_PASSWORD`, `REDIS_PASSWORD`, `SIGNALGATE_ADMIN_TOKEN` and `SIGNALGATE_API_KEY` can also be set as a file path in the same name with the `_FILE` suffix; the file's content counts, without a leading UTF-8 byte-order mark and its trailing line breaks, and a file saved as UTF-16 (Windows PowerShell 5.1's `>` writes UTF-16) is refused with that cause. Setting both forms is refused, so neither silently wins, and no password has a default. Compose always uses the file form, pointing into the secret volumes.
- **Local defaults, explicit compose values.** The binary's defaults address services on `localhost`, so a binary on a developer's host needs no setting; `compose.yml` sets every host, user, database and `_FILE` path explicitly. The table in section 8.2 shows both side by side.

### 8.2 Variables of the binary

In the "Read by" column, **roles** means `serve`, `worker`, `migrate` and `bootstrap init`. The "Compose" column gives the value `compose.yml` sets and the services that get it; "—" means compose leaves the binary default. A datastore row whose compose value names no service (`DB_HOST` to `DB_SSL_MODE`, `CH_HOST` to `CH_USER`, `REDIS_HOST` and `REDIS_PORT`) is set in one shared block that `init`, `server` and `worker` get. This table lists exactly the variables `internal/config` reads.

| Variable | Read by | Binary default | Compose | Notes |
|---|---|---|---|---|
| **Common** | | | | |
| `SIGNALGATE_ENV` | roles | `prod` | — | `prod` or `dev`; anything else is refused. In `dev`, `serve` draws an ephemeral admin token when none is set and an ephemeral RSA key when `SIGNALGATE_RSA_KEYS_DIR` is unset or holds no key; the data listener defaults to `127.0.0.1:8080`; the data, admin and ops listeners must be loopback; a Valkey failure at boot is not fatal. `dev` never skips a security check and never accepts an example or placeholder credential. |
| `LOG_LEVEL` | roles | `info` | — | `debug`, `info`, `warn` or `error`, in any letter case; `warning` reads as `warn` |
| `LOG_FORMAT` | roles | `json` | — | `json` (one object per line) or `text` (for humans) |
| `OPS_ADDR` | roles, `healthcheck` | `127.0.0.1:9090` | `:9090` (server, worker) | the ops listener: `/metrics`, and the worker's `/healthz`. It must be loopback unless `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`, and always in `dev`; `migrate` and `bootstrap init` check it too. `serve` and `worker` share the default: when both run on one host outside compose, give the worker another address (for example `OPS_ADDR=127.0.0.1:9091`), or it exits with "address already in use". `healthcheck worker` probes this listener. |
| `SIGNALGATE_ADMIN_ALLOW_REMOTE` | roles | `false` | `true` (server, worker) | allows a non-loopback admin listener (`serve`) and ops listener (`serve`, `worker`); never lifts the loopback rule of `dev`. Containers set it because they bind every interface for port publishing. |
| `DB_HOST` | roles | `localhost` | `postgres` | an IPv6 literal works with or without brackets |
| `DB_PORT` | roles | `5432` | `5432` | a decimal port from 1 to 65535 |
| `DB_NAME` | roles | `signalgate` | `signalgate` | |
| `DB_USER` | roles | `signalgate` | `signalgate` | |
| `DB_SSL_MODE` | roles | `disable` | `disable` | one of libpq's six modes: `disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full` |
| `DB_PASSWORD` | roles, `bootstrap secrets` | empty | — | any character: the connection URL escapes the user, the password and the database name |
| `DB_PASSWORD_FILE` | roles, `bootstrap secrets` | unset | `/var/lib/signalgate/db/pg_password` (init, server, worker) | the file form of `DB_PASSWORD` |
| `CH_HOST` | roles | `localhost` | `clickhouse` | a host name or an IPv4 literal; an IPv6 literal does not work in v0.1 (use a host name that resolves to it) |
| `CH_PORT` | roles | `9000` | `9000` | the native protocol port (usually 9440 with TLS); 1 to 65535 |
| `CH_DATABASE` | roles | `signalgate` | `signalgate` | the database of the two tables, whose names are fixed: `events` and `checks` (section 10.10) |
| `CH_USER` | roles | `default` | `signalgate` | |
| `CH_PASSWORD` | roles, `bootstrap secrets` | empty | — | |
| `CH_PASSWORD_FILE` | roles, `bootstrap secrets` | unset | `/var/lib/signalgate/db/ch_password` (init, server, worker) | |
| `CH_TLS` | roles | `false` | — | dial ClickHouse with TLS and SNI |
| `CH_MANAGE_SCHEMA` | roles | `true` | — | `false` when you apply the shipped DDL yourself: `migrate` and `bootstrap init` then apply Postgres only and never contact ClickHouse; `serve` and `worker` still check the ClickHouse schema version (section 10a) |
| `CH_RETENTION_DAYS` | roles | `30` | `${CH_RETENTION_DAYS:-30}` (init, server, worker) | 0 to 36500. `migrate` and `bootstrap init` set the tables' TTL to it (`0` leaves the TTL alone); `serve` warns when the TTL differs. The admin plane refuses, and the worker skips as `invalid`, a flow whose `analysis_window` is longer (90 days when it is 0). |
| `CH_RETENTION_ALLOW_SHRINK` | roles | `false` | `${CH_RETENTION_ALLOW_SHRINK:-false}` (init) | lets `migrate` and `bootstrap init` shorten the TTL, which deletes the rows older than the new retention |
| `REDIS_HOST` | roles | `localhost` | `valkey` | Valkey (the compose default) or Redis; write an IPv6 literal in brackets |
| `REDIS_PORT` | roles | `6379` | `6379` | 1 to 65535 |
| `REDIS_PASSWORD` | roles, `bootstrap secrets` | empty | — | |
| `REDIS_PASSWORD_FILE` | roles, `bootstrap secrets` | unset | `/var/lib/signalgate/db/valkey_password` (init, server, worker) | |
| `REDIS_TLS` | roles | `false` | — | |
| **Server** | | | | |
| `SIGNALGATE_ADDR` | `serve`, `healthcheck` | `:8080` (`127.0.0.1:8080` in `dev`) | `:8080` (server) | the data listener: `host:port` with a numeric port; loopback only in `dev`. `healthcheck` probes the listener it names on this host (a wildcard or empty host as loopback). |
| `SIGNALGATE_ADMIN_ADDR` | `serve` | `127.0.0.1:8081` | `:8081` (server; published on the host's 127.0.0.1 only) | the admin listener; a non-loopback address needs `SIGNALGATE_ADMIN_ALLOW_REMOTE=true` and is refused in `dev` |
| `SIGNALGATE_ADMIN_TOKEN` | `serve`, `admin`, `keys`, `doctor`, `demo`, `bootstrap secrets` | unset | — | the `sga_` admin token. Every reader refuses a value that fails the credential check (shape, checksum, kind, a documented example or placeholder) before it connects anywhere; `serve` requires one outside `dev`. `bootstrap secrets` takes it as a supplied token (below). `signalgate token new --admin` prints one. |
| `SIGNALGATE_ADMIN_TOKEN_FILE` | the same | unset | `/var/lib/signalgate/app/admin_token` (server, cli, keys, doctor, demo) | the file form; a refusal by `admin`, `keys`, `doctor` or `demo` names this variable and the path |
| `SIGNALGATE_PUBLIC_URL` | `serve`, `bootstrap init` | `http://localhost:8080` | `${SIGNALGATE_PUBLIC_URL:-http://localhost:${SG_PORT:-8080}}` (init, server) | the data plane as browsers and backends reach it: the base of the collector's script tag (the collector-config route and the init banner), the `base_url` of `credentials.json`, and the init banner's host-process lines and curl smoke. An absolute `http` or `https` URL without user info, query or fragment; `serve` and `bootstrap init` refuse anything else. |
| `SIGNALGATE_RSA_KEYS_DIR` | `serve`, `keys`, `doctor`, `bootstrap secrets`, `bootstrap init` | none for `serve`, `keys` and `doctor`; `/var/lib/signalgate/keyring` for `bootstrap` | `/var/lib/signalgate/keyring` (init, server, keys, doctor) | the keyring, one `<kid hex>.pem` per key. `serve` loads it at boot and on `SIGHUP`, and refuses to start without it outside `dev`. `keys --dir`, `doctor --keyring-dir` and `bootstrap --keyring-dir` override it; `doctor` skips its keyring check when neither is set and only reads file names and times. |
| `EVENT_SINK` | `serve` | `clickhouse` | — | `clickhouse` or `none`; anything else is refused. `none` answers verdicts and stores nothing, so nothing is mined and explain answers 500 naming `EVENT_SINK=none`; `serve` then never contacts ClickHouse. |
| `SINK_BUFFER` | `serve` | `10000` | — | each table's queue, in rows, 1 to 1,000,000; a row sent to a full queue is dropped and counted |
| `REPLAY_MAX_AGE` | `serve` | `5m` | — | how old an envelope's inner `ts` may be; above 0 |
| `REPLAY_CLOCK_SKEW` | `serve` | `30s` | — | how far ahead an envelope's inner `ts` may be; above 0. The nonce TTL is derived as `REPLAY_MAX_AGE + REPLAY_CLOCK_SKEW + 1s` and is not a setting. |
| **Worker** | | | | |
| `MAX_CONCURRENT_MINES` | `worker` | `2` | `2` (worker) | how many runs and previews mine at once; at least 1, with no upper bound; the derived row cap shrinks as it grows. A run that finds every slot taken waits; the wait does not count against its `wall_clock_budget`. |
| `MAX_DATASET_ROWS` | `worker` | `0` (derived) | — | the row cap of one ECLAT load; an integer of 0 or more with no upper bound; a window over it is sampled by user. `0` derives it at boot as `GOMEMLIMIT / (MAX_CONCURRENT_MINES × 936 bytes)`, the cost of a row of 20 included fields (96 bytes plus 42 per field), at least 1,000 rows. Without `GOMEMLIMIT` the worker assumes 1 GiB and warns at boot. A value set here applies as is to every run. A set value is not checked against `GOMEMLIMIT`, and doctor's `worker.no_memory_limit` does not apply to it. CUBE runs are never capped. |
| `CH_QUERY_MAX_MEMORY` | `worker` | `0` (none sent) | — | `max_memory_usage` of each worker query, in bytes (a plain integer) |
| **Bootstrap** | | | | |
| `SIGNALGATE_INIT_API_KEY` | `bootstrap init` | unset (a fresh key is drawn) | — | the API key init gives the tenant `default`; it must pass the `sgk_` credential check (`signalgate token new --api-key` prints one). Checked on every run, applied only on an empty database. |
| `SIGNALGATE_PUBLIC_ADMIN_URL` | `bootstrap init` | `http://127.0.0.1:8081` | `${SIGNALGATE_PUBLIC_ADMIN_URL:-http://127.0.0.1:${SG_ADMIN_PORT:-8081}}` (init) | the `admin_url` of `credentials.json` |
| `SIGNALGATE_CREDENTIALS_FILE` | `bootstrap init`, `admin`, `doctor` | `/var/lib/signalgate/app/credentials.json` | the same path (init, cli, doctor) | init writes it (mode 0400, atomically); `admin credentials show` prints it and `admin credentials forget` deletes it; `doctor` takes only the tenant and the API key from it, never its URLs. Init refuses a path that exists and is not a regular file (a directory, a symbolic link, a pipe), before it migrates. |
| **Operator commands** | | | | |
| `SIGNALGATE_ADMIN_URL` | `admin`, `keys`, `doctor`, `demo` | `http://127.0.0.1:8081` | `http://server:8081` (cli, keys, doctor, demo) | the admin plane they call (`keys` only for the `retire` guard); flag `--admin-url` |
| `SIGNALGATE_URL` | `send`, `doctor`, `demo` | `http://127.0.0.1:8080` | `http://server:8080` (cli, keys, doctor, demo) | the data plane they call; flag `--url`. `healthcheck` does not read it. |
| `SIGNALGATE_WORKER_OPS_URL` | `doctor` | `http://127.0.0.1:9090` | `http://worker:9090` (doctor) | the worker's ops listener doctor reads; flag `--worker-ops-url`; a worker that does not answer is a warning when this or the flag names it, and skipped at the default |
| `SIGNALGATE_CLI_COMMAND` | `admin`, `keys`, `demo` | `signalgate admin` | `docker compose run --rm cli` (cli, keys, doctor, demo) | the command their hints put before an admin command, as in the go-live line that ends `flows apply`; under compose a hint names the `cli` service |
| `SIGNALGATE_API_KEY` | `send` | unset | — | the `sgk_` key `send` uses when neither `--api-key-file` nor `--api-key` is given (flags win); checked offline before anything is sent |
| `SIGNALGATE_API_KEY_FILE` | `send` | unset | — | the file form; prefer it, or `--api-key-file`, to an inline key that other users of the host can see |

**Bootstrap directories and supplied secrets.** `bootstrap secrets` writes into the image's mount points of the three secret volumes (`--db-dir`, `--app-dir` and `--keyring-dir`), and `bootstrap init` takes `--keyring-dir` too. A secret supplied through `DB_PASSWORD`, `CH_PASSWORD`, `REDIS_PASSWORD` or `SIGNALGATE_ADMIN_TOKEN` (inline or `_FILE`) is written only when its file is absent and must equal the file when it exists; a `_FILE` variable that names the very file the step writes supplies nothing, so one environment block can serve every service. `signalgate bootstrap --help` gives the defaults, and `internal/bootstrap/secrets.go` and `internal/config/bootstrap.go` the checks.

### 8.3 Variables the Go runtime reads

`internal/config` does not read `GOMEMLIMIT`: the Go runtime of `serve` and `worker` does. Compose sets it from `SG_SERVER_GOMEMLIMIT` and `SG_WORKER_GOMEMLIMIT` (section 8.4); keep it at about 80% of the container's memory limit ([Sizing](self-hosting.md#sizing)). The worker reads the limit the runtime applied, derives `MAX_DATASET_ROWS` from it (section 8.2) and exports it as `worker_memory_limit_bytes`. The Go runtime also reads `SSL_CERT_FILE` and `SSL_CERT_DIR` on Linux, and the Postgres driver pgx reads libpq's `PG*` variables for any setting the connection string leaves out ([External datastores](self-hosting.md#external-datastores)). That string sets `sslmode` and `connect_timeout=5` (`config.PostgresConnectTimeout`), so `PGCONNECT_TIMEOUT` has no effect.

### 8.4 Compose settings

`compose.yml` reads these variables from a `.env` file next to it, and `.env.example` lists each one as a commented `# VAR=<default>` line; `TestArchitecture_ComposeSettings` holds the compose files, `.env.example` and this table to one set. Nothing in `.env` is a secret: the first `docker compose up` generates the passwords, the admin token and the first RSA key into the secret volumes. How to set them is in [Settings](self-hosting.md#settings-env-and-overrides).

| Variable | Default | What it sets |
|---|---|---|
| `SG_IMAGE` | `ghcr.io/signalgate/signalgate:0.1.0` | the image of every SignalGate service (`secrets`, `init`, `server`, `worker`, `cli`, `keys`, `doctor`, `demo`). `make image` builds `signalgate-local:0.1.0-dev`. The release commit's `make set-version` rewrites the default tag in `compose.yml` and in this line of `.env.example`. |
| `SG_BIND` | `127.0.0.1` | the host address of the data port. `0.0.0.0` opens it to your network; browsers elsewhere then need HTTPS, so put a TLS proxy in front. |
| `SG_PORT` | `8080` | the host port of the data plane (`/v1/check`, `/v1/log`, the collector script); also the port of `SIGNALGATE_PUBLIC_URL`'s default |
| `SG_ADMIN_PORT` | `8081` | the host port of the admin plane, always on 127.0.0.1 whatever `SG_BIND` says; also the port of `SIGNALGATE_PUBLIC_ADMIN_URL`'s default |
| `SIGNALGATE_PUBLIC_URL` | `http://localhost:${SG_PORT}` | passed to `init` and `server` (section 8.2); set it when `SG_BIND` is not 127.0.0.1 |
| `SIGNALGATE_PUBLIC_ADMIN_URL` | `http://127.0.0.1:${SG_ADMIN_PORT}` | passed to `init` (section 8.2) |
| `CH_RETENTION_DAYS` | `30` | passed to `init`, `server` and `worker` through one shared block, so the three never disagree |
| `CH_RETENTION_ALLOW_SHRINK` | `false` | passed to `init` only. Lowering `CH_RETENTION_DAYS` deletes older rows, so init refuses it unless this is `true` for that one `docker compose up`. |
| `CH_IMAGE` | `clickhouse/clickhouse-server:25.8` | the ClickHouse image. On an x86-64 host whose CPU lacks AVX2 the default image may not start: set a ClickHouse 25.8 build made for older CPUs here. Which image to name for such CPUs is not decided in v0.1. |
| `SG_SERVER_MEM_LIMIT` | `512m` | the server container's memory limit |
| `SG_SERVER_GOMEMLIMIT` | `400MiB` | the server's `GOMEMLIMIT` |
| `SG_WORKER_MEM_LIMIT` | `1536m` | the worker container's memory limit |
| `SG_WORKER_GOMEMLIMIT` | `1200MiB` | the worker's `GOMEMLIMIT`, which also sizes its row cap |
| `SG_CH_MEM_LIMIT` | `2g` | the ClickHouse container's memory limit |

Postgres (`256m`) and Valkey (`256m`) have fixed memory limits, so the defaults add up to 4,608 MiB. Only `server` publishes ports, and port 9090 is never published ([Ports](self-hosting.md#ports)).

### 8.5 Client constructor options

The clients take the server URL and the API key as constructor arguments, read no SignalGate environment variable, and share one set of option defaults; each honours its own runtime's proxy settings, which differ by language. Each client README's Configuration section gives its option names, defaults, bounds, logger and proxy rules: [Python](../clients/python/README.md#configuration), [Node.js](../clients/node/README.md#configuration), [Go](../clients/go/README.md#configuration), [Java](../clients/java/README.md#configuration), [PHP](../clients/php/README.md#configuration) and [.NET](../clients/dotnet/README.md#configuration). The behaviour they share (the base URL rules, the timeouts, the log queue, logging, counters and headers) is in the integration guide's [Shared behaviour](integration.md#shared-behaviour), and the design of the clients in section 4.27.

### 8.6 Browser collector options

`createCollector({...})` of `collector/browser` (`@signalgate/oss-browser`, or the global `SignalGateOSS` of the IIFE build) takes the `sgc1_…` collector config of section 10.6 and four optional settings, `stunServers`, `cache`, `detectors` and `debug`, listed with their defaults in its README's [Options](../collector/browser/README.md#options); an unknown option throws a `TypeError`. With the default `stunServers: []` the collector contacts no third party, and each detector has a deadline, so `collect()` always settles (section 4.26).

### 8.7 Example variables

The programs in `examples/` read `SIGNALGATE_OSS_URL` and `SIGNALGATE_OSS_API_KEY` in application code, and `examples/nextjs` also reads `SIGNALGATE_COLLECTOR_CONFIG`; neither the binary nor the clients read them. [Before you run one](../examples/README.md#before-you-run-one) sets them. The binary's own `SIGNALGATE_URL` and `SIGNALGATE_API_KEY` belong to `signalgate send` (section 8.2), and `examples/http` passes the example variables to `send`.

## 9. Internal interfaces

**Everything in this section is internal and unstable in every 0.x release; it is not a Go API.** It all lives under `internal/`, which code outside this module cannot import, and there is no plug-in mechanism. The interfaces exist so that a contributor can add an algorithm, an operator or a sink in one place, and so that tests can substitute fakes. Section 4a has a step-by-step recipe for each extension point.

### 9.1 Contributor extension points

- **`strategy.Strategy` and `strategy.Registry`** (`internal/worker/strategy`). `Run(ctx, spec)` returns the mined rules with their RunMetrics, filled even with zero rules. The registry's keys must equal `flowspec.Strategies()`, the names a flow spec may carry (core declares them because it never imports the worker), and the worker refuses to start otherwise, so a new strategy is one package, one registry entry and one name. The run is bounded by `ctx`, which carries the flow's `wall_clock_budget` from the moment the run gets a mine slot; a run cut short is saved when it returns at least one rule and ends `timeout` otherwise. Every strategy emits the missing bucket as `missing` and passes the T1 encoding-parity and conversion-parity tests of `internal/worker/dataset`. The implementations are `internal/worker/eclat` (in memory) and `internal/worker/cube` (`GROUP BY CUBE` in ClickHouse).
- **`engine.CompiledPredicate` and its index class** (`internal/engine`). `Match(value string) bool`, compiled once when a partition is built and called on the hot path only with the value of a present field. Each operator belongs to one index class: **exact** (`equal`, `in`: a roaring bitmap per field and lower-cased value), **CIDR** (`mask`), **scan** (`prefix`, `regex`, `gt`, `lt`, checked in turn) and **missing** (`missing`, hit only when the event lacks the field). A predicate that fails to compile drops its whole rule, counted in `rules_invalid_total{reason}`.
- **`sink.Sink`** (`internal/sink`). `SendCheck`, `SendEvent` and `Close(ctx)`; a send never blocks the request, and a send after `Close` is dropped and counted. The ClickHouse batch sink and `sink.Noop` implement it, chosen by `EVENT_SINK`. The ClickHouse sink retries an insert up to three times under the same deduplication token, so delivery is at least once, and counts a row it cannot write in `events_dropped_total{reason}`.

### 9.2 Ports used by tests and backends

| Port | Consumer | Production implementation | Role |
|---|---|---|---|
| `dataset.DataSource` | `internal/worker/eclat` | the ClickHouse loader in `internal/worker/dataset` | `Load(ctx, spec)`: a fresh dataset the caller may consume destructively |
| `envelope.Keyring` | `internal/envelope` (the opener) | the `<kid hex>.pem` files of `SIGNALGATE_RSA_KEYS_DIR`, reloaded on `SIGHUP` | `PrivateKey(kid)`; key material never leaves the process |
| `middleware.KeyLookup` | `internal/server/middleware` (`APIKeyAuth`, and `KeyCache` in front of the store) | `middleware.KeyCache` over `storage.APIKeyStore` | the key by its SHA-256 hash with its tenant's state, from the cache or one query within 1 s; an error or a timeout fails closed (500) unless a row read in the last 5 minutes answers |
| `middleware.KeyChangeSource`, `admin.KeyCache` | `middleware.KeyCache` (`Follow`); `internal/server/admin` | `storage.RuleCache` on Valkey (no subscription without it); `middleware.KeyCache` | the `api_keys_changed` subscription; the drop of a tenant's cached keys after an admin write |
| `dataplane.Opener`, `dataplane.Evaluator`, `dataplane.Readiness` | `internal/server/dataplane` | `envelope.Opener`, `engine.Engine`, the readiness of `internal/app` | open an envelope for a tenant; the verdict of an event; the `/readyz` state |
| `rulesync.RuleSource`, `rulesync.InvalidationSource` | `internal/rulesync` | `storage.RuleStore`; `storage.RuleCache` on Valkey, `storage.NoInvalidations` without it (`dev`) | the full and per-partition rule reads, each within 30 s; the `rule_invalidation` subscription |
| The admin stores and `admin.Publisher` | `internal/server/admin` | `internal/storage` and `internal/sink` stores; `storage.RuleCache`, or `storage.NoPublisher` without Valkey | the admin reads and writes, and the publishes of section 10.11 |
| `flow.FlowLoader` | `internal/worker/flow` (the orchestrator) | `flow.NewPGFlowLoader` | the enabled flows on each reconcile, valid and invalid apart |
| `flow.RulesWriter`, `flow.InvalidationPublisher` | `internal/worker/flow` | `internal/worker/store`; `store.Notifier` on Valkey, `store.NoPublisher` without it | the rules UPSERT, the extension of a guard trip and the cascade delete, then the invalidation message |
| `flow.StatusWriter` | `internal/worker/flow` | `internal/worker/store` | the last-run columns and `MarkInvalid`; a failed write is logged, never fatal |
| `flow.PreviewStore` | `internal/worker/flow` (the preview dispatcher) | `internal/worker/store` (`flow_previews`) | the pending previews, and a result that lands only while the row is still that request |

**Ports are never nil.** Every port is wired with a real implementation or an explicit no-op (`sink.Noop`, `sink.NoChecks`, `storage.NoPublisher`, `storage.NoInvalidations`, `store.NoPublisher`, `flow.NoPreviews`), so no code path reads nil as "feature off". `dataplane.New`, `admin.New`, `rulesync.NewSyncer`, `flow.NewOrchestrator`, `flow.NewRunner` and `flow.WithPreviews` panic on a nil port. `internal/app` does the wiring from the role's configuration section.

### 9.3 Cross-process contracts that are not Go interfaces

- **Invalidation grammar** (`internal/core/rule`, `invalidation.go`): the exact message `*` reloads everything; otherwise the message splits at its first colon into tenant and method; anything else is ignored. A producer must publish `*` itself (`rule.FullReloadMessage`): `*:` is a partial reload of a tenant named `*`.
- **`flows_changed` messages** (`internal/core/flowspec`): `tenant:name` for a write to one flow and `tenant:*` for a tenant delete. The worker reconciles every flow on any message; the payload is for its logs.
- **`api_keys_changed` messages** (`internal/core/tenant`, `KeysChangedChannel`): the bare tenant id, published by a server after a key revoke, a tenant change and a tenant delete. Every server drops that tenant's cached keys; a message that is not a tenant id is ignored, and a server that does not know the channel ignores it.
- **FlowSpec Decode, Defaults and Validate** (`internal/core/flowspec`): one set of functions, used by the admin plane on write and by the worker on read, all passing the same `CH_RETENTION_DAYS`, so they cannot disagree about a stored flow.
- **Rules UPSERT identity** (`internal/worker/store`): the unique index `rules_auto_unique` over `(rule_type, tenant_id, method, predicates_digest, source_flow)` for auto rules. Re-mining a soft-deleted rule resurrects its row, `expiration_time` only moves later, and `action` and `priority` come from the enabled `flow_specs` row read `FOR SHARE` in the same transaction, so a flow that is gone, paused or re-created with another method writes nothing.
- **Schema version checks** (`internal/migrate`): `serve` and `worker` refuse to start when the applied Postgres or ClickHouse version is not the build's, is dirty or lacks a table (section 10a). `serve` checks ClickHouse only with `EVENT_SINK=clickhouse`.
- **Shared fixtures**: `internal/core/fields/testdata/fields.json` (the field table), `testdata/contract/dataplane` (the error and integration fixtures of sections 10.2 and 10.3), `testdata/contract/clients` (the requests, answers and T1 scenarios every client runs) and `testdata/contract/envelope` (golden `sgo1` vectors).

## 10. Wire and storage contracts

### 10.1 Data plane `/v1`

The data listener (`SIGNALGATE_ADDR`) serves `POST /v1/check`, `POST /v1/log`, the collector script (section 10.5), `/healthz` and `/readyz`, and answers every `/v0` path with 404 `API_VERSION_UNSUPPORTED` (section 10.3); `docs/api/openapi.yaml` gives every path with its request and answer bodies, and the integration guide's [The two calls](integration.md#the-two-calls) explains them. Unknown request fields are ignored, so a newer client can call an older server, and the clients replace an envelope over 48 KiB so that it reaches the server as an invalid envelope (section 10.2) instead of a 413 above the 64 KiB body limit.

### 10.2 Data-plane error table

A 4xx always means the caller sent something wrong; an end user cannot trigger one. Every row but 404 `NOT_FOUND` and 503 `COLLECTOR_NOT_BUILT` has a fixture in `testdata/contract/dataplane`. The clients raise on a 4xx and fail open on a 5xx. The checks run in this order: the API key (401), the body (413, 415, 400), the request timestamp (422), then the envelope (a verdict).

| Status | Code | When | Sanitised? |
|---|---|---|---|
| 400 | `VALIDATION_FAILED` + `details` | the body is not one JSON object or cannot be read; a required field (`user_id`, `ip`, `method`, `timestamp`) is missing, `null`, empty or of the wrong type; `ip` is not one canonicalisable literal; `user_id` or `method` is longer than 128 characters; `timestamp` is not RFC 3339; `custom` is not an object or is over its caps | never (it reveals only the public request schema) |
| 401 | `UNAUTHORIZED` | a missing or non-Bearer header; a bearer that is not a well-formed `sgk_` key (shape, checksum, kind, an example or placeholder value); an unknown, revoked or expired key, or one of a deleted tenant | already generic: one status for every reason |
| 404 | `API_VERSION_UNSUPPORTED` | any `/v0` path (section 10.3) | never |
| 404 | `NOT_FOUND` | any other path the listener does not serve, or a collector version it does not hold | never |
| 413 | `PAYLOAD_TOO_LARGE` | the body is over 64 KiB | never |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | a non-empty body not sent as `application/json` | never |
| 422 | `TIMESTAMP_OUT_OF_WINDOW` | `timestamp` outside ±10 minutes | never (it reveals only the server's clock) |
| 500 | `INTERNAL_ERROR` | an API-key lookup failure (fail closed) or anything unexpected | already generic |
| 503 | `COLLECTOR_NOT_BUILT` | a collector path on a binary built without the collector | never |
| 200 | *(verdict)* with `envelope_error` = `ENVELOPE_MISSING`, `ENVELOPE_FORMAT_UNSUPPORTED`, `ENVELOPE_KEY_UNKNOWN` or `ENVELOPE_TENANT_MISMATCH` | section 10.3 | never |
| 200 | *(verdict)* with `envelope_error` = `INVALID_PAYLOAD` | the raw codes `ENVELOPE_TOO_LARGE`, `ENVELOPE_BASE64_INVALID`, `ENVELOPE_TOO_SHORT`, `ENVELOPE_UNWRAP_FAILED`, `ENVELOPE_DECRYPT_FAILED`, `ENVELOPE_INFLATE_FAILED`, `ENVELOPE_INNER_TOO_LARGE`, `ENVELOPE_INNER_INVALID` and `ENVELOPE_FIELD_INVALID` | yes |
| 200 | *(verdict)* with `envelope_error` = `REQUEST_REJECTED` | the raw codes `REPLAY_TIMESTAMP_EXPIRED`, `REPLAY_TIMESTAMP_FUTURE` and `REPLAY_NONCE_REUSED` | yes |

The raw code always goes to the logs, to the stored row's `envelope_error` and to `envelopes_rejected_total` under its reason (section 10.3). On a verdict row `action` is the tenant's `invalid_envelope_action`, or the stricter action of the rules whose every predicate names a request field, the only rules that apply then (section 3.15); the row lists those rules. On `/v1/log` the same envelope failures are answered 202 and the event is stored with `envelope_error` and empty fingerprint fields, so traffic without a valid envelope forms its own cohort for the miners. A replay-guard refusal is the exception: it is counted and not stored, because a client's log retry resends the same envelope after a lost answer.

### 10.3 Integration errors

Common integration mistakes get a named code instead of a confusing failure: a `/v0` path, a bearer that is not a well-formed `sgk_` key, an envelope that is not the `sgo1.` string, a `kid` the server does not hold, a `cid` of another tenant and a missing envelope. Each has a fixture in `testdata/contract/dataplane/integration-*.v1.json` that a T0 test runs, and a row with its symptom, message and fix in [Integration mistakes](troubleshooting.md#integration-mistakes). A verdict answer carries the code only. The human text of each public code is `envelope.Message`, and `envelope.Reason` maps each raw code to its `envelopes_rejected_total` reason (`internal/envelope/errors.go`). Every client adds the hint "is base_url your SignalGate Open Source server?" to a 401, a 404 or a redirect.

### 10.4 `sgo1` envelope

The cleartext tag `sgo1.` followed by unpadded base64url of this blob, opened by `internal/envelope` and sealed by `collector/browser` and `signalgate seal`. The package comment of `internal/envelope` gives the order of the server's checks, and `testdata/contract/envelope` holds golden vectors of both body encodings.

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 8 | `kid` | first 8 bytes of SHA-256 over the public key's SPKI DER |
| 8 | 12 | IV | AES-GCM initialisation vector |
| 20 | 256 | wrapped key | RSA-OAEP-SHA256 (RSA-2048) of a fresh AES-256 key |
| 276 | n | ciphertext | AES-256-GCM of the body |
| 276 + n | 16 | tag | GCM authentication tag |

- **AAD** is the ASCII bytes `sgo1` followed by the 8 `kid` bytes, so the cleartext header cannot be swapped.
- **Body** is gzip of the inner JSON, or the raw UTF-8 inner JSON when the browser lacks `CompressionStream` (or gzip misses its deadline); the server tells them apart by the `1f 8b` magic and never retries a failed inflate as raw.
- **Inner JSON** is `{"cid": string, "ts": integer, "nonce": string, "fp": {<field name>: value}}`: the tenant's 22-character `collector_id`, Unix milliseconds, a nonce matching `^[A-Za-z0-9_-]{16,64}$`, and field-table names (section 10.7), each value of its field's type and within its column's range. The decode is strict about the four members; unknown and server-set `fp` names are dropped and counted in `envelope_fields_dropped_total{reason}`.
- **Bounds:** the envelope string is at most 48 KiB, the decoded blob at least 292 bytes (checked before the `kid` lookup and any RSA work), and the inner JSON at most 32 KiB.
- **Replay guard:** after the open, the inner `ts` must be at most `REPLAY_MAX_AGE` old and at most `REPLAY_CLOCK_SKEW` ahead, and the nonce is claimed once per tenant in Valkey (section 10.11). Without Valkey, or while it fails, the nonce check fails open, counted in `replay_fail_open_total`; the age and skew checks still run.

### 10.5 Collector URLs

- `GET /v1/collector/<X.Y.Z>.js` is the IIFE build (global `SignalGateOSS`) for SRI-pinned script tags, served cross-origin and cached as `immutable`. A binary serves its current build for its own release version and for every earlier patch or pre-release of its own `X.Y`, and the previous minor's last patch from its previous-minor slot, which is filled at release time and empty in 0.1.x. Any other version is 404 `NOT_FOUND`, and a `dev` binary has no versioned build of its own.
- `GET /v1/collector.js` is a "latest" alias for development and curl, revalidated by an `ETag` and never shown with SRI.
- `bootstrap init` and `GET /admin/v1/tenants/{tenant}/collector-config` print only the versioned URL, based on `SIGNALGATE_PUBLIC_URL`, with its `integrity` hash. Bundling the npm package `@signalgate/oss-browser` is the primary path and needs no script origin. Keeping a tag working across upgrades is in [Upgrades and key rotation](integration.md#upgrades-and-key-rotation).

### 10.6 Credential and identifier formats

| Item | Format | Notes |
|---|---|---|
| Admin token, API key | `^sga_[A-Za-z0-9_-]{48}$` and `^sgk_[A-Za-z0-9_-]{48}$`: unpadded base64url of 32 random bytes followed by their CRC32-IEEE (4 bytes, big-endian) | generated and checked only in `internal/core/credential`, which also refuses the documented example values and placeholders. `make scan` reports a value with a valid checksum, and `.gitleaks.toml` has a rule for the shape. An API key is stored as its SHA-256 hash and a display `prefix` of its first 12 characters. |
| Collector config | `sgc1_` + unpadded base64url of the JSON `{"v":1,"kid":"<16 lower-case hex>","spki":"<unpadded base64url of the SPKI DER>","cid":"<collector_id>"}`, members in that order | `internal/core/collectorconfig`; public by design, no checksum; names the keyring's newest key, whose file is `<kid hex>.pem` (RSA-2048, PKCS#8). Decoding accepts only the exact bytes encoding writes. |
| `sgo1` envelope | `sgo1.` + unpadded base64url | section 10.4 |
| `collector_id` | 16 random bytes, unpadded base64url (22 characters) | unique, public, never reused |
| Tenant id | `^[a-zA-Z0-9_-]{1,64}$` | a deleted id is never re-created (409 `CONFLICT`) |
| Flow name | `^[a-z0-9-]{3,64}$` | a path segment that does not match is 404 `NOT_FOUND` |
| `check_id`, rule id, API-key id | UUID; `check_id` is a UUIDv7 | the time inside a `check_id` bounds the explain read to one or two daily partitions |

### 10.7 Field table

`internal/core/fields/fields.go` defines the event fields: one row per browser field with its type, its ClickHouse column (named like the field in `events` and `checks`), whether flows may mine it and, for a number, the range of its column type, so a collector field name, an `Event` JSON tag (`internal/model`), a column and a rule field are one string. `make fields-json` exports the table to `internal/core/fields/testdata/fields.json`, which the Go and collector drift tests read, and `GET /admin/v1/schema/fields` serves it; section 4a.1 adds a field end to end.

### 10.8 Admin plane `/admin/v1`

The admin listener (`SIGNALGATE_ADMIN_ADDR`) serves `/admin/v1` behind the `sga_` admin token: tenants, their API keys and collector config (section 10.5), flows and their previews (section 3.9), rules, explain (section 6), evaluate, export (section 10.12), the keyring, the field table (section 10.7) and the process status (section 7.5). `docs/api/openapi.yaml` gives every path with its bodies and errors, and `signalgate admin --help` lists the commands that call them. Every route reads or writes Postgres or memory, except explain, which reads ClickHouse, and status, which also probes Valkey and ClickHouse.

Its error codes are `VALIDATION_FAILED`, `INVALID_PREDICATE` and `FIELD_NOT_MINABLE` (400), `UNAUTHORIZED` (401), `NOT_FOUND` and `NOT_YET_VISIBLE` (404), `CONFLICT`, `GUARD_TRIPPED` and `RULE_AUTO_READONLY` (409), `PAYLOAD_TOO_LARGE` (413), `UNSUPPORTED_MEDIA_TYPE` (415) and `INTERNAL_ERROR` (500). There is no 403: a tenant the caller may not use answers the same 404 as an unknown one. Admin errors are never sanitised.

### 10.9 Postgres tables (`migrations/postgres`, baseline `000001`)

The baseline `migrations/postgres/000001_baseline.up.sql` defines these tables. The table gives what each holds and the constraints the code relies on.

| Table | Holds | Keys and constraints |
|---|---|---|
| `tenants` | id, name, `collector_id`, `invalid_envelope_action` (default `dry_run_block`), `deleted_at` | PK id; `collector_id` unique; a deleted row stays, so its id is never re-created |
| `api_keys` | the key's SHA-256 hash and display prefix, its status (`active`, `revoked`) and expiry | FK to `tenants`; `key_hash` unique |
| `flow_specs` | the spec (JSONB), `enabled`, and the last run's status, error and metrics | PK (tenant_id, name); FK to `tenants`; a CHECK on the six run statuses |
| `flow_previews` | the latest preview request of each flow: its override, effective spec, status and result | PK (tenant_id, name); FK to `flow_specs` ON DELETE CASCADE; no running state |
| `rules` | auto and manual rules: method, `rule_type`, `source_flow`, predicates (JSONB) and their stored SHA-256 `predicates_digest`, action, priority, enabled, `expiration_time` (NULL never expires), `deleted_at` | FK to `tenants`; CHECKs on `action` and `rule_type`; the partial unique index `rules_auto_unique` on auto rules over the UPSERT identity (section 9.3) |
| `key_usage` | each key's `last_opened_at` | PK kid; every server process flushes the keys it used once a minute and at shutdown, keeping the later time; nothing deletes a row |

### 10.10 ClickHouse tables (`migrations/clickhouse`, database `signalgate`)

| Table | Columns | Engine and layout |
|---|---|---|
| `events` | the request fields (`ip`, `method`, `tenant_id`, `timestamp`, `user_id`), `custom`, one column per field-table row, `envelope_error` | MergeTree, `PARTITION BY toYYYYMMDD(timestamp)`, a TTL on `timestamp` with `ttl_only_drop_parts = 1`, `ORDER BY (tenant_id, method, timestamp, user_id)` and no separate primary key, `non_replicated_deduplication_window = 10000` |
| `checks` | the `events` columns + `processing_time_us`, `verdict`, `rules` (the matched rule ids) and `check_id` (UUID) | the same; `check_id` is in neither key, so explain bounds `timestamp` from the UUIDv7's time |

The worker reads only `events`, so verdicts never feed back into mining. A partition is one UTC day, and a TTL that drops whole parts keeps a row 30 to 31 days at the default retention. The DDL (`migrations/clickhouse/000001_init.up.sql`) names its tables without a database, so it runs in the database of the connection, `CH_DATABASE`. The sink keeps its insert column lists by hand; drift tests check them against this DDL and the field table in name, order and type. A fingerprint field the collector did not send is NULL (numbers and booleans) or the empty string or array (text and lists).

### 10.11 Valkey keys and channels

- `nonce:{tenant}:{nonce}` is written by `internal/envelope` with `SET … NX` and the TTL `REPLAY_MAX_AGE + REPLAY_CLOCK_SKEW + 1s`. Valkey holds nothing else: the generated `valkey.conf` sets `requirepass`, `save ""`, `maxmemory 160mb` and `maxmemory-policy volatile-ttl`, and compose gives Valkey no volume. The status reads Valkey's `used_memory`, `maxmemory` and `evicted_keys` from its INFO.
- The pub/sub channel `rule_invalidation` (grammar `*` | `tenant:method`, section 9.3) carries the worker's message after an UPSERT or a cascade, and the server's after a manual-rule write, a flow action change, a flow delete and a tenant delete; `internal/rulesync` consumes it. A missed message is covered by the full reload every 60 seconds, which never waits on the subscription.
- The pub/sub channel `flows_changed` (`tenant:name` and `tenant:*`) carries the server's message after every flow write, preview request and tenant delete. The worker's orchestrator reconciles at once, and its reconcile every 10 seconds covers a missed message.
- The pub/sub channel `api_keys_changed` (a tenant id) carries a server's message after a key revoke, a tenant change and a tenant delete; every server's key cache (`middleware.KeyCache`) drops that tenant's keys. The server that made the write has dropped them already, and a missed message is covered by the cache's 30 s, after which a key is read from Postgres again.

### 10.12 RunMetrics and export

RunMetrics (`internal/core/runmetrics`, its keys pinned by `internal/core/runmetrics/testdata/run-metrics.v1.json`) is the JSON report of a run: written to `flow_specs.last_run_metrics` by every scheduled run that ends `ok`, `zero_rules` or `guard_tripped` (`error`, `timeout` and `invalid` keep the previous value), and inside `flow_previews.result`. A ratio is `null` at a zero denominator, never Inf or NaN, and a sampled load reports the sample's counts, not rescaled. Its members are explained in [Run status and metrics](flows-and-rules.md#run-status-and-metrics), the preview result in [Preview](flows-and-rules.md#preview), and both schemas in `docs/api/openapi.yaml`.

`signalgate-export/v1` (`GET /admin/v1/tenants/{tenant}/export`, `signalgate admin export`) is one tenant's settings, flows and live manual rules; each flow spec leaves out `tenant_id`, so a flow can be created under another tenant. It never holds API keys, the admin token, the keyring, the collector config, events or auto rules. Predicate values can be personal data (IP addresses, user agents), so treat an export like the database it came from.

### 10.13 Compatibility policy

- From v0.1.0, `/v1`, the `sgo1` envelope and `/admin/v1` change **additively only**: new optional request fields, new response keys, new error codes. Every flow-spec bound is final, since a stored flow that later fails validation is skipped as `invalid`.
- Clients ignore unknown response keys and pass an unknown action through with a warning; `is_block()` is false for it, so it does not block. The data plane ignores unknown request fields. A breaking change ships as `/v2` (or `sgo2`), and the server serves both versions for at least two minor releases.
- The clients, the collector and the default image tag of `compose.yml` carry the server's release version, and a release publishes them at it. `make set-version` (`scripts/set-version.sh`) writes the version into its seventeen declarations and the image tag, and `make release-check` holds them to the release tag. On upgrade, bump the clients and re-copy the script tag before the next minor. `info.version` of `docs/api/openapi.yaml` is the version of the `/v1` contract and is not in that set. No compatibility with any other product's API, clients or collector is promised or implied.

## 10a. Schema evolution and upgrades

- **Postgres** (`migrations/postgres`, embedded and applied by `internal/migrate` with golang-migrate): one baseline `000001`, then numbered files from `000002`, forward-only. `signalgate migrate` and `signalgate bootstrap init` (compose's `init` one-shot) apply migrations. `serve` and `worker` never apply one: they check the version and refuse to start when it is not this build's.
- **ClickHouse** (`migrations/clickhouse`): golang-migrate's ClickHouse driver runs **under the same Postgres advisory lock** as the Postgres migrations, because that driver only locks within one process (`internal/migrate/runner.go`). A second `migrate` or `init`, on this host or another, waits for it. `migrate` refuses a database that has tables but no `schema_migrations` table of its own, so a wrong `CH_DATABASE` fails instead of altering someone else's tables. Columns are append-only: a new field is added to `events` and `checks` in the same migration, and existing columns are never renamed, retyped or dropped.
- **`CH_MANAGE_SCHEMA=false`**: `migrate` and `init` apply Postgres only and never contact ClickHouse; no process changes the TTL, and `serve` and `worker` still check the version. You then create the database, run each statement of `000001_init.up.sql` in it, and record the version the way golang-migrate's ClickHouse driver does:

  ```sql
  CREATE TABLE schema_migrations (version Int64, dirty UInt8, sequence UInt64) ENGINE = MergeTree ORDER BY sequence;
  INSERT INTO schema_migrations (version, dirty, sequence) VALUES (1, 0, 1);
  ```

  `serve` and `worker` read the row with the highest `sequence` and require version 1, not dirty, with both tables present.
- **Retention, upgrades and backups** are operator tasks, in [Retention](self-hosting.md#retention), [Upgrades](self-hosting.md#upgrades) and [Volumes and backups](self-hosting.md#volumes-and-backups). Shrinking the retention needs `CH_RETENTION_ALLOW_SHRINK=true`, because it deletes data that longer flows read. Migrations are forward-only and an older binary refuses a newer schema, so rolling back means restoring the backups taken before the upgrade, or rolling forward to a fixed release.
- **Before the first release** the baseline files `000001` of both stores may still change in place. From v0.1.0 on, every schema change is a new migration. No test refuses an edit to a released migration file in v0.1.

## 11. Glossary

| Term | Meaning |
|---|---|
| tenant | a namespace for keys, flows, rules and events (`default` after bootstrap); not a security boundary in v0.1, since the one admin token covers every tenant |
| API key / admin token | `sgk_…`, held by your backend for the `/v1` calls of one tenant / `sga_…`, the cross-tenant superuser credential of `/admin/v1` |
| collector config, `collector_id` | `sgc1_…`, public: the newest key's id and public key and the tenant's `collector_id`, a public 16-byte id carried inside the envelope as `cid` |
| envelope | the `sgo1.…` string the collector produces, identified by its cleartext format tag `sgo1.`; friction, not proof |
| kid, keyring | the 8-byte key id, the first 8 bytes of SHA-256 over the public key's SPKI DER; the RSA private keys the server accepts, one `<kid hex>.pem` file each |
| AAD | additional authenticated data: `sgo1` plus the kid, bound into the GCM tag |
| cid | the `collector_id` inside the ciphertext, compared with the API key's tenant |
| nonce, replay guard | a random string in each envelope; the age, skew and nonce-reuse checks in `internal/envelope` |
| Event, field table, minable | one assembled request (the request fields plus the decoded fingerprint fields; `internal/model`); the canonical list of the 55 fingerprint fields with their types in `internal/core/fields`; minable fields may be used in `included_fields` |
| request fields | `ip`, `method`, `tenant_id` and `user_id`: predicate fields the server takes from the request, not rows of the field table |
| method, target_method | the protected action (for example `signup`) and the success that should follow it (for example `signup_verified`), which must be logged through `/v1/log` with a fresh envelope from the same browser |
| flow, strategy | a stored mining job for one method pair; its algorithm, `eclat` or `cube` |
| cohort, cohort conversion | events sharing the same values on a combination of fields (a fingerprint cluster); its target events ÷ method events within the window, not linked by user id |
| support, uplift | the number of events in a candidate cohort (it must reach `min_num_el_in_group`); `conversion_uplift`, the predicted conversion of the remaining traffic minus the base conversion |
| rule; auto rule, manual rule | predicates plus an action and a priority, scoped to one `tenant:method` partition; written by the worker for a flow (`source_flow`) and read-only over the API, or created by you through the rules API |
| predicate, `missing` | one field condition with operator `equal`, `in`, `prefix`, `mask`, `regex`, `gt`, `lt` or `missing`; `missing` matches a NULL, empty or empty-array value, on which every other operator fails |
| verdict, resolution | the check's `action`: `allow`, `dry_run_block` or `block`; the highest priority wins, the stricter action wins a tie, and no match means `allow` |
| `check_id` | the UUIDv7 the server assigns to each check; the key of explain |
| `envelope_error`, `invalid_envelope_action` | the code returned and stored for a missing or invalid envelope; the per-tenant verdict it gets, `dry_run_block` (default) or `block`, unless the rules on request fields give a stricter one |
| shadow mode, preview | rules with `dry_run_block`, whose verdicts are recorded while your app still allows; a one-pass run of a flow, optionally with spec overrides, that changes no live rule |
| guard | the blast-radius guard: a run whose base conversion is below the threshold, or whose rules would block more than `max_blocked_fraction` of `rows_total`, saves no rules and ends `guard_tripped` |
| RunMetrics | the per-run JSON of counts and predicted conversions (section 10.12) |
| retention | how long ClickHouse keeps rows: `CH_RETENTION_DAYS`, N to N+1 days |
| invalidation | a `rule_invalidation` message telling servers to reload everything (`*`) or one `tenant:method` partition |
| ops listener | the unpublished listener of `OPS_ADDR`: `/metrics` of both roles and the worker's `/healthz` |
| T0–T3 | the test tiers of section 7.7: unit, testcontainers integration, compose smoke and scenario benchmark; v0.1 has no T3 |
| tier | for flows, a recipe term only: light, medium or high, the three plain flows of `docs/recipes/light-medium-high.yaml`; the server has no tier concept, and the test tiers T0–T3 are unrelated |

## 12. Changelog pointer

Release notes live in [`CHANGELOG.md`](../CHANGELOG.md).
