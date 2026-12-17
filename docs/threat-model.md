# Threat model

This page says what SignalGate Open Source defends against, what it does
not, and which parts you must protect yourself. It describes this release
as built. The design behind it is in
[ARCHITECTURE.md section 7.3](ARCHITECTURE.md#73-security-and-threat-model),
and the deployment steps are in [self-hosting.md](self-hosting.md).

Report a vulnerability privately, as [SECURITY.md](../SECURITY.md) says.
That includes a way past detection that this page does not already
describe. A report that the collector or the envelope can be forged is
answered with a link to
[The collector is open](#the-collector-is-open-anyone-can-read-it-and-seal-envelopes)
and [The envelope is friction, not proof](#the-envelope-is-friction-not-proof):
that is a documented property.

## In short

- **The collector is open.** Anyone can read it, load its public config
  from your page and seal valid envelopes with `signalgate seal`.
- **The envelope is friction, not proof.** It hides device values from your
  logs and makes a captured envelope useless for a second call or another
  tenant. It does not prove that a real browser made it. Detection comes
  from the rules mined from your own traffic.
- **Replay and tenant binding.** An envelope opens once, within 5 minutes,
  and only for the tenant whose public `cid` it carries.
- **Keys.** No deployment key or token ships in the repository or the
  image. The RSA keys and the admin token are mode 0400 files on their own
  volumes; keep the keyring out of any checkout.
- **The admin token is a superuser.** One token covers every tenant. Its
  listener binds loopback unless you say otherwise.
- **The data plane says little.** A check answer never names a rule, and
  most envelope failures collapse into two generic codes.
- **Denial of service.** Each envelope that names a key of the keyring
  costs one RSA-2048 decryption. The server has no rate limit; put one in
  front of it.
- **Privacy and retention.** Events and checks hold user ids, IPs and device
  values for `CH_RETENTION_DAYS` to one day more (30 to 31 days by default).
  No component calls a third party unless you list STUN servers.
- **Subresource Integrity.** The script tag pins the collector's bytes, so a
  changed script does not run.
- **Other defences.** It works beside challenges, rate limits and
  hand-written rules, not instead of them
  ([Other defences](#other-defences)).
- **What it does not do.** No UI, no shared intelligence, no ID-linked
  conversion, no hosting, no challenges.

### Who is trusted

- **Your backend** holds the API key and calls `/v1/check` and `/v1/log`.
  The server takes `user_id`, `ip`, `method`, `timestamp` and `custom` as
  your backend sends them, once their form passes its checks. It reads `ip`
  from the body and never from a proxy header, so take the client's address
  from your own trusted proxy chain.
- **The operator** holds the admin token, the keyring and the volumes, and
  controls the hosts. Whoever has any of these controls the deployment.
- **Browsers and devices are not trusted.** The envelope, its device values
  and everything else a client sends are claims.
- **Your pages** run the collector. Someone who can change your page can
  change what it sends; that is outside what SignalGate can check.

## The collector is open: anyone can read it and seal envelopes

The browser collector (`collector/browser`) is open source, and the server
serves the built script at `/v1/collector/<X.Y.Z>.js` to any origin. Its
config, `sgc1_…`, is public by design: it holds a format version, the
deployment's newest RSA public key, that key's id (`kid`) and the tenant's
`collector_id` (`cid`). Every visitor of a page that runs the collector has
the config.

So anyone can produce a valid envelope with values of their choice:

- `signalgate seal --config sgc1_… --fp '{"screen_width":1920}'` seals one
  offline, with the public key only, as the collector would;
- `signalgate send` seals one and posts it to `/v1/check` or `/v1/log`;
- a headless browser runs the real collector.

The server opens such an envelope like any other. It checks the format,
the key, the tenant, the age, the nonce, and each field's type and range
against the field table. It cannot check that a value is true: a field is
what the client says it is. Treat the envelope as client input, like a
form field.

## The envelope is friction, not proof

What the envelope gives you:

- **Device values stay out of your systems.** The collector encrypts the
  fields with AES-256-GCM under a fresh key, wrapped with RSA-OAEP-SHA256
  for an RSA-2048 key of the server's keyring. Your backend, its logs and
  its traces handle an opaque `sgo1.…` string.
- **Tampering is detected.** The `sgo1` tag and the `kid` are bound to the
  ciphertext as GCM additional data, so a changed byte anywhere fails the
  open.
- **One deployment, one tenant, one use.** The `kid` names the key that
  opens it, the sealed `cid` must be the tenant's, and the nonce opens once
  within the age limit (next section).
- **Strict parsing.** The inner JSON must be `{cid, ts, nonce, fp}`, at most
  32 KiB after decompression. `fp` passes through the field table as an
  allowlist: unknown names, and names the server sets itself, are dropped
  and counted in `envelope_fields_dropped_total{reason}`, and a value of
  the wrong type or outside its column's range fails the envelope.

What it does not give you:

- proof that a real browser, a real device or a human made it;
- protection against a sender who chooses the values: they are sealed as
  sent;
- secrecy from scripts on your own page. The collector computes the values
  in the page, and by default keeps them in `sessionStorage` (key
  `sgoss:v1:fp`) for 30 minutes; `cache: false` turns that off.

**A missing or broken envelope is a policy decision.** It never errors: the
check gets the tenant's `invalid_envelope_action`. The default is
`dry_run_block`, so a caller who strips the envelope is allowed, unless
the winning rule on request fields blocks it. The rules whose every
predicate names a request field (`ip`, `method`, `tenant_id`, `user_id`)
still apply, since the server has those fields without the envelope. They
resolve by priority as usual, and the verdict is the stricter of their
action and the tenant's. So a manual block on an IP or a user cannot be
bypassed by leaving the envelope out, and an `allow` rule cannot lower the
tenant's action. A rule that also tests a fingerprint field is not
applied, because the event has none. Once every page that leads to a
protected step loads the collector, set it to `block`:

```sh
signalgate admin tenants set default --invalid-envelope-action block
```

Watch the share of checks without a valid envelope before and after:
`signalgate doctor` warns when a tenant's share is above 5% over at least
100 checks in the last hour, and the `envelope_errors` query of
[analytics.sql](analytics.sql) splits it by raw code.

`invalid_envelope_action` applies only to an envelope that is missing or
does not open. An envelope that opens is evaluated as usual, whatever
fingerprint it seals, the empty `{}` included. The server sets no minimum:
a forger would pass one by sealing a few constant values, and an empty
fingerprint is a legitimate output, for example of a collector run with
`detectors: []` or of `signalgate seal` without `--fp`.

### Why the mined rules still work

Detection does not rest on the envelope. The worker mines rules from the
events your backend logs with `/v1/log`. A cluster of events that share
field values becomes a rule when it holds at least `min_num_el_in_group`
events (50 by default) and too few of them reach your success event: its
conversion, target events divided by method events, is below
`conversion_threshold` (0.05 by default).

A forger controls the values but must still pick them. If a farm repeats a
few device setups (one GPU renderer, one platform, one timezone) and its
requests never reach the success step (an OTP nobody enters, a signup
nobody verifies), its cluster converts below the threshold and gets a rule.
To stay out of the rules, the traffic must spread over values that your real
users have, in groups that convert. The demo (`docker compose run --rm
demo`) shows a run on synthetic traffic.

Two more properties help:

- A check answer never names the rule or the field that matched, so a
  caller who probes learns allow or block and nothing else.
- Rules are mined from each deployment's own events. None ships with the
  code, and no deployment shares them.

### Poisoning the rules

The same mechanism can be turned against your users. A caller who sends
many requests through your protected step with copies of common real-user
values, and never converts, lowers the conversion of those values. The
numbers bound it: a cluster with 300 target events falls below the default
threshold of 0.05 only once it holds more than 6,000 method events in the
flow's `analysis_window` (96 hours by default). The safeguards:

- a new flow starts in shadow mode (`dry_run_block`) unless you set its
  action: its rules are evaluated and recorded but block nothing;
- `signalgate admin flows preview <name>` shows what a flow would mine and
  block before it does;
- the blast-radius guard stores no rule from a run whose rules would block
  more than `max_blocked_fraction` (0.2 by default) of the events it
  loaded, and refuses to take that flow live unless you force it;
- a manual allow rule can outrank any mined rule:
  `signalgate admin rules allow --like <rule_id>`;
- mined rules expire unless a later run mines them again. A run the guard
  stops on `max_blocked_fraction` alone stores none of its rules, but
  extends the flow's live rules it mined again, never past 24 hours after
  each was last saved (by a run the guard let through, or by a change of
  the flow's action). So a flood that trips the guard keeps a poisoned
  rule at most 24 hours past its last save. While the window's
  `base_conversion` stays at or above `conversion_threshold`, the flood
  does not make the rules the flow earned before it lapse within one
  `rule_lifespan`. A larger flood of events that do not convert pulls
  `base_conversion` below the threshold, trips both conditions and extends
  nothing, so those rules lapse within one `rule_lifespan`;
- a rate limit on your protected step bounds how many events one caller
  can add.

[flows-and-rules.md](flows-and-rules.md) describes each of these.

## Replay and tenant binding

A captured envelope opens once, for one tenant, for a short time.

- **Age.** After decryption, the inner `ts` must be at most `REPLAY_MAX_AGE`
  (5m) old and at most `REPLAY_CLOCK_SKEW` (30s) ahead of the server's
  clock. A zero or negative value of either setting is refused at start.
- **Nonce.** The server then claims the nonce in Valkey with `SET NX` on
  the key `nonce:{tenant}:{nonce}`. Its TTL is derived, not set:
  `REPLAY_MAX_AGE + REPLAY_CLOCK_SKEW + 1s`, 5m31s by default, so an
  envelope stamped at the edge of the allowed skew cannot open again before
  it is too old. `/v1/check` and `/v1/log` share one nonce space, so each
  call needs its own envelope.
- **What a replay gets.** A check with a reused, expired or future envelope
  gets `REQUEST_REJECTED` and the same verdict as a check without an
  envelope: the tenant's `invalid_envelope_action`, or a stricter one from
  the rules on request fields. A replay is therefore never better for a
  caller than leaving the envelope out. A log with one is answered 202,
  counted in `envelopes_rejected_total` and not stored, so a client's retry
  after a lost answer never stores an event twice.
- **The request's own `timestamp`** must be within 10 minutes of the
  server's clock on both calls, or the call gets 422
  `TIMESTAMP_OUT_OF_WINDOW`. It is never compared with the envelope's `ts`.

The replay guard fails open. If Valkey errors or a claim takes longer than
1 s while the server runs, the envelope is accepted, `replay_fail_open_total`
counts it and `/readyz` answers 200 `{"status":"degraded"}`. Outside
`SIGNALGATE_ENV=dev`, a Valkey that cannot be reached at start stops the
server. Valkey stores only these nonces (it also carries the rule-change
notices, which it does not store). The compose Valkey is capped at 160 MiB
(`maxmemory`, the nonces of about 3,500 requests a second) with the
`volatile-ttl` policy: under a higher request rate it evicts the nonces
closest to expiry, which shortens the replay window instead of failing
requests. The admin status counts those evictions (`valkey.evicted_keys`),
and `signalgate doctor` warns about them.

**Tenant binding uses a public id.** The `cid` sealed in an envelope is the
tenant's `collector_id`, 22 characters, printed in its collector config.
After decryption the server compares it with the tenant of the API key and
answers `ENVELOPE_TENANT_MISMATCH` on a difference. It needs no secret: it
stops an envelope made for tenant A's pages from counting for tenant B. It
does not authenticate anything, because anyone with A's config can seal for
A.

The replay guard stops reuse of a captured envelope. It does not slow down
a sender who seals a fresh envelope for every call.

## Keys and secrets

**Nothing secret ships.** The repository and the image hold no deployment
key, token or password. The one private key in the repository, under
`testdata/keys`, is public test data: the server's keyring refuses it, and
`.dockerignore` keeps `testdata/keys/` and a `keys/` directory at the root
out of the image build.

**What `bootstrap secrets` writes** (the `secrets` service of
`compose.yml`, which runs with no network):

| Volume | Files | Mode | Read-write in | Read-only in |
|---|---|---|---|---|
| `sg-keyring` | the RSA keyring, one `<kid>.pem` per key (PKCS#8, RSA-2048) | 0400, directory 0700, owner uid 65532 | `secrets`, `keys` | `server`, `init`, `doctor` (which lists file names and never opens a key) |
| `sg-app-secrets` | `admin_token`, and the `credentials.json` that `init` writes | 0400, directory 0700, owner uid 65532 | `secrets`, `init`, `cli` | `server`, `keys`, `doctor`, `demo` |
| `sg-db-secrets` | the Postgres, ClickHouse and Valkey passwords, `valkey.conf` | 0444, directory 0755, owner root | `secrets` | the three datastores, `init`, `server`, `worker` |

The database files are world-readable inside their volume because each
datastore reads them as its own user. The worker mounts no other secret
volume. Back up the five volumes together, and treat a backup like the
secrets it holds; `docker compose down -v` deletes them all. See
[self-hosting.md](self-hosting.md#volumes-and-backups).

**The keyring** is the directory `SIGNALGATE_RSA_KEYS_DIR`. Outside
`SIGNALGATE_ENV=dev` the server refuses to start without a key in it, and
any bad file stops the start. `signalgate keys rotate` writes a new key
with mode 0400 and never replaces a file. Keep the directory outside any
git checkout: a `keys/` directory at the repository root is ignored by git,
a copy elsewhere is not.

**On Windows** a mode such as 0400 sets only the read-only attribute, and a
file takes its folder's access list, which under `C:\ProgramData` lets
every local user read. So the Windows binary gives the directories it keeps
secrets in (the keyring, app and database directories, and the folder of
`credentials.json` when it creates that folder) an access list of its own
when Everyone, Users or Authenticated Users could read them: full control
for the account it runs as, SYSTEM and Administrators. Each secret file it
writes (the keys, the admin token, `credentials.json`, and the files of
`token new --out` and `admin export --out`) has that list from the moment
it is created when its folder would let such a group read it, so no other
account can open it while it is written. An access list without such a
reader is left as it is, so a read grant you give a service account stays.
An existing folder you name for `credentials.json` is left as it is too,
since it may hold other files. The binary does not check who owns a
directory, and the owner of a folder controls its access list. Any local
user can create a folder under `C:\ProgramData`, and inside a folder
created there for as long as it keeps the access list it inherits. So
create the install directory there yourself, as an administrator, before
the first run, and replace its inherited list with one for SYSTEM,
Administrators and the account that runs the binary
([Windows](self-hosting.md#windows)); if it exists already, check that its
owner, and the owner of each folder in it, is you, SYSTEM or
Administrators.

**API keys** are `sgk_` keys with a checksum. The server stores only their
SHA-256 hash and their first 12 characters. The raw key is shown once: in
the answer of `POST /admin/v1/tenants/{tenant}/api-keys`, or by
`bootstrap init`, which prints it only to a terminal or with
`--show-secrets` and writes it to `credentials.json`. The documented
example values have valid checksums and are refused wherever a credential
is checked.

What a leaked secret gives, and what to do:

| Secret | Gives | Do |
|---|---|---|
| an API key | calls to `/v1/check` and `/v1/log` for its tenant: verdicts to probe, events that feed the miners | `signalgate admin api-keys revoke <id>`; the server that handles the revoke refuses the key from the next call, every other server within 30 s at the latest (below) |
| a keyring private key | the device values of every envelope sealed for it that the holder has captured | `signalgate keys rotate`, reload the server (`SIGHUP`), copy the new collector config into your pages, then `signalgate keys retire <kid>` (with `--force` while the key still opens envelopes) and reload the server again |
| the admin token | everything (next section) | rotate it (next section) |
| `sg-db-secrets` | the datastores, if the holder can reach them | change each password in its datastore and in its file, by hand: `bootstrap secrets` never replaces an existing one |

**When a revoke takes effect.** Each server caches the API keys it looks
up, with their tenant, for 30 s. The server that handles a revoke, a tenant
change or a tenant delete drops that tenant's cached keys before it
answers, so its next call reads Postgres. It also publishes the tenant's id
on the Valkey channel `api_keys_changed`, and every other server drops the
same keys when the message arrives. Without Valkey, or when a message is
lost, another server reads the key again within 30 s, and every server
does after a change made directly in SQL. While a server cannot read
Postgres, it keeps accepting the keys it read in the last 5 minutes, a key
revoked meanwhile on another server included, and counts each such answer
in `api_key_lookups_total{result="stale"}`; any other key gets 500.

Sealing needs no secret at all, so a leaked private key adds no forging
power: anyone can seal already. `keys retire` never removes the newest
key. It first asks the running server and refuses a key that opened an
envelope in the last 7 days, a key the server still names in collector
configs, and any key when it cannot ask; `--force` removes the key without
asking. The server keeps a removed key until it reloads the directory (at
start or on `SIGHUP`). After that, pages that still seal for the retired
key get `ENVELOPE_KEY_UNKNOWN`.

## The admin token is a superuser on loopback

One `sga_` admin token covers the whole deployment. Whoever holds it can
read and change every tenant: create API keys, change flows and rules,
explain any stored check (its user id, its IP and the device values its
matched rules tested), export a tenant and delete it. In this release
tenants are namespaces, not security boundaries. Every admin route checks
that the caller covers the tenant in its path, or the whole deployment,
but the only caller is that superuser.

How it is protected:

- The server compares the token in constant time. At start it refuses a
  token with the wrong shape, a bad checksum or a documented example value.
  Outside dev mode it refuses to start without one; in dev mode it draws an
  ephemeral token and prints it to stderr.
- The admin listener, `SIGNALGATE_ADMIN_ADDR`, defaults to
  `127.0.0.1:8081`. The ops listener, `OPS_ADDR` (`/metrics`, and the
  worker's `/healthz`), defaults to `127.0.0.1:9090`. Both are refused at
  start on an address that is not loopback, unless
  `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`. With `SIGNALGATE_ENV=dev` they are
  always loopback.
- The data listener answers every `/admin/v1` path with 404, so opening
  the data port never opens the admin API.
- In compose, the `server` and `worker` containers set
  `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`, because a container must bind every
  interface for port publishing and for scraping from the compose network.
  The admin port is then published on the host's `127.0.0.1` only, and the
  ops port is never published.

Inside the compose network the ports are open: any container on the
`signalgate` network reaches `server:8081`, `server:9090`, `worker:9090` and
the datastores. The admin plane still needs the token and the datastores
their passwords, but `/metrics` needs nothing, and the worker's metrics
carry tenant ids and flow names. Join only your own trusted containers to
that network. Reach the admin plane from elsewhere through an SSH tunnel,
and never put port 8081 or 9090 behind a proxy.

Rotate the token with `docker compose run --rm secrets --rotate-admin-token`,
then `docker compose restart server`. See
[self-hosting.md](self-hosting.md#rotation).

## What the data plane tells a caller

Your backend may pass parts of a check answer on to a browser, so the data
plane answers as little as the integration needs.

- **No rule oracle.** `/v1/check` answers `check_id`, `action`,
  `processing_time_us` and, when the envelope failed, `envelope_error`. It
  never names the matched rules, their fields or the tenant. Explain and
  evaluate are admin routes.
- **Two generic envelope codes.** Four codes are answered as they are,
  because they state public facts and tell an integrator what to fix:
  `ENVELOPE_MISSING`, `ENVELOPE_FORMAT_UNSUPPORTED`, `ENVELOPE_KEY_UNKNOWN`
  and `ENVELOPE_TENANT_MISMATCH`. Every other envelope failure (size,
  base64url, the RSA unwrap, the GCM open, decompression, the inner JSON,
  a field type) is answered `INVALID_PAYLOAD`, and every replay failure
  (expired, future, reused) `REQUEST_REJECTED`. A prober cannot tell a
  failed key unwrap from a failed GCM check or bad inner JSON, or an old
  envelope from a reused one.
- **Raw codes stay inside.** The raw code goes to the access log
  (`envelope_error`, with its reason as `envelope_reason`) and to the
  stored check or event row, and its reason to
  `envelopes_rejected_total{reason}`.
- **One 401.** An unknown, revoked or expired key, and a key of a deleted
  tenant, all get the same `401 UNAUTHORIZED`. A value that is not a valid
  `sgk_` key at all (another prefix, a typo, an example value) is refused
  before any database lookup, with a message that says so. The body
  never tells whether a well-formed key exists. The API-key cache
  ([Keys and secrets](#keys-and-secrets)) can, to a caller that already
  has the key, and this is a trade-off the cache accepts: a key the server
  read in the last 30 s answers without a Postgres query, so sooner; while
  every slot for the lookups of keys that are not cached is taken, a
  revoked or expired key the server has cached still gets 401 where a key
  never issued gets 500; and so does one it read in the last 5 minutes
  while it cannot read Postgres. It tells nothing about a key the caller
  does not have.
- **The access log** writes every refusal and 1 in 100 successes, with the
  route, the status, the tenant and the codes. It never writes the
  `Authorization` header, a body, a device value, a user id or an IP.
- **Other public routes.** The data port also serves `/healthz`, `/readyz`
  and the collector script. Which versioned script URL answers tells a
  visitor the server's release.

The admin plane does not sanitise its errors: its callers hold the admin
token.

## Denial of service: one RSA decryption per envelope

Opening an envelope is the server's one asymmetric operation, and it sets
the cost of a check. The repository's benchmarks (`make bench`) measured
it on one core of the benchmark host of
[ARCHITECTURE.md section 7.1](ARCHITECTURE.md#71-performance), an 8-core
arm64 Mac (darwin/arm64, Go 1.26.1):

- an envelope open, nearly all of it the RSA-2048 private-key operation:
  about 1.5 ms;
- a whole `/v1/check` through the handler: about 1.6 ms;
- about 2,800 checks a second on all 8 cores.

These figures leave out the API-key lookup (from the server's key cache, or
one Postgres query), the Valkey nonce claim and the network.

The cheap refusals come first, in this order:

1. the API key's format and checksum, offline (401, no database lookup);
2. the key's hash, from the key cache or one Postgres lookup. A well-formed
   key the server does not know costs one Postgres query on every call
   (the checksum is public, so anyone can make such keys): the cache keeps
   no "no such key" answer. Those queries run at most about half the
   Postgres pool at a time, and the cached keys in use need no slot;
3. the body: at most 64 KiB (413), sent as `application/json` (415), the
   data-plane schema (400) and the request timestamp (422);
4. the envelope's `sgo1.` tag, a string of at most 48 KiB, unpadded
   base64url, a decoded blob of at least 292 bytes, and a `kid` that is in
   the keyring.

Only then does RSA run. The inner JSON is decompressed into at most 32 KiB,
so a compressed bomb costs no more than that. The `kid` is public, so a
caller can make every envelope reach the RSA step. But every such call
carries your API key: browsers cannot call `/v1/check` or `/v1/log`,
because they hold no key and those routes send no CORS headers. Each RSA
operation is one your backend chose to forward.

**The server has no rate limit.** Put one in two places:

- in your application, before it calls `/v1/check`: per IP, per account,
  per phone number, whatever your protected step is about;
- in a reverse proxy in front of the data port. It serves the collector
  script to browsers and `/v1/check` and `/v1/log` only to your backends'
  addresses, caps bodies at 64 KiB, rate-limits, and never exposes port
  8081 or 9090. [self-hosting.md](self-hosting.md#expose-it-through-a-tls-proxy)
  has an nginx example that rate-limits with `limit_req`; with another
  proxy, set its own rate limit or use your load balancer's.

The server speaks plain HTTP. Put TLS in front of it wherever its traffic
leaves the host or your private network.

Other limits that bound a flood:

- the HTTP servers' timeouts: 5 s to read the headers, 10 s to read a
  request, 10 s to write an answer, 60 s for an idle connection;
- the event sink's two queues (`SINK_BUFFER`, 10,000 rows each): a full
  queue drops the row and counts it in `events_dropped_total{reason}`, and
  never delays a verdict. A flood can therefore push real events out of
  the miners' input;
- the API-key lookup: at most 1 s, then it fails closed (500). The
  lookups of keys that are not cached, unknown keys included, run at most
  about half the Postgres pool at a time, one per key at a time; a call
  over that waits for a slot within its 1 s, then gets 500 (counted in
  `api_key_lookups_total{result="busy"}`). The refresh of a cached key
  takes no slot, so such a flood does not starve the keys the server has
  cached. A key it has not cached yet, after a restart or after its
  tenant's keys were dropped, needs a slot like any other;
- the nonce claim: at most 1 s, then it fails open (see
  [Replay and tenant binding](#replay-and-tenant-binding));
- the compose memory limits, by default: the server 512 MB, the worker
  1.5 GB, ClickHouse 2 GB, Postgres 256 MB and Valkey 256 MB.

**The clients fail open.** Every client answers `allow`,
marked as failed open, when a check times out (3 s by default), cannot
connect, gets a 5xx or gets a malformed answer. So an overloaded or
unreachable server lets requests through instead of blocking your users.
If you prefer to fail closed on a step, turn it off (`WithFailOpen(false)`
in Go, `failOpen: false` in Node and PHP, `fail_open=False` in Python,
`.failOpen(false)` in Java, `FailOpen = false` in .NET) and handle
the error. The server itself fails closed when it cannot look up the API
key: Postgres fails, or has not answered the lookup within 1 s, and the
server has not read the key in the last 5 minutes. It answers 500, never a
verdict, and a client with fail-open on then answers `allow`. A key the
server read in the last 5 minutes keeps getting verdicts from its cache
while Postgres is down or stalled
([Keys and secrets](#keys-and-secrets)), so an outage of Postgres does not
switch protection off for those keys. While Postgres stalls, a call
that waits for it gets its answer about 1 s in, inside the clients' 3 s
timeout. See [integration.md](integration.md#errors-and-fail-open).

## Privacy and retention

**No outbound calls.** The server and the worker connect only to their
datastores. There is no telemetry, install ping, version check or beacon.
The clients call only the base URL you give them, through a proxy only as
each client's proxy rule allows (in its README, which
[the clients table](integration.md#the-clients) links). The collector makes no network call of its own: its WebRTC
detector contacts STUN servers only if you list them in `stunServers`,
which is empty by default.

**What the collector reads.** Its 13 detectors are `canvas`, `gpu`,
`timezone`, `fonts`, `user_agent`, `user_agent_high_entropy`, `audio`,
`webrtc`, `navigator`, `screen`, `connection`, `battery` and `storage`. The
canvas, fonts and audio hashes are cut to 16 hex characters. The
`detectors` option of `createCollector` runs only the ones you list. The
field table, `GET /admin/v1/schema/fields`, lists every device field the
server keeps.

**What is stored where:**

| Store | Contents | Personal data | Kept |
|---|---|---|---|
| ClickHouse `events` and `checks` | `user_id`, the canonical `ip`, `method`, `timestamp`, `custom` (at most 16 keys and 1 KiB, as JSON text), the device fields, `envelope_error`; checks add `verdict`, `rules`, `processing_time_us` and `check_id` | user ids, IPs, device values, whatever you put in `custom` | `CH_RETENTION_DAYS` to one day more (30 to 31 days by default) |
| Postgres `rules` and `flow_previews` | rule predicates and candidate rules, with the values they match | the values can be IPs or device values | rules until deleted, and a deleted rule stays as a soft-deleted row; a flow's latest preview until the flow is deleted |
| Postgres `tenants`, `api_keys`, `flow_specs`, `key_usage` | names, `collector_id`, key hashes and prefixes, flow specs and run results, when each RSA key was last used | no | until deleted; a deleted tenant stays as a row, so its id is never reused |
| Valkey | `nonce:{tenant}:{nonce}` keys | no | 5m31s by default; the compose Valkey never writes them to disk |
| the secret volumes | the admin token, the bootstrap API key, the RSA keys, the passwords | secrets | until you rotate or remove them |
| `signalgate admin export` files | a tenant's settings, flows and manual rules with their values | yes, the rule values | wherever you keep them; treat them like a database backup |
| the end user's browser | the collector's last fields, in `sessionStorage` under `sgoss:v1:fp` (unless `cache: false`) | device values | 30 minutes by default, never past the browser session |

The miners never select `user_id`. Its only role in mining is as the hash
key when a load is sampled above `MAX_DATASET_ROWS`. You may send a
pseudonymous id.

**Retention.** ClickHouse partitions both tables by UTC day, and its TTL
drops a whole day once its last row expires, so a row lives
`CH_RETENTION_DAYS` to `CH_RETENTION_DAYS + 1` days. `signalgate migrate`,
and `bootstrap init` (the compose `init` step), set the TTL to the
variable, unless `CH_MANAGE_SCHEMA=false`; `0` leaves the tables' TTL as it
is. Lowering the value deletes the older rows, so it is refused unless
`CH_RETENTION_ALLOW_SHRINK=true` for that run. A flow's `analysis_window`
may not be longer than the retention. See
[self-hosting.md](self-hosting.md#retention).

**Deleting data.** This release has no purge. A deleted tenant keeps its
row, with its keys revoked, its flows removed and its rules soft-deleted.
To erase one user's rows from ClickHouse before they expire, delete them
yourself, with `--param_tenant` and `--param_user_id` as for the queries of
[analytics.sql](analytics.sql):

```sql
DELETE FROM events WHERE tenant_id = {tenant:String} AND user_id = {user_id:String};
DELETE FROM checks WHERE tenant_id = {tenant:String} AND user_id = {user_id:String};
```

ClickHouse hides the rows at once and removes them from disk in a later
merge. Rules are different: a rule whose predicate holds a person's IP
stays in Postgres after it is removed. `signalgate admin rules rm`
soft-deletes a manual rule, and a mined rule is soft-deleted after it
expires or when its flow is paused or deleted; in both cases the row
stays, and removing it takes SQL against Postgres.

## Subresource Integrity for the script tag

`signalgate admin collector-config` (or `GET
/admin/v1/tenants/{tenant}/collector-config`) gives a ready tag for the
versioned collector on `SIGNALGATE_PUBLIC_URL`:

```html
<script src="https://sg.example.com/v1/collector/0.1.0.js" integrity="sha384-…" crossorigin="anonymous"></script>
```

The browser runs the script only when its bytes match the `sha384` hash. A
server, proxy or cache that serves other bytes at that URL cannot run them
on your pages. Your page then has no collector to call, its requests carry
no envelope, and their checks get `ENVELOPE_MISSING` and the tenant's
`invalid_envelope_action` (or a stricter one from a rule on request
fields): a visible failure, not a silent one.

- The versioned URL is served to any origin, with
  `Access-Control-Allow-Origin: *` (which `crossorigin="anonymous"` needs),
  `Cache-Control: public, max-age=31536000, immutable` and
  `X-Content-Type-Options: nosniff`.
- The build embeds no time or path, so the same sources give the same hash.
- A binary serves its own build at its own version's URL and at the URL of
  every earlier patch or pre-release of its minor, plus the previous
  minor's last build when its release carries one. After an upgrade that
  changed the collector, the bytes at your old URL change and the browser
  refuses them: copy the new tag into your pages.
- `/v1/collector.js` is the unversioned development URL, served with
  `no-cache`. A binary built without a release version (`make build`
  names it `dev`) has no versioned URL of its own, and the collector config
  then comes with a warning instead of a tag.
- The script needs no inline script, `eval` or network permission: the
  real-browser test (`make test-collector-browser`) runs it under a page
  policy of `default-src 'none'; script-src 'self'`. With the tag above,
  add the script's origin to `script-src`.
- If you bundle the collector from npm instead, your lockfile and your
  build pin it; there is no tag to check.

SRI covers the script, not your page: whoever can change your page can
change the tag, the config or the collector call.

## Other defences

SignalGate Open Source works beside the other defences against SMS
pumping, fake signups and trial farms, not instead of them. How it
compares, for these attacks:

| Approach | Strong at | Weak at, for these attacks | SignalGate Open Source |
|---|---|---|---|
| Challenges and CAPTCHAs | proving that someone solved one puzzle | every real user pays the friction, and farms solve them | shows the user nothing; it returns a verdict, so your app can show a challenge only on `block` |
| Rate limits and WAF rules | floods from one IP, key or path | pumping spread over many IPs and numbers stays under each limit | groups requests by device signals and conversion, not by IP; it has no rate limit, so keep one in your proxy |
| Hosted device-intelligence APIs | a score built from many sites' traffic | your users' traffic leaves your infrastructure, and the model is not yours to read | runs on your hosts and learns only from your traffic; `signalgate admin explain` shows the rules behind a verdict and the event's values for the fields they test |
| Hand-written rules | exact, readable blocks | written after the attack, maintained by hand | mined every 2 minutes (light flow) from conversion, shadow first, beside your manual rules |

## What it does not do

These are limits of the design, not bugs to report:

- **No web UI.** You manage it with the `signalgate admin` CLI, curl and the [OpenAPI document](api/openapi.yaml); for numbers, use [analytics.sql](analytics.sql) and `/metrics`.
- **No cross-tenant intelligence.** A deployment learns only from its own
  traffic, and each tenant's rules come from that tenant's events.
- **No ID-linked conversion.** Conversion is counted per cohort of device
  values. A success event your backend logs without an envelope (a payment
  webhook, a delivery receipt) lands in the cohort of missing values and is
  not tied back to a browser.
- **No managed hosting.** You run the server, the worker and their
  datastores, and you keep them patched.
- **No challenges.** It returns a verdict. Your application decides what to
  do with `block`, including whether to show a challenge of its own.
