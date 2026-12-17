# Self-hosting SignalGate Open Source

This guide is for the people who run SignalGate Open Source: on one host
with Docker Compose, behind a TLS proxy, or as plain binaries next to your
own databases. It covers the services and their start order, ports,
settings, volumes and backups, upgrades, key and token rotation, retention,
sizing, metrics and logs, and `signalgate doctor`.

The other guides: [integration.md](integration.md) (calling the server from
your backend and the browser), [flows-and-rules.md](flows-and-rules.md)
(mining and manual rules), [troubleshooting.md](troubleshooting.md) (errors
and their fixes) and [threat-model.md](threat-model.md). Every setting is
listed in section 8 of [ARCHITECTURE.md](ARCHITECTURE.md#8-configuration-reference),
the one configuration reference.

## What runs

[`compose.yml`](../compose.yml) runs the whole stack on one host. Every
SignalGate service runs the same image with a different subcommand.

| Service | Runs | Starts after | Notes |
|---|---|---|---|
| `secrets` | `signalgate bootstrap secrets`, as root, with no network | first | one-shot: writes every missing secret, keeps every existing one |
| `postgres` | `postgres:16-alpine` | `secrets` | tenants, API key hashes, flows, rules; limit 256 MiB |
| `valkey` | `valkey/valkey:8.1-alpine` | `secrets` | stores only replay nonces (no persistence, no volume) and carries the rule and flow change messages; `maxmemory` 160 MiB, limit 256 MiB |
| `clickhouse` | `clickhouse/clickhouse-server:25.8` (`CH_IMAGE`) | `secrets` | events and checks; low-resource config; limit 2 GiB |
| `init` | `signalgate bootstrap init` | postgres and clickhouse healthy | one-shot: migrations, and on a new database the tenant `default`, its API key and `credentials.json` |
| `server` | `signalgate serve` | `init` completed, valkey healthy | the data plane, the admin plane and metrics; limit 512 MiB |
| `worker` | `signalgate worker` | server healthy | mines rules from logged events; limit 1,536 MiB |
| `cli` | `signalgate admin` | on demand | profile `tools` |
| `keys` | `signalgate keys` | on demand | profile `tools` |
| `doctor` | `signalgate doctor` | on demand | profile `tools` |
| `demo` | `signalgate demo` | on demand | profile `demo` |

`secrets` and `init` run on every `docker compose up`. On an existing
deployment they change nothing, unless a new release brings a migration or
you changed the retention. The server and the worker always run in
separate containers, so a worker that hits its memory limit cannot take
verdicts down. `server`, `worker`, `postgres`, `valkey` and `clickhouse`
restart `unless-stopped`; the two one-shots never restart. The on-demand
services sit in profiles, so `up` never starts them, and
`docker compose run --rm <service> …` starts one without a profile flag.

Compose needs Docker Compose 2.23 or later. Every long-running service has a
healthcheck, so `docker compose up -d --wait` returns once every service is
healthy and both one-shots have finished. On an arm64 host
(an Apple M1 Pro with Docker Desktop) with the images already pulled, the
first `up` (empty volumes) took 8.4 s and a later one 7.1 s, and
`docker compose run --rm demo` then took 5.6 s, container start included
(the demo's own clock read 4.9 s); the first image pull adds to that.

```sh
docker compose up -d --wait                    # start; the first run creates everything
docker compose logs init                       # the next steps init printed
docker compose run --rm cli credentials show   # the API key, the URLs and the collector config
docker compose run --rm demo                   # a throwaway tenant: a bot farm blocked, a human allowed
docker compose run --rm doctor                 # 12 checks of the running stack, with a fix for each problem
```

The demo's ids and times differ on every run. `--keep` keeps its tenant,
and with `--assert` a wrong verdict ends the run with exit status 1
instead of a warning.

### The first run

On every `up`, `secrets` writes whichever secret is missing into the three
secret volumes: the Postgres, ClickHouse and Valkey passwords (32 random
bytes each, base64url), a `valkey.conf` that requires the Valkey password,
the `sga_` admin token, and the first RSA key when the keyring holds none.
It keeps every file that exists; only `--rotate-admin-token` replaces one.
No password has a built-in default.

`init` then applies the migrations. When the database has no tenant at all
(a deleted one counts), it creates the tenant `default` with one API key
named `bootstrap` in one transaction, and writes `credentials.json`
(`base_url`, `admin_url`, `tenant_id`, `api_key`, `collector_config`). It
prints the next steps, and prints the API key only on a terminal or with
`--show-secrets`; `docker compose run --rm cli credentials show` prints it
otherwise. On a database that has a tenant, `init` writes nothing and says
it is already initialised. Two inits at once are serialised by a Postgres
advisory lock.

`SIGNALGATE_INIT_API_KEY` (a key from `signalgate token new --api-key`,
else a fresh one) applies to a new database only. `compose.yml` does not
pass it; set it for `init` in a `compose.override.yml`
([below](#settings-env-and-overrides)).

## Ports

Only the server publishes ports.

| Listener | In the container | Published on the host | Serves |
|---|---|---|---|
| data | `:8080` | `${SG_BIND:-127.0.0.1}:${SG_PORT:-8080}` | `/v1/check`, `/v1/log`, the collector script, `/healthz`, `/readyz` |
| admin | `:8081` | `127.0.0.1:${SG_ADMIN_PORT:-8081}`, whatever `SG_BIND` says | `/admin/v1/…`, the superuser API |
| ops | `:9090` (server and worker) | never | `/metrics`; the worker's `/healthz` |

The binary refuses an admin or ops address that is not loopback unless
`SIGNALGATE_ADMIN_ALLOW_REMOTE=true`. Compose sets that flag in the
`server` and `worker` containers, because a container must bind every
interface for port publishing and for scraping from the network, and then
publishes the admin port on the host's loopback only. The data listener
answers every `/admin/v1` path with 404, so opening the data port never
opens the admin API. The image exposes 8080 only, so `docker run -P` cannot
publish the other two.

To reach the admin plane from another machine, use an SSH tunnel to the
host's loopback port, for example
`ssh -N -L 8081:127.0.0.1:8081 you@your-host`. Never put the admin port or
the ops port behind a proxy.

## Settings: `.env` and overrides

The settings of `compose.yml` are listed with their defaults in
[`.env.example`](../.env.example), and with what each one sets in section
8.4 of [ARCHITECTURE.md](ARCHITECTURE.md#84-compose-settings). Copy
`.env.example` to `.env` next to `compose.yml` and uncomment what you
change. None of them is a secret, and no secret belongs in `.env`.

`.env` only fills in the variables `compose.yml` names. A server or worker
setting that `compose.yml` does not pass (`LOG_LEVEL`, `MAX_DATASET_ROWS`
and the rest of section 8 of ARCHITECTURE.md) goes into a
`compose.override.yml` next to `compose.yml`, which `docker compose` reads
on its own:

```yaml
services:
  server:
    environment:
      LOG_LEVEL: debug
  worker:
    environment:
      LOG_FORMAT: text
```

Compose reads `compose.override.yml` only when you give no `-f` flag.

Compose always passes the database and Valkey passwords and the admin token
as files from the secret volumes (`DB_PASSWORD_FILE`, `CH_PASSWORD_FILE`,
`REDIS_PASSWORD_FILE`, `SIGNALGATE_ADMIN_TOKEN_FILE`). Never also set the
inline variable: setting a variable and its `_FILE` form together stops the
process at start. Every setting is checked at start: a malformed value (a
duration without its unit, a misspelt boolean, a port outside 1 to 65535)
stops the role with the variable named, and only an unset or empty variable
takes its default.

## Volumes and backups

| Volume | Holds | Written by | Mounted read-only by |
|---|---|---|---|
| `sg-db-secrets` | `pg_password`, `ch_password`, `valkey_password`, `valkey.conf` (files 0444, root) | `secrets` | `postgres`, `valkey`, `clickhouse`, `init`, `server`, `worker` |
| `sg-app-secrets` | `admin_token` and `credentials.json` (files 0400, uid 65532). [Running the commands](flows-and-rules.md#running-the-commands) shows how to copy the token to the host. | `secrets` (the token), `init` (`credentials.json`), `cli` (`credentials forget`) | `server`, `keys`, `doctor`, `demo` |
| `sg-keyring` | the RSA keyring, one `<kid>.pem` per key (files 0400, uid 65532) | `secrets` (the first key), `keys` | `init`, `server`, `doctor` |
| `sg-pg-data` | the Postgres data directory | `postgres` | |
| `sg-ch-data` | the ClickHouse data directory | `clickhouse` | |

The project is named `signalgate`, so Docker names the volumes
`signalgate_sg-db-secrets`, `signalgate_sg-app-secrets`,
`signalgate_sg-keyring`, `signalgate_sg-pg-data` and
`signalgate_sg-ch-data`. `docker compose down` keeps them;
`docker compose down -v` deletes all five.

Back up the five volumes together. They depend on each other: the Postgres
data was created with the password in `sg-db-secrets`, the keys in
`sg-keyring` are the ones every deployed collector config names, and
`sg-app-secrets` holds the admin token. Losing the keyring breaks every
collector config already deployed. ClickHouse holds the event history the
worker mines; without it, mining starts again from new traffic.

One way, with the stack stopped and a throwaway container that has `tar`
(here `alpine:3.21`, the image the smoke test uses):

```sh
docker compose stop
mkdir -p backup
for v in sg-db-secrets sg-app-secrets sg-keyring sg-pg-data sg-ch-data; do
  docker run --rm -v "signalgate_$v:/from:ro" -v "$PWD/backup:/to" alpine:3.21 \
    sh -c "umask 077 && tar -C /from -czf /to/$v.tar.gz ."
done
docker compose up -d --wait
```

`backup/` holds every secret of the deployment; the repository's ignore
files keep it out of git and out of `make image`.

To restore on a host with no `signalgate_*` volumes, put `backup/` in the
current directory (it holds every secret, as above), let compose create
empty volumes, unpack into them as root (so the owners and modes come back),
then start:

```sh
docker compose create
for v in sg-db-secrets sg-app-secrets sg-keyring sg-pg-data sg-ch-data; do
  docker run --rm -v "signalgate_$v:/to" -v "$PWD/backup:/from:ro" alpine:3.21 \
    tar -C /to -xzpf "/from/$v.tar.gz"
done
docker compose up -d --wait
```

Keep the files' modification times when you copy a keyring (`tar` keeps
them): the newest key is the file with the latest modification time. Treat a
backup like the database itself. It holds the database passwords, the admin
token, the private keys and the bootstrap API key. Postgres holds the rules
with the device values they match, and ClickHouse every logged event with
its IP address and user id.

## Images

One image runs every SignalGate service. It is distroless: the static
`signalgate` binary with the browser collector embedded, a CA bundle and
time zone data, user and group 65532, and no shell, so
`docker compose exec server sh` does not work; use the on-demand services
instead. The image keeps its licence files, `LICENSE`, `NOTICE` and
`THIRD_PARTY_NOTICES` (the licences of the software it includes; the
release archives ship it too), in `/usr/share/doc/signalgate/`:

```sh
docker compose cp server:/usr/share/doc/signalgate/THIRD_PARTY_NOTICES .
```

`THIRD_PARTY_NOTICES` is generated at build time and is not in the
repository. From a checkout, `make notices` writes it to
`bin/THIRD_PARTY_NOTICES`.

### The release image

`compose.yml` runs `ghcr.io/signalgate/signalgate:0.1.0` (linux/amd64 and
linux/arm64) and has no `build:` step. Each release image is tagged
`X.Y.Z`; a final release also moves `X.Y` and `latest`, and a pre-release
such as `0.2.0-rc.1` gets its own tag only. Until v0.1.0 is published, that
image does not exist yet: build one from a checkout as below and set
`SG_IMAGE`.

The release workflow signs each release image keyless with cosign and
attaches an SBOM and build provenance. To check the signature before you
run a release:

```sh
cosign verify ghcr.io/signalgate/signalgate:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/SignalGate/signalgate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### `make image` and `SG_IMAGE`

From a checkout, `make image` builds `signalgate-local:0.1.0-dev` for this
host's platform. It needs Docker, with BuildKit (the Dockerfile uses its
cache mounts), and `make` only: the collector and the static binary are
built inside Docker, and the build fails unless the binary embeds the
collector (`signalgate version --require-collector`). Nothing is pushed.
`IMAGE` and `IMAGE_VERSION` change the tag and the version the binary
reports.

Besides the images `compose.yml` pulls, `make image` downloads its build
images from Docker Hub and `gcr.io`, the collector's packages from the npm
registry and the Go modules from the Go module proxy.

```sh
make image
SG_IMAGE=signalgate-local:0.1.0-dev docker compose up -d --wait
```

Or put `SG_IMAGE=signalgate-local:0.1.0-dev` in `.env`. The version
`0.1.0-dev` is a pre-release of 0.1.0, which keeps the collector's
versioned script URL working; a binary that reports `dev` has no versioned
URL. To build for another platform, run
`docker buildx build --platform linux/amd64 --build-arg VERSION=0.1.0-dev -t <tag> .`
with a tag of your own. `make smoke` runs only an image of the host's own
platform.

To see which version an image runs:

```sh
docker compose run --rm --entrypoint /usr/local/bin/signalgate cli version --require-collector
```

## From a checkout

**Before the first release** the README's download, the image and the
packages do not exist yet. Clone the repository with
`git clone https://github.com/SignalGate/signalgate.git && cd signalgate`;
in the checkout, `make image` builds `signalgate-local:0.1.0-dev` (it
needs only Docker, with BuildKit, which its Dockerfile uses). Put
`SG_IMAGE=signalgate-local:0.1.0-dev` in a `.env` file next to
`compose.yml` and run [the README's](../README.md#quickstart) two
`docker compose` commands. Install the clients and the collector from the checkout: `pip install ./clients/python`;
for `clients/node` and `collector/browser`, run `npm ci && npm run build`
in the directory, then `npm install --install-links <checkout>/<directory>` in your app. A
Go app adds `require github.com/SignalGate/signalgate/clients/go v0.0.0`
and a `replace` of that module with `<checkout>/clients/go`, as
[`examples/go/go.mod`](../examples/go/go.mod) does. A Java app runs
`mvn -B -s maven-settings.xml install` in `clients/java` and depends on
`ai.signalgate:signalgate-oss:0.0.0`. A PHP app names
`<checkout>/clients/php` as a Composer `path` repository and requires
`signalgate/signalgate-oss` at `@dev` (a checkout's version is `dev-main`,
which the default `minimum-stability` refuses;
[clients/php](../clients/php/README.md) has the snippet). A .NET app adds a `ProjectReference` to
`<checkout>/clients/dotnet/src/SignalGate.Oss/SignalGate.Oss.csproj`.
This section goes away with the first release.

## Connect your app's containers

Every service but `secrets` joins one network, named `signalgate`. A
containerised app joins it as an external network and calls
`http://server:8080`. Start the
SignalGate stack first: the network exists once it is up. In your app's own
`compose.yml`:

```yaml
services:
  app:
    image: example/app:1.0
    environment:
      SIGNALGATE_OSS_URL: http://server:8080
    networks:
      - default
      - signalgate

networks:
  signalgate:
    external: true
```

Pass the API key (`SIGNALGATE_OSS_API_KEY` in the examples) the way your
app passes its other secrets. On Linux, a port published on the host's
127.0.0.1 is not reachable from other containers through
`host.docker.internal`, so use the network. A process on the docker host
itself calls `http://localhost:8080` (or your `SG_PORT`).

Every container on the network can also reach `server:8081` and both ops
ports directly. The admin plane still needs the admin token, but `/metrics`
needs nothing. Join only containers you trust.

## Expose it through a TLS proxy

Browsers and backends need different things from the data plane:

- Browsers load only the collector script, `/v1/collector/<X.Y.Z>.js`.
  They never call `/v1/check` or `/v1/log`, because they hold no API key.
- Your backends call `/v1/check` and `/v1/log`. Let them call the server on
  the internal network (`http://server:8080`). If they must come through
  the proxy, allow only their addresses.
- The admin port and the ops port are never proxied.

So the public proxy serves `/v1/collector/` to everyone, `/v1/check` and
`/v1/log` to your backends' addresses only, and nothing else. It also caps
request bodies at 64 KiB (the server's own limit) and rate-limits. The
server has no rate limit of its own, and every request with a valid API key
and an envelope for a known key costs one RSA decryption, so a rate limit
in front of `/v1/check` and `/v1/log` bounds the CPU a misbehaving caller
can spend.

The server reads the end user's IP from the request body that your backend
sends, never from proxy headers, so the proxy needs no `X-Forwarded-For`
setup. Keep `SG_BIND=127.0.0.1`: a proxy on the `signalgate` network reaches
the server directly.

### nginx

The rules above for nginx, with `sg.example.com` as your name,
`198.51.100.0/24` as your backends' addresses and the certificate obtained
elsewhere. A file under `/etc/nginx/conf.d/` is read inside the `http`
block, where `limit_req_zone` belongs. The rates are examples: set the
backends' rate above their real peak.

```nginx
limit_req_zone $binary_remote_addr zone=sg_collector:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=sg_backends:10m rate=500r/s;

server {
    listen 443 ssl;
    server_name sg.example.com;
    ssl_certificate     /etc/nginx/certs/sg.example.com.crt;
    ssl_certificate_key /etc/nginx/certs/sg.example.com.key;

    client_max_body_size 64k;

    # The collector script, for browsers.
    location /v1/collector/ {
        limit_req zone=sg_collector burst=20 nodelay;
        proxy_pass http://server:8080;
    }

    # The two calls, from your backends only.
    location ~ ^/v1/(check|log)$ {
        allow 198.51.100.0/24;
        deny all;
        limit_req zone=sg_backends burst=1000 nodelay;
        proxy_pass http://server:8080;
    }

    # Nothing else.
    location / {
        return 404;
    }
}
```

`server:8080` resolves only on the `signalgate` network. A proxy that runs
on the host instead uses `127.0.0.1:8080` (or your `SG_PORT`).

This example shows the rules; this project's tests check what it exposes
(only the collector path and the two calls, never the admin or ops port),
not that your nginx version accepts it, so check it with `nginx -t` before
you rely on it. The example checks the address the proxy sees. Make sure
the proxy sees your backends' own addresses: behind a load balancer, or
where port publishing rewrites the source address, it sees another one.

The example exposes only the versioned collector path, the one the script
tag uses. The unversioned `/v1/collector.js` is for development.

### The collector needs HTTPS or localhost

The collector seals its envelope with WebCrypto, which browsers offer only
to secure contexts: `https:` pages, and `http://localhost` for development.
On any other page `collect()` rejects with `CRYPTO_UNAVAILABLE`. Your app
then has no envelope to send, and every check carries `envelope_error`
`ENVELOPE_MISSING` and gets the tenant's `invalid_envelope_action` (or a
stricter one from a rule on request fields).

An `https:` page also loads scripts from `https:` URLs only. So once a proxy
is in front, set `SIGNALGATE_PUBLIC_URL` to its HTTPS URL in `.env`, then
apply it:

```sh
# .env
SIGNALGATE_PUBLIC_URL=https://sg.example.com
```

```sh
docker compose up -d --wait
docker compose run --rm cli collector-config    # the sgc1_ config and the new script tag
```

The server refuses to start when `SIGNALGATE_PUBLIC_URL` is not an absolute
`http` or `https` URL without user info, query or fragment.

### `credentials.json` keeps its first URL

`init` writes `credentials.json` once, for a new database, with the
`SIGNALGATE_PUBLIC_URL`, `SIGNALGATE_PUBLIC_ADMIN_URL` and collector config
of that moment. It does not rewrite it while that database exists. After
you change the public URL or rotate the keyring, `credentials show` still
prints the old values, while `docker compose run --rm cli collector-config`
follows the running server: its URL and its newest key. Copy script tags and collector configs from
`collector-config`. `docker compose run --rm cli credentials forget` deletes
the file, and `init` does not write it again.

## Upgrades

Releases are lockstep: the image, the binaries, the collector and the six
clients carry one version.

1. Read [`CHANGELOG.md`](../CHANGELOG.md) of the new release.
2. Stop the stack and back up the five volumes into `backup/`
   ([above](#volumes-and-backups)), which holds every secret of the
   deployment.
3. Use the `compose.yml` attached to the new release, or set `SG_IMAGE` to
   the new tag. Keep your `.env`.
4. `docker compose up -d --wait`. Compose pulls the new image, `init`
   applies the new migrations, then the server and the worker start on the
   new schema.
5. Upgrade the clients in your backends to the same version.
6. Copy the collector's script tag again if it changed (below).

Migrations are forward-only, and the server and the worker refuse to start
on a schema version other than their own build's. Rolling back means
restoring the backups you took before the upgrade, or moving forward to a
fixed release.

With the plain binaries, stop `serve` and `worker`, run the new
`signalgate migrate`, then start the new `serve` and `worker`. `migrate`
takes a Postgres advisory lock, so several hosts may run it at once.

**The script tag.** The tag pins the collector script with a `sha384`
Subresource Integrity hash, and a browser refuses a script whose bytes
changed. At `/v1/collector/<X.Y.Z>.js`, a server answers with its own build
for its own version and for every earlier patch or pre-release of its minor
version, and with the previous minor's last patch build for that patch's
version. So:

- after an upgrade within a minor version, a tag copied earlier still loads
  if the collector did not change. If it changed, the hash no longer
  matches: copy the tag again from `docker compose run --rm cli collector-config`;
- before you upgrade to a new minor version, make sure your pages carry the
  tag of the current minor's latest patch, then copy the tag again after
  the upgrade.

Apps that bundle `@signalgate/oss-browser` from npm load no script tag;
upgrade the package with the server.

**Release binaries.** From v0.1.0 each release carries
`signalgate_X.Y.Z_<os>_<arch>.tar.gz` (a `.zip` for Windows) for linux,
darwin and windows on amd64 and arm64, each with `LICENSE`, `NOTICE` and
`THIRD_PARTY_NOTICES`, and `signalgate_X.Y.Z_checksums.txt` with their
SHA-256 sums:

```sh
sha256sum --ignore-missing -c signalgate_0.1.0_checksums.txt
```

## Rotation

### The RSA keyring

The keyring is a directory with one `<kid>.pem` file per key (RSA-2048,
PKCS#8), where the kid is the first 8 bytes of the SHA-256 of the public
key, in hex. Every key opens envelopes. The newest key (the latest
modification time) is the one new collector configs name. The server loads
the directory at start, where any bad file stops it, and again on `SIGHUP`,
where a failed reload keeps the keys already loaded. It refuses the test
key under `testdata/keys`. On Windows, which has no `SIGHUP`, the binary
loads a changed keyring only when `serve` restarts ([Windows](#windows)).

1. Add a key. It becomes the newest; the older keys keep opening envelopes.

   ```sh
   docker compose run --rm keys rotate
   docker compose kill -s HUP server
   ```

2. Copy the new collector config into your apps from
   `docker compose run --rm cli collector-config`, and rebuild the apps that
   bundle the collector: they hold the config from build time.
3. Watch the old key's use until pages stop sealing for it:
   `docker compose run --rm cli keys` shows each key's last use (kept in
   Postgres across restarts) and its use since boot.
4. Retire the old key, then reload again:

   ```sh
   docker compose run --rm keys retire <kid>
   docker compose kill -s HUP server
   ```

`keys retire` never removes the newest key. It first asks the running
server and refuses a key that opened an envelope in the last 7 days on any
server process, a key the server still names in collector configs (it was
not reloaded since the rotate), and any key when it cannot ask. `--force`
removes the key without asking. Once the server has reloaded, a check from
a page that still seals for a retired key carries `envelope_error`
`ENVELOPE_KEY_UNKNOWN` and gets the tenant's `invalid_envelope_action` (or
a stricter one from a rule on request fields).
`docker compose run --rm keys list` prints each key file with its kid, time
and status. Until the server gets its `SIGHUP`, `signalgate doctor` warns
that the keyring directory and the server's keys differ.

### The admin token

```sh
docker compose run --rm secrets --rotate-admin-token
docker compose restart server
```

The server reads the token at start, so the old token works until the
restart and gets 401 after it. The on-demand services read the token from
the volume, so they need no change; update any copy you keep elsewhere.

### API keys

API keys belong to a tenant. To replace one, create a new key, deploy it to
your backends, then revoke the old one:

```sh
docker compose run --rm cli api-keys create --name backend-2   # the raw sgk_ key, shown once
docker compose run --rm cli api-keys list
docker compose run --rm cli api-keys revoke <id>
```

These act on the tenant `default`; `--tenant ID` names another.
`api-keys create` also takes `--expires-at`; a key gets 401 from that time
on. A revoked key gets 401 on its next call to the server that handled
the revoke. Each server caches a key it looked up for 30 s: another server
refuses the revoked key when the revoke's `api_keys_changed` message
reaches it through Valkey, within 30 s at the latest, and a change made
directly in SQL reaches every server within 30 s. While a server cannot
read Postgres, it keeps accepting the keys it read in the last 5 minutes,
a key revoked meanwhile on another server included.

## Retention

ClickHouse's `events` and `checks` tables are partitioned by UTC day and
expire whole days after `CH_RETENTION_DAYS` (default 30), so a row lives N
to N+1 days. `init` (or `signalgate migrate`) sets the tables' TTL to the
setting; the server and the worker never change it. `0` leaves the TTL as
it is. One value reaches `init`, the server and the worker. A flow's
`analysis_window` may not be longer than the retention (90 days when it is
`0`).

**Longer.** Raising the retention is safe. Set it in `.env` and apply it:

```sh
# .env
CH_RETENTION_DAYS=60
```

```sh
docker compose up -d --wait
```

**Shorter.** Lowering it deletes the rows older than the new retention, so
`init` refuses it unless `CH_RETENTION_ALLOW_SHRINK=true` for that run.
Without the flag, `init` fails and the server does not start. First
shorten every flow whose `analysis_window` is longer than the new
retention: a stored flow that no longer fits is skipped as `invalid` and
loses its mined rules, as on a pause. Then set the new value in `.env` and
run once with the flag:

```sh
CH_RETENTION_ALLOW_SHRINK=true docker compose up -d --wait
```

Do not leave the flag in `.env`.

The change is not immediate for data already stored. ClickHouse applies a
new TTL to a part when it next merges it, so for a while older parts can
still expire at the old retention: a longer setting does not keep them
longer, and a shorter one does not drop them sooner, until their next
merge.

## Sizing

The compose memory limits add up to 4,608 MiB (4.5 GiB): ClickHouse 2 GiB,
the worker 1,536 MiB, the server 512 MiB, Postgres 256 MiB and Valkey
256 MiB. These are limits, not measured use. Compose sets no CPU limit.

**Go memory limits.** Keep each `GOMEMLIMIT` at about 80% of its
container's limit (`SG_SERVER_GOMEMLIMIT`, `SG_WORKER_GOMEMLIMIT`).

**The worker.** At most `MAX_CONCURRENT_MINES` (2) mining runs and
previews execute at once. An ECLAT run loads its window into memory, at
most `MAX_DATASET_ROWS` rows. A window over the cap is sampled by user,
with a hash of the user id choosing the users. Unless you set
`MAX_DATASET_ROWS`, the cap is
`GOMEMLIMIT / (MAX_CONCURRENT_MINES × 936 bytes)`. The compose worker
(`GOMEMLIMIT` 1200 MiB, 2 mines) gets 672,164 rows. Without `GOMEMLIMIT`
the worker assumes 1 GiB and warns. It logs the cap it uses at start, and
exports it as `worker_dataset_row_cap`. The derived cap is sized for 20
fields, the most an ECLAT flow may list; for a flow with fields whose values
are nearly unique per row, set `MAX_DATASET_ROWS` lower by hand (it applies
to every run). CUBE runs inside ClickHouse and holds no rows in the worker.

`CH_QUERY_MAX_MEMORY` (bytes) sets a memory limit on every worker query.
The worker's ClickHouse pool holds 4 connections, or `MAX_CONCURRENT_MINES`
when that is more, and its read timeout is 120 s.

**The server.** Opening the envelope, one RSA-2048 decryption, is nearly all
of a check's CPU time. Measured with the benchmarks `make bench` runs, on
an Apple M1 Pro with Go 1.26.1: about 1.6 ms of server time per
`/v1/check` on one core, and about 2,800 checks a second on its 8 cores.
The rule engine took at most 7 µs for 10,000 mined rules, and 0.3 ms for
10,000 manual-style rules that include prefix and regex predicates, which
it checks rule by rule. These figures leave out the Valkey nonce claim, the
Postgres key lookup and the network. Every check answer carries the server
time it took (`processing_time_us`), also exported as
`check_latency_seconds`.

**The event sink.** The server writes checks and events to ClickHouse in
batches, off the request path. Each table's queue holds `SINK_BUFFER`
(10,000) rows, and its flusher a batch of up to 10,000 more while it
inserts; a burst larger than both drops rows and counts them in
`events_dropped_total{reason="buffer_full"}`.

**ClickHouse.** The compose config caps ClickHouse at 75% of its container's
memory, keeps its caches small and turns off its system log tables. Its
disk grows with your event volume times `CH_RETENTION_DAYS`.

**Valkey.** It holds one nonce per envelope for 5m31s (`REPLAY_MAX_AGE` plus
`REPLAY_CLOCK_SKEW` plus 1 s). The generated `valkey.conf` sets
`maxmemory 160mb` with `maxmemory-policy volatile-ttl`, and compose gives
the container 256 MiB, room for the process itself. A nonce takes about 110
bytes (110 measured by filling the compose Valkey to 80% of `maxmemory`,
about 1.2 million nonces; 108 to 112 in the bench run `bench-fix-1` at
1,000 requests a second), so 160 MiB holds the nonces of about 3,500
requests a second, above the server's 2,800 checks a second. When it is
full, Valkey evicts nonces early or refuses them and the replay guard
fails open, as its `maxmemory-policy` decides: `volatile-ttl` evicts the
nonces closest to expiry. Those envelopes lose their replay protection a
little early, and new nonce claims keep working. The status's `valkey`
member counts the evictions since Valkey started (`evicted_keys`): doctor
warns with `readiness.valkey_evicting`, and notes
`readiness.valkey_near_full` when Valkey holds more than 80% of its
`maxmemory`. For more, raise `maxmemory` in `valkey.conf` and the
container's `mem_limit` together.

**One worker.** The worker has no leader election: run exactly one per
deployment.

### Measured capacity

These figures come from runs of a load bench kept outside this repository,
against the compose stack with its default limits (ClickHouse 2 GiB) on one
Apple M1 Pro with 16 GiB of memory. The stack ran in Docker Desktop's Linux
VM (8 CPUs, 7.75 GiB) and the bench on the same Mac: a round trip, from the
bench's request to its answer, crossed Docker's port forwarding but no real
network. They are one host's figures, not a promise for yours.

**Rate.** The 300,000-user run `bench-fix-1` sent 468,461 logs (7.8 minutes)
and then 300,000 checks (5 minutes) at 1,000 requests a second, a rate the
bench chose, not a ceiling. The three flows of one protected step first ran
between the two batches. During the checks only the light flow, which mines
with CUBE inside ClickHouse, ran again on its 2-minute schedule, twice,
about 6 s each; the two ECLAT flows ran during neither batch. Every request
was answered and every row stored: no transport error, no dropped row, no
ClickHouse memory-limit error, no container restart. A check took 2.0 ms of
server time at p50, 2.7 ms at p95 and 5.8 ms at p99, the key lookup and the
nonce claim included, and 3.2, 5.6 and 12.5 ms round trip; a log took 3.2,
5.4 and 8.3 ms round trip. The server used at most 2.5 of the 8 CPUs, and
the worker up to 7.7 of them while the ECLAT flows mined. In the 10,000-user
run `bench-fix-pilot-1`, the rate of checks rose in 30-second stages, each
with every check answered and nothing dropped, up to 1,600 a second, the
highest stage, at 14.1 ms round trip p95.

**ClickHouse.** ClickHouse refuses a query, an insert or a merge that would
take its memory past `max_server_memory_usage`, 1,536 MiB in compose (75% of
2 GiB). In `bench-fix-1` its resident memory (`MemoryResident` in
`system.asynchronous_metrics`) peaked at 1,153 MiB while it took 1,000 rows
a second, 1,223 MiB while the flows mined, 1,339 MiB while backends on the
six clients and on plain HTTP, one after another, each took a rate probe of
up to 400 sessions a second and then 10,000 sessions, and 1,441 MiB (94% of
the cap) during the bench's own queries over the 300,000 stored checks.
`docker stats` shows more, up to 1,790 MiB, because it counts the page
cache. Stored rows took 80 to 88 bytes an event and 143 to 159 bytes a check
on disk, 76 to 84 and 136 to 152 MiB per million rows; yours depend on the
fields your events carry. At 1,000 rows a second, merges rewrote each row
4.3 to 4.8 times, and the parts a merge replaced stay on disk for 8 minutes
(ClickHouse's `old_parts_lifetime`, 480 s): at the end of the logs the
volume held 270 MiB for 40 MiB of stored events, and at the end of the run
407 MiB for 1.4 million rows, both by `du`.

**Valkey.** At 1,000 requests a second in `bench-fix-1` its peak was 43.2
MiB of the 160 MiB `maxmemory` (27%). At the end of the logs it held 388,320
nonces in 40.8 MiB, about 108 bytes each above the empty Valkey, and about
17% more nonces than 331 s of requests, because Valkey frees expired nonces
a little late. Scaled from that run's 43.2 MiB peak, doctor's
`readiness.valkey_near_full` (80% of `maxmemory`) comes at about 3,000
requests a second, and `maxmemory` fills at about 3,700, a little above the
3,500 that the compose sizing states. A separate fill test of the compose
Valkey reached 80% at about 1.2 million nonces of 110 bytes.

**The PHP client.** It opens a connection for each check, so one host's
local ports bound the checks a second it makes to one server address: about
470 with Linux's defaults, as [its README](../clients/php/README.md) works
out. On the bench host (macOS: 16,384 local ports, 30 s in `TIME_WAIT`), a
PHP 8.5 backend was clean at 100 sessions a second (each a check, a log when
the check allowed it and another when the user verified), and its checks
failed open at 200, once the bench's connections to the backend and the
checks' own had used up the ports.

**For more.** The server's CPU sets the ceiling of checks a second:
`make bench` gives about 2,800 on the Apple M1 Pro's 8 cores for the server
alone, and the bench went no higher than 1,600. Compose sets no CPU limit,
so a mining run shares the host's cores with the server: give the host more
cores. Above about 3,000 requests a second, where doctor starts to note
Valkey near full, raise Valkey's `maxmemory` and its `mem_limit` together.
For long CUBE windows, heavy queries of your own or more rows a second,
raise `SG_CH_MEM_LIMIT` (ClickHouse's cap stays 75% of it); doctor's
`sink.clickhouse_memory` finding says when ClickHouse refused a merge, an
insert or a query at a memory limit. Size ClickHouse's disk for a day's rows
at the bytes a row above, times `CH_RETENTION_DAYS` plus one (see
[Retention](#retention)), plus the parts merges replaced in the last 8
minutes. For a PHP backend above its ports' ceiling, see the PHP client's
README.

## When a datastore is down

| Condition | What happens | Where you see it |
|---|---|---|
| Postgres down | a key the server read in the last 5 minutes keeps getting verdicts from its key cache (once the key's 30 s are up, each such answer is counted as `stale`, and each failed refresh is logged at `WARN`); any other key's lookup fails: `/v1/check` and `/v1/log` answer 500, and `/readyz` 503. A client's check fails open on a 5xx by default | `api_key_lookups_total{result="stale"}` and `{result="error"}`, 5xx rate, `/readyz` |
| Postgres stalls (accepts queries, does not answer) | an API-key lookup gives up after 1 s: a key read in the last 5 minutes then gets its verdict from the cache, any other key 500, both about 1 s in, inside the clients' 3 s timeout (a key read in the last 30 s answers at once); a rule reload gives up after 30 s, the server keeps the rules it has, and the next reload runs; a new connection gives up after 5 s for each address `DB_HOST` resolves to | `api_key_lookups_total{result}`, 5xx rate, `rulesync_reloads_total{outcome="error"}`, `/readyz` |
| Valkey down while running | the replay check fails open; rule changes arrive at the next periodic reload (every 60 s), flow changes at the worker's next poll (every 10 s), and key changes made on another server within 30 s | `replay_fail_open_total`, `/readyz` 200 `degraded` |
| A datastore down at start | the server and the worker refuse to start. Valkey is optional with `SIGNALGATE_ENV=dev`, and the server needs no ClickHouse with `EVENT_SINK=none` | the log, the container exits |
| ClickHouse down or slow | verdicts go on; rows are retried, then dropped and counted; mining runs end `error` or `timeout`; explain answers 500 | `events_dropped_total{reason}`, `sink_queue_depth` |
| Worker down | verdicts go on with the loaded rules; no new rules; mined rules stop matching at their expiry | the worker's `/healthz` |

A restarted Valkey has no nonces, so an envelope sealed in the 5m31s
before the restart can be replayed once.

## External datastores

`compose.yml` runs its own Postgres, ClickHouse and Valkey and has no
switch for others. To use yours (a managed service, a shared cluster), run
the server and the worker from the image or as plain binaries with these
variables. The tested versions are Postgres 16, ClickHouse 25.8 and Valkey
8.1.

| Store | Variables (binary default) |
|---|---|
| Postgres | `DB_HOST` (`localhost`), `DB_PORT` (`5432`), `DB_NAME` (`signalgate`), `DB_USER` (`signalgate`), `DB_PASSWORD` or `DB_PASSWORD_FILE` (no default), `DB_SSL_MODE` (`disable`) |
| ClickHouse | `CH_HOST` (`localhost`), `CH_PORT` (`9000`, the native protocol), `CH_DATABASE` (`signalgate`), `CH_USER` (`default`), `CH_PASSWORD` or `CH_PASSWORD_FILE`, `CH_TLS` (`false`) |
| Valkey | `REDIS_HOST` (`localhost`), `REDIS_PORT` (`6379`), `REDIS_PASSWORD` or `REDIS_PASSWORD_FILE`, `REDIS_TLS` (`false`) |

**TLS.**

- `DB_SSL_MODE` takes libpq's six modes (`disable`, `allow`, `prefer`,
  `require`, `verify-ca`, `verify-full`). Use `verify-full` for a database
  across a network.
- `CH_TLS=true` dials ClickHouse with TLS (1.2 or later) and the host name
  as SNI; set `CH_PORT` to the server's TLS port, usually 9440.
- `REDIS_TLS=true` dials Valkey with TLS 1.2 or later. The client uses
  database 0 and a password only, with no ACL user name.

Certificates are checked against the system CA bundle (the image carries
one). SignalGate has no setting of its own for a private CA. On Linux, Go
reads another bundle from `SSL_CERT_FILE` or `SSL_CERT_DIR` when set, for
every connection. For Postgres, the driver (pgx) also reads libpq's
`PGSSLROOTCERT`, and the other `PG*` variables, for any setting the
connection string the server builds leaves out. That string sets
`sslmode` (from `DB_SSL_MODE`) and `connect_timeout=5`, so
`PGCONNECT_TIMEOUT` has no effect. As in libpq, the 5 s apply to each
address `DB_HOST` resolves to, TLS and authentication included. With
`DB_HOST=localhost`, which usually resolves to `::1` and `127.0.0.1`, a
new connection to a stalled Postgres fails after 10 s. The name lookup is
not part of the 5 s.

**Rights.** `signalgate migrate` creates the tables, so its Postgres user
needs to create objects in the database; one user that owns the database is
the simplest setup. The ClickHouse user needs to create tables in
`CH_DATABASE`, insert into and read them, change their TTL, and read
`system.tables`, `system.databases` and `system.errors`. It also creates
the database unless it exists (an empty one is adopted). `migrate` refuses
a ClickHouse database that has tables but no `schema_migrations` table of
its own, so a wrong `CH_DATABASE` is never altered.

**Applying the ClickHouse schema yourself.** With `CH_MANAGE_SCHEMA=false`,
`migrate` (and `init`) apply the Postgres migrations only and never contact
ClickHouse, and no process changes the TTL. The server and the worker still
refuse to start unless ClickHouse's `schema_migrations` records the
build's schema version. To apply it by hand, create the database, run each
statement of
[`migrations/clickhouse/000001_init.up.sql`](../migrations/clickhouse/000001_init.up.sql)
in it, and record the version as `migrate` would:

```sql
CREATE DATABASE IF NOT EXISTS signalgate;   -- or your CH_DATABASE
-- run each statement of 000001_init.up.sql in that database, then:
CREATE TABLE signalgate.schema_migrations
(
    version  Int64,
    dirty    UInt8,
    sequence UInt64
) ENGINE = MergeTree ORDER BY sequence;
INSERT INTO signalgate.schema_migrations (version, dirty, sequence) VALUES (1, 0, 1);
```

The server and the worker read the row with the highest `sequence`. The
file sets a 30-day TTL on both tables. Keep `CH_RETENTION_DAYS` equal to the
TTL the tables have: the server warns at start when the two differ, and
`signalgate doctor` reports flows whose window is longer than the TTL.

**Without ClickHouse.** `EVENT_SINK=none` runs the server with verdicts
only: nothing is stored or mined, and explain answers 500. The worker always
needs ClickHouse.

## Plain binaries

### Build or download

From a checkout, with Go 1.26 or later, and Node 20 or later with npm for
the collector:

```sh
make collector                     # builds the browser collector the binary embeds
make build VERSION=0.1.0-dev       # bin/signalgate
bin/signalgate version --require-collector
```

Without `make collector` the binary builds and runs, but serves no
collector script (503 `COLLECTOR_NOT_BUILT`). `VERSION` must be a release
or pre-release version, such as `0.1.0` or `0.1.0-dev`, for the collector's
versioned URL; the default, `dev`, has none. From v0.1.0 the release
archives carry ready binaries ([Upgrades](#upgrades)).

A file in `collector/browser/dist/` or `collector/browser/previous/` whose
name `go:embed` refuses, such as the `Icon\r` file Finder writes for a
custom folder icon, breaks the build until it is removed.

### Run

Start Postgres, ClickHouse and Valkey first. Then, with the variables of
[External datastores](#external-datastores) set:

```sh
export SIGNALGATE_RSA_KEYS_DIR=/var/lib/signalgate/keyring   # outside any git checkout
export SIGNALGATE_ADMIN_TOKEN_FILE=/var/lib/signalgate/app/admin_token
export SIGNALGATE_CREDENTIALS_FILE=/var/lib/signalgate/app/credentials.json
export SIGNALGATE_PUBLIC_URL=https://sg.example.com

signalgate keys rotate             # the first key (creates the directory, 0700; the key file is 0400)
mkdir -p -m 700 /var/lib/signalgate/app
signalgate token new --admin --out "$SIGNALGATE_ADMIN_TOKEN_FILE"
signalgate bootstrap init          # migrations, then tenant default, its API key and credentials.json

# Then each role in its own process, under your process supervisor, with
# GOMEMLIMIT at about 80% of the memory you let that process use:
OPS_ADDR=127.0.0.1:9091 GOMEMLIMIT=400MiB signalgate serve   # for 512 MiB
GOMEMLIMIT=1200MiB signalgate worker                         # for 1,536 MiB
```

`GOMEMLIMIT` is the Go runtime's soft memory limit. The values above are
compose's, for its 512 MiB server and 1,536 MiB worker; scale them to the
memory you give each process, for example its `MemoryMax=` under systemd.
[Sizing](#sizing) starts from the compose values and gives the worker's
arithmetic: the worker derives its row cap from `GOMEMLIMIT`. Without it
the worker assumes 1 GiB and warns at start, and `signalgate doctor` warns
with `worker.no_memory_limit`.

`signalgate migrate` alone applies the migrations without creating a
tenant. Instead of `keys rotate` and `token new`,
`signalgate bootstrap secrets --db-dir DIR --app-dir DIR --keyring-dir DIR`
can write the admin token and the first key, plus generated database and
Valkey passwords for you to configure in your datastores. Run by a user
other than root, it leaves the files to that user.

Outside `SIGNALGATE_ENV=dev`, `serve` refuses to start without an admin
token or a key in the keyring, and both roles refuse to start when Valkey
cannot be reached or refuses its password. Neither role applies
migrations: both refuse a schema that `migrate` has not brought to their
build's version. Each stops cleanly on SIGINT or SIGTERM.

**The ops port clash.** `serve` and `worker` both default `OPS_ADDR` to
`127.0.0.1:9090`. On one host, the second one to start exits with "address
already in use". Give the server another address (for example
`OPS_ADDR=127.0.0.1:9091` in the server's environment) and keep the worker on
the default, which is where `signalgate doctor` and
`signalgate healthcheck worker` look for it.

**Data and admin listeners.** `SIGNALGATE_ADDR` defaults to `:8080`, every
interface. `SIGNALGATE_ADMIN_ADDR` defaults to `127.0.0.1:8081`, and a
non-loopback admin or ops address needs `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`.

**A laptop.** `SIGNALGATE_ENV=dev` is for trying the binaries:

- the data listener defaults to `127.0.0.1:8080`, and the data, admin and
  ops listeners refuse any address that is not loopback, even with
  `SIGNALGATE_ADMIN_ALLOW_REMOTE=true`;
- an unset or empty keyring gets an ephemeral in-memory key (envelopes
  sealed for it stop opening when the process exits);
- an unset admin token gets an ephemeral one, printed once to stderr;
- the roles start without Valkey.

It skips no security check: a token you set must still be valid, and a
documented example value is refused.

For a process supervisor, `signalgate healthcheck` exits 0 while the
server's `/readyz` answers 200, and `signalgate healthcheck worker` while
the worker's ops `/healthz` does.

### Windows

The release's Windows archive holds `signalgate.exe`. On Windows it runs
the command-line tools (`admin`, `doctor`, `token`, `seal`, `send`, `keys`,
`bootstrap`), a laptop's `SIGNALGATE_ENV=dev`, and `serve` and `worker` as
console processes or under a service wrapper, with two limits: `serve`
loads a changed keyring only when it restarts, and only Ctrl+C or
Ctrl+Break makes a role drain. For production, run the compose stack in
Docker on Linux, or in Docker in WSL2 on Windows.

Keep the keyring and the app files in a folder such as
`C:\ProgramData\signalgate`. Any local user can create a folder under
`C:\ProgramData`, and inside a folder created there for as long as it
keeps the access list it inherits. So create that folder yourself, as an
administrator, before the first run, and replace its inherited list with
one for SYSTEM, Administrators and `<account>`, the account that will run
the steps below ([threat model](threat-model.md#keys-and-secrets)):

```powershell
New-Item -ItemType Directory C:\ProgramData\signalgate
icacls C:\ProgramData\signalgate /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '<account>:(OI)(CI)F'
```

`*S-1-5-18` is SYSTEM and `*S-1-5-32-544` is Administrators, named by their
SIDs so that the line works in any language. If the folder exists already,
check first that its owner, and the owner of each folder in it, is you,
SYSTEM or Administrators (`Get-Acl <dir>` shows it). Then, as `<account>`,
run the steps of [Run](#run) in PowerShell:

```powershell
$env:SIGNALGATE_RSA_KEYS_DIR = 'C:\ProgramData\signalgate\keyring'
$env:SIGNALGATE_ADMIN_TOKEN_FILE = 'C:\ProgramData\signalgate\app\admin_token'
$env:SIGNALGATE_CREDENTIALS_FILE = 'C:\ProgramData\signalgate\app\credentials.json'
$env:SIGNALGATE_PUBLIC_URL = 'https://sg.example.com'

signalgate keys rotate         # the first key; creates the keyring directory
New-Item -ItemType Directory C:\ProgramData\signalgate\app
signalgate token new --admin --out $env:SIGNALGATE_ADMIN_TOKEN_FILE
signalgate bootstrap init      # as on Linux

# Then each role in a console of its own, or under a service wrapper:
$env:OPS_ADDR = '127.0.0.1:9091'; $env:GOMEMLIMIT = '400MiB'; signalgate serve
$env:GOMEMLIMIT = '1200MiB'; signalgate worker
```

A variable set with `$env:` holds only in the console that set it. Set the
variables of these steps, and those of
[External datastores](#external-datastores), in each role's console as
well, or give them to the service wrapper as the role's environment.

- **Access.** The keyring and app directories, and the files written in
  them, inherit the folder's list. The binary changes the access list of a
  secret directory or file only when Everyone, Users or Authenticated
  Users could read it, so here it leaves them as they are. `serve` reads
  the files when it runs as `<account>` or as LocalSystem. For another
  account, such as a service account, grant it read on both directories:
  `icacls <dir> /grant "<service account>:(OI)(CI)RX"`. The files in them
  inherit the grant, and it survives new keys and re-runs of
  `bootstrap secrets`.
- **Secret files.** Never write one with `>` in Windows PowerShell 5.1: it
  writes UTF-16, which every `_FILE` setting refuses with that cause.
  `token new --out` writes a token the same way in every shell. Write a
  password file of your own with `Set-Content -Encoding ascii`, in the app
  directory, so that it inherits the directory's access list.
- **After a key change.** Windows has no `SIGHUP`: after `keys rotate` or
  `keys retire`, restart `serve` to load the keyring. Until then
  `signalgate doctor` warns with `keyring.not_reloaded`.
- **Stopping.** Go delivers Ctrl+C and Ctrl+Break to a role as `SIGINT`,
  so either one in its console, or a service wrapper that stops it with
  Ctrl+C, makes it drain as on Linux. A forced stop, such as
  `taskkill /F`, ends it where it is, like a crash: the server loses the
  rows still queued for ClickHouse.
- **`localhost`.** From Windows to a server that listens on `127.0.0.1`
  alone (as with `SIGNALGATE_ENV=dev`), or to the compose stack in WSL,
  give your clients `http://127.0.0.1:8080`, not the
  `http://localhost:8080` that `credentials.json` records by default.
  `localhost` gives `::1` first, which costs about 300 ms per connection in
  the Python, PHP and .NET clients, and about 2 s in a tool that does not
  race the address families.
- **Inline JSON.** Windows PowerShell 5.1 drops the inner double quotes of
  an argument it passes to a program, such as the JSON of
  `signalgate seal --fp '{"screen_width":1920}'`. Use PowerShell 7.3 or
  later, escape each inner quote as `\"`, or give `seal` the JSON in a
  file with `--fp-file`.

## Health, metrics and logs

### Health and status

- `GET /healthz` on the data port answers 200 while the server serves HTTP.
- `GET /readyz` answers 503 `{"status":"not_ready"}` until Postgres answers
  at the expected schema version and the first full rule load has
  succeeded, then 200 `{"status":"ok"}`, or 200 `{"status":"degraded"}`
  while Valkey does not answer or the replay check fails open. The fail-open
  state ends at the first nonce claim, or the first Valkey ping of a
  `/readyz` or status call, that Valkey answers. Postgres is checked on
  every call. Compose's healthcheck probes `/readyz`, and treats `degraded`
  as healthy.
- The worker's ops `/healthz` answers 200 while its last reconcile pass
  ended less than 30 s ago, else 503 with a reason.
- `docker compose run --rm cli status` prints `/admin/v1/status`: the
  version, the server's clock and replay settings, the dependency checks,
  the schema versions and the ClickHouse TTL, Valkey's used memory, its
  `maxmemory` and the keys it evicted since it started, the sink's queue
  and drops and how many times ClickHouse hit a memory limit since it
  started, the rules the server has loaded, each tenant's invalid-envelope
  share over the last hour, and the collector's requests.

### Metrics

Both roles serve `GET /metrics` in the Prometheus text format on their ops
listener, each with its own metrics only. In compose the ops port is never
published: scrape it from a container on the `signalgate` network, for
example a Prometheus whose configuration names both roles:

```yaml
scrape_configs:
  - job_name: signalgate
    static_configs:
      - targets: ["server:9090", "worker:9090"]
```

The server exports:

| Metric | Note |
|---|---|
| `check_requests_total{verdict}` | |
| `check_latency_seconds` | |
| `envelopes_rejected_total{reason}` | |
| `envelopes_opened_total{kid}` | |
| `envelope_fields_dropped_total{reason}` | |
| `replay_fail_open_total` | |
| `events_dropped_total{reason}` | |
| `sink_queue_depth` | rows not yet written |
| `rulesync_reloads_total{trigger,outcome}` | a reload whose Postgres read takes over 30 s counts as `error` |
| `api_key_lookups_total{result}` | `hit` (from the key cache), `miss` and `refresh` (read from Postgres), `stale` (Postgres failed, the cached key answered), `error` and `busy` (500) |
| `rules_loaded` | |
| `rules_partitions` | |
| `rules_invalid_total{reason}` | |
| `collector_requests_total{version}` | |

The worker exports:

| Metric | Note |
|---|---|
| `worker_flow_runs_total{tenant,flow,outcome}` | |
| `worker_flow_run_duration_seconds{step}` | |
| `worker_rules_emitted_total{tenant,flow}` | |
| `worker_dataset_rows_loaded{tenant,flow}` | |
| `worker_dataset_row_cap{source}` | `max_dataset_rows` or `derived` |
| `worker_memory_limit_bytes` | 0 without `GOMEMLIMIT` |
| `worker_dataset_rows_sampled_total{tenant,flow}` | |
| `worker_ch_transient_retries_total{operation}` | |
| `worker_specs_rejected_total{reason}` | |
| `worker_invalidations_total{result}` | |
| `worker_previews_total{outcome}` | |
| `worker_guard_tripped_total{tenant,flow,reason}` | |
| `worker_guard_extensions_total{tenant,flow,result}` | a trip on `blocked_fraction` alone extending the rules its run mined again; `ok` or `error` |
| `worker_active_flows` | |
| `worker_mines_in_flight` | |
| `worker_candidates_processed_total{tenant,flow}` | |
| `worker_candidates_pruned_total{tenant,flow,reason}` | |
| `worker_rules_rejected_total{tenant,flow,reason}` | |

Counters count since the process started. From the start, each role
exports every value of its fixed labels (verdicts, reasons, outcomes) at 0,
so `rate()` works before the first event; labels that name a tenant, a
flow, a key or a version appear with their first value. The per-flow worker
series grow with your number of flows.

### Logs

Every role logs to stdout through `log/slog`: one JSON object per line by
default, key=value lines with `LOG_FORMAT=text`. `LOG_LEVEL` is `debug`,
`info` (the default), `warn` or `error`. Every record carries `service`
(`serve`, `worker`, `migrate`, `bootstrap`) and `version`. `bootstrap init`
logs to stderr, so its stdout holds the banner alone.

```sh
docker compose logs -f server worker
```

Both planes write an access log: one `request` record per answer with the
listener, request id, tenant, route template, method, status, latency and
error code. It records every answer of 400 or more, every refused
envelope (with `envelope_error` and `envelope_reason`), and one other
success in 100; answers of 500 or more are logged at `error`. A record
never holds the `Authorization` header, a body, the raw path or query, the
envelope, a user id, an IP address or a device value.

On SIGTERM the server stops its listeners first (in-flight requests finish
within 10 s), then the rule sync, then drains the event sink (5 s; rows
still queued are dropped and counted), writes the keys' last use, and closes
Valkey and Postgres. The worker stops its runners first, then its ops
listener, Valkey, ClickHouse and Postgres. Compose gives the server and the
worker 30 s to stop.

## `signalgate doctor`

`doctor` checks a running deployment and prints a fix for each finding. In
compose:

```sh
docker compose run --rm doctor              # a table
docker compose run --rm doctor --strict     # exit 1 on a warning too
docker compose run --rm doctor -o json
```

The `doctor` service reads the admin token, `credentials.json` and the
keyring volume read-only, and reaches the server at `http://server:8081`
and `http://server:8080` and the worker at `http://worker:9090`. It talks to
the deployment over HTTP only. It lists the keyring directory by file name
and modification time and never opens a key file. From
`credentials.json` it takes only the tenant and the API key, never its
URLs; `--tenant` with `--api-key-file` picks another tenant. Outside
compose, `--admin-url`, `--url`, `--worker-ops-url` and `--keyring-dir` (or
`SIGNALGATE_ADMIN_URL`, `SIGNALGATE_URL`, `SIGNALGATE_WORKER_OPS_URL` and
`SIGNALGATE_RSA_KEYS_DIR`) name the targets, and `--timeout` bounds each
request (10s).

It runs 12 checks, in this order:

| Check | Finds |
|---|---|
| `admin` | the admin plane does not answer or refuses the token (an error) |
| `readiness` | Postgres or ClickHouse does not answer, or the rules are not loaded (errors); Valkey does not answer, the replay check fails open, or Valkey evicted keys since it started (warnings); Valkey holds more than 80% of its `maxmemory` (`info`) |
| `version` | the server runs another version than this doctor (a warning) |
| `schema` | the migrations are not applied (an error), or the databases are at another build's schema (a warning) |
| `keyring` | the keyring directory and the server's loaded keys differ (a warning; the fix names each way to reload: `docker compose kill -s HUP server` in compose, `kill -s HUP <pid>` for a plain binary on Linux or macOS, and a restart of `serve` on Windows), or the collector config the server hands out does not name its newest key (an error) |
| `envelope_share` | a tenant's invalid-envelope share is above 5% over at least 100 checks in the last hour (a warning; fewer checks give `info`) |
| `collector` | a page requested the previous minor's collector in the last 24 hours (a warning); a server without a collector build gives `info` |
| `clock` | this host's clock and the server's differ by more than half of `REPLAY_CLOCK_SKEW` (a warning) or more than all of it (an error), corrected by half the round trip |
| `retention` | a flow's `analysis_window` is longer than the ClickHouse TTL, or a flow is `invalid` (an error) |
| `sink` | the event sink dropped rows, or ClickHouse hit a memory limit since it started (warnings) |
| `worker` | the worker is unhealthy (an error); the worker does not answer at a URL you named (compose names it), a flow's last load used more than 80% of the row cap or was capped, or the cap is derived with no `GOMEMLIMIT` (warnings) |
| `round_trip` | a sealed `/v1/check` must answer 200 with no `envelope_error`, and `/v1/log` 202; with the ClickHouse sink, explain must find the check within 10 s |

The round trip writes one check and one event with method
`signalgate.doctor` to the tenant. A keyring directory or credentials file
that cannot be read is `skipped` with the reason, and so are a worker that
does not answer at the default URL, `http://127.0.0.1:9090`, and a worker's
`/metrics` that cannot be read. A worker that does not answer at a URL you
named with `--worker-ops-url` or `SIGNALGATE_WORKER_OPS_URL`, as compose
does, is a warning, so `--strict` exits 1 when the worker is down. An admin
plane that does not answer is an error. No output holds the admin token or
an API key. The exit status is 0 without an error finding, 1 with one (with
`--strict`, also with a warning), and 2 for a usage error or a missing or
malformed admin token.

A healthy compose stack, right after the demo (the key id and the check id
are that run's):

```text
signalgate doctor 0.1.0-dev: admin plane http://server:8081, data plane http://server:8080, worker ops http://worker:9090
server 0.1.0-dev

OK       admin           the admin plane at http://server:8081 answered: server 0.1.0-dev, up 14s
OK       readiness       the server is ready: Postgres, Valkey and ClickHouse answer and the rules are loaded
OK       version         the server and this doctor are version 0.1.0-dev
OK       schema          migrations applied: Postgres at schema 1, ClickHouse at 1
OK       keyring         the keyring directory and the server hold the same 1 key; the newest, cfc4c20bbf0f7898, is the one the collector config names
OK       envelope_share  no tenant's invalid-envelope share is above 5% over the last hour (2 tenants with checks on this server process)
OK       collector       collector 0.1.0-dev served; no request for a previous build in the last 24 hours
OK       clock           this host's clock and the server's differ by 8ms (corrected by half the 18ms round trip); REPLAY_CLOCK_SKEW is 30s
OK       retention       0 flows of 1 tenant: none invalid, every analysis_window within the 30-day retention
OK       sink            the event sink dropped no row since the server started (queue depth 0)
OK       worker          the worker is healthy; row cap 672164 rows at a memory limit of 1200 MiB; no flow's last load is near it or capped
OK       round_trip      tenant default: a sealed /v1/check (allow, check 01a213bf-6fe7-73bc-9a82-55a2cc98dd77) and /v1/log (202) with method signalgate.doctor; explain found the check after 270ms

12 findings: 12 ok, 0 info, 0 warn, 0 error, 0 skipped
```

[troubleshooting.md](troubleshooting.md) maps each finding to its fix.
