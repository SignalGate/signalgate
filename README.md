# SignalGate Open Source

[![ci](https://img.shields.io/github/actions/workflow/status/SignalGate/signalgate/ci.yml?branch=main&label=ci)](https://github.com/SignalGate/signalgate/actions/workflows/ci.yml?query=branch%3Amain) [![release](https://img.shields.io/github/v/release/SignalGate/signalgate)](https://github.com/SignalGate/signalgate/releases/latest) [![licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE) [![Go Reference](https://img.shields.io/badge/go-reference-007d9c)](https://pkg.go.dev/github.com/SignalGate/signalgate/clients/go) [![Discussions](https://img.shields.io/github/discussions/SignalGate/signalgate)](https://github.com/SignalGate/signalgate/discussions)

**Adaptive clustering of loose device fingerprints by conversion, to stop
botnets from farming your free trials and pumping your one-time codes.**

Bots rotate residential IPs on every request, but they often keep the same
few device setups. Each request looks innocent; the campaign does not:
thousands of attempts from the same setups, and almost none go on to the
next step. SignalGate finds those setups in your own traffic and blocks
them before your app spends anything on them.

**What it stops:**

1. **Free-trial and AI-credit abuse:** fake signups that farm your free
   tier, trials and credits.
2. **SMS pumping:** one-time codes sent to numbers nobody reads, each one on
   your bill.
3. **Data scraping:** bulk reads of a search or a listing whose real users
   go on to a next step, such as opening a result.

- **Adaptive.** A worker re-mines your traffic every 2 minutes in the
  standard setup and turns each device cluster whose conversion to the next
  step is below 5% into a rule.
- **Loose.** A rule matches a few device signals that a whole farm shares
  (say, its GPU renderer and platform), not one device's exact fingerprint.
- **Safe to try, easy to read.** Each flow starts in shadow mode by default
  and blocks nothing; `signalgate admin explain` shows why a check got its
  verdict.
- **Your hosts, your data.** One Go binary with Postgres, Valkey and
  ClickHouse; checks and events stay in ClickHouse for 30 days by
  default (`CH_RETENTION_DAYS`), so you can study a whole campaign
  afterwards; no telemetry; Apache-2.0.

**See it first:** [the attack, as an interactive model](https://signalgate.ai/demo?utm_source=github&utm_medium=readme&utm_campaign=oss) (2 minutes, in your browser) · [the attack in your terminal](https://github.com/SignalGate/signalgate-playground) (chapter 1 offline, then on our hosted service) · [the local demo](#demo) (5 seconds after `docker compose up`)

![Terminal recording: the stack starts, then the demo blocks a bot farm and allows a human](docs/assets/demo.gif)

<!-- docs/assets/demo.tape records this GIF with VHS; check every frame before you commit it. -->

## Quickstart

You need Docker with Compose 2.23 or later, and room for the containers'
memory limits: 4,608 MiB (4.5 GiB) in all.

```sh
curl -fsSLO https://github.com/SignalGate/signalgate/releases/download/v0.1.0/compose.yml
docker compose up -d --wait             # first run: secrets, migrations, the tenant "default"
docker compose run --rm demo --assert   # a synthetic bot farm is blocked, a human allowed
```

Or let your coding agent wire it:
`npx skills add SignalGate/signalgate --skill signalgate-integrate`, then
ask it to protect your signup step.

> [!NOTE]
> **Before the first release** the download, the image and the packages do
> not exist yet: [run it from a checkout](docs/self-hosting.md#from-a-checkout).

## Where it fits

Automated abuse is fought in three layers, best built in this order:

1. **Limits on the action, and logs from day one.** Cap what each account,
   phone number, card BIN or target can do, in your app or your proxy.
   SignalGate has no rate limiter: keep yours.
2. **Device fingerprints, clustered by conversion.** Group attempts by
   device setup and block the setups whose attempts never reach the next
   step. **This is SignalGate.**
3. **Whole-session profiling.** Behaviour across a session rather than at
   one step. Not part of SignalGate today.

Only the steps you choose call SignalGate (a trial start, a one-time code,
a search); the rest of your site never does.

## Demo

`docker compose run --rm demo` runs the whole loop on a throwaway tenant,
each event in a real [envelope](#how-it-works): 2,000 humans, about 30% of
whom verify, and 300 bots from three device farms that never do.

```text
$ docker compose run --rm demo --assert
SignalGate demo: data plane http://server:8080, admin plane http://server:8081
[  0.0s] created tenant demo-f9b42877 (methods demo.signup and demo.signup_verified)
[  0.0s] made an API key and read the collector config (key cfc4c20bbf0f7898); every envelope is sealed with it
[  3.1s] sent 2897 events to /v1/log in 3.0s: 2000 humans (597 of them verified) and 300 bots in 3 device farms
[  4.1s] the event sink has written them (no row was left to write for 500ms)
[  4.1s] created flow demo-signup: cube on gpu_renderer, hardware_concurrency, device_memory, user_agent_platform, timezone, every 1m, action block
[  4.6s] its run mined 7 rules from 2897 rows (blocking them would stop 300 events, 10.4%)
[  4.6s] the server's rule index holds 7 rules for demo-f9b42877:demo.signup
[  4.9s] bot   -> BLOCK (check 01a213bf-6c42-74d9-b04c-9ecc314f51f6): rule of flow demo-signup 07214329-7a15-4cb8-8ab9-a73f9ceb480f (block): gpu_renderer equal "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)" and user_agent_platform equal "Linux x86_64"
[  4.9s] human -> ALLOW (check 01a213bf-6c44-7903-b1e7-8ecdb91f862d): no rule matched
[  4.9s] done in 4.9s
cleaned up: flow demo-signup disabled, API key revoked, tenant demo-f9b42877 deleted
```

The demo prints no secret: its `key` is the collector config's
public-key id, not the API key.

## How it works

```mermaid
flowchart TB
  page["Your page<br/>collector"] -->|"sgo1 envelope"| app["Your backend"]
  app -->|"POST /v1/check<br/>POST /v1/log"| server["signalgate serve"]
  server -->|"allow, dry_run_block<br/>or block"| app
  server -.->|"collector script"| page
  server -->|"checks and events"| ch[("ClickHouse")]
  ch -->|"logged events"| worker["signalgate worker"]
  worker -->|"mined rules"| pg[("Postgres")]
  pg -->|"rules"| server
  worker -->|"rules changed"| valkey[("Valkey")]
  valkey -->|"rules changed"| server
```

1. **Collect.** The collector runs 13 [device-signal detectors](docs/threat-model.md#privacy-and-retention)
   in the page and seals their fields into one `sgo1.` envelope. Your page
   sends it to your backend with the form.
2. **Check, then log.** Before the step, your backend calls `/v1/check`
   with the user id, the client IP, the method (say `otp_send`) and the
   envelope. After the step it calls `/v1/log`, and it logs the success
   (`otp_verified`) the same way. Each call carries
   [its own envelope](docs/integration.md#passing-the-envelope-through).
3. **Verdict.** `signalgate serve` opens the envelope, matches the tenant's
   in-memory rules for the method and answers `allow`, `dry_run_block` or
   `block`. A missing or broken envelope gets the tenant's
   `invalid_envelope_action` (`dry_run_block` by default), never an error;
   only rules on request fields, such as a block on an IP or a user, still
   apply then.
4. **Mine.** On the schedule of each flow (a mining job on one step),
   `signalgate worker` groups the logged events by device field values.
   Each group of at least 50 events whose conversion from `method` to
   `target_method` is below the threshold (5% by default) becomes a rule.
   In shadow mode a flow's rules answer `dry_run_block`, which your app
   lets through.

## Measured

On one Apple M1 Pro:

- With Docker Desktop and the images already on the host, the first
  `up -d --wait` took 8.4 s and the demo 5.6 s
  ([what runs](docs/self-hosting.md#what-runs)).
- The server alone handles about 2,800 checks a second on its 8 cores,
  nearly all of it RSA-2048 decryption
  ([sizing](docs/self-hosting.md#sizing)).
- A bench of 300,000 users sent 1,000 requests a second, its own rate and
  not a ceiling; the compose stack answered every one and dropped nothing.
  A check took 2.7 ms of server time at p95, the key lookup and the nonce
  claim included ([measured capacity](docs/self-hosting.md#measured-capacity)).
- Matching 10,000 mined rules takes about 7 µs
  ([sizing](docs/self-hosting.md#sizing)).

## Protect a step

One command starts protecting a step: `protect` creates three flows on the
step's pair of methods, in shadow mode. For the one-time-code step of the
[examples](examples/README.md), once your backend logs `otp_send` and
`otp_verified`:

```sh
docker compose run --rm cli protect --method otp_send --target otp_verified   # three flows, in shadow mode
docker compose run --rm cli protect status otp-send   # their last runs, rules and the share they would block
docker compose run --rm cli protect live otp-send     # all three block
docker compose run --rm cli protect pause otp-send    # shadow mode, then they stop mining
```

[docs/flows-and-rules.md](docs/flows-and-rules.md#protect-a-step-the-standard-setup)
has why three flows, the whole lifecycle, the blast-radius guard, tuning and
false positives.

## Clients

| For | Package | Install | Docs |
|---|---|---|---|
| The browser | [![npm](https://img.shields.io/npm/v/@signalgate/oss-browser)](https://www.npmjs.com/package/@signalgate/oss-browser) | `npm install @signalgate/oss-browser` | [collector/browser](collector/browser/README.md) |
| Python | [![PyPI](https://img.shields.io/pypi/v/signalgate-oss)](https://pypi.org/project/signalgate-oss/) | `pip install signalgate-oss` | [clients/python](clients/python/README.md) |
| Node.js | [![npm](https://img.shields.io/npm/v/@signalgate/oss-node)](https://www.npmjs.com/package/@signalgate/oss-node) | `npm install @signalgate/oss-node` | [clients/node](clients/node/README.md) |
| Go | [![Go Reference](https://img.shields.io/badge/go-reference-007d9c)](https://pkg.go.dev/github.com/SignalGate/signalgate/clients/go) | `go get github.com/SignalGate/signalgate/clients/go@v0.1.0` | [clients/go](clients/go/README.md) |
| Java | [![Maven Central](https://img.shields.io/maven-central/v/ai.signalgate/signalgate-oss)](https://central.sonatype.com/artifact/ai.signalgate/signalgate-oss) | `ai.signalgate:signalgate-oss:0.1.0` (Maven, Gradle) | [clients/java](clients/java/README.md) |
| PHP | [![Packagist](https://img.shields.io/packagist/v/signalgate/signalgate-oss)](https://packagist.org/packages/signalgate/signalgate-oss) | `composer require signalgate/signalgate-oss` | [clients/php](clients/php/README.md) |
| .NET | [![NuGet](https://img.shields.io/nuget/v/SignalGate.Oss)](https://www.nuget.org/packages/SignalGate.Oss) | `dotnet add package SignalGate.Oss` | [clients/dotnet](clients/dotnet/README.md) |
| Any other language | | two JSON calls over HTTP | [examples/http](examples/http/README.md) |

Every client fails open by default: a timeout, a lost connection or a 5xx
makes `check` return an allow, while a 4xx is an error
([integration guide](docs/integration.md#errors-and-fail-open)).

## Why it works this way

- **Conversion, not a score.** Abuse labels are rare and late, but your app
  already knows which attempts reach the next step
  ([ADR-1](docs/ARCHITECTURE.md#51-adr-1-learn-from-logged-traffic-with-no-feedback-endpoint)).
- **Shadow mode first.** A flow mined on unfamiliar traffic can block real
  users, so you see its effect before anyone is affected
  ([ADR-15](docs/ARCHITECTURE.md#515-adr-15-shadow-mode-by-default-and-preview-instead-of-drafts)).
- **The envelope is friction, not proof.** Anyone can seal one
  (`signalgate seal` does), but a captured one is single-use and
  short-lived; detection comes from the mined rules
  ([threat model](docs/threat-model.md#why-the-mined-rules-still-work)).
- **One binary, one worker.** One artefact to pull and version, with the
  server and the worker in separate processes, so a worker that runs out of
  memory cannot take verdicts down
  ([ADR-4](docs/ARCHITECTURE.md#54-adr-4-one-binary-separate-processes)).

## Network calls

- **Server and worker:** Postgres, Valkey and ClickHouse only.
- **Browser collector:** no request of its own; your page sends the
  envelope. The WebRTC detector contacts STUN servers only if you list them
  in `stunServers` (default: none).
- **Clients:** only the base URL you pass: no default host, no SignalGate
  environment variable, no redirect
  ([proxies](docs/integration.md#shared-behaviour)).
- **CLI:** `signalgate admin`, `demo`, `doctor`, `send`, `healthcheck` and
  `keys retire` call only the server and worker addresses you configure
  (loopback by default).
- **No telemetry:** no install ping, no version check, no beacon. Docker
  pulls the images from `ghcr.io` (SignalGate) and Docker Hub (Postgres,
  Valkey, ClickHouse, and `alpine` for the self-hosting guide's volume
  backup).

## Open source and hosted

This repository is the whole engine: server, worker, CLI, collector and six
clients, Apache-2.0, free to run on your own hosts for as long as you like,
with no usage limit and no licence key.
SignalGate also runs a hosted anti-abuse service at [signalgate.ai](https://signalgate.ai/?utm_source=github&utm_medium=readme&utm_campaign=oss), with a web interface and nothing to operate.
The hosted service is how the project is paid for; nothing is taken out of
the open source to sell it (see [Commitments](#commitments)).

SignalGate maintains this repository. Releases are built by GitHub Actions
from tags, and the image is signed with cosign.

## What it is not

- **No web UI.** You manage it with the `signalgate admin` CLI, curl and
  the API document.
- **No cross-tenant intelligence.** A deployment learns only from its own
  traffic, and each tenant's rules come from that tenant's events.
- **No ID-linked conversion.** Conversion is counted per device group, never
  by user id ([threat model](docs/threat-model.md#what-it-does-not-do)).
- **No challenges.** It returns a verdict; your app decides what to do
  ([other defences](docs/threat-model.md#other-defences)).
- **No managed service.** You run it on your own hosts; the hosted
  SignalGate is a separate product
  ([Open source and hosted](#open-source-and-hosted)).

Limits to know before you start:

- **One worker, no high availability.** Compose runs one server and one
  worker on one host.
- **No rate limiting.** Each envelope costs one RSA-2048 decrypt: put a
  reverse proxy with a rate limit in front of the data plane.

## Commitments

These hold for every release of SignalGate Open Source:

1. Security fixes are never held back: a fix ships within 7 days (critical)
   or 14 days (other) of triage.
2. No feature is removed from SignalGate Open Source to upsell anything.
3. Released versions stay under the Apache License 2.0.
4. Scope changes are announced in this repository before they ship.

The supported versions and the release cadence are in
[docs/support.md](docs/support.md).

## Documentation

| Goal | Start here |
|---|---|
| Run it on a server | [docs/self-hosting.md](docs/self-hosting.md) |
| Wire a trial, one-time-code or search step | [docs/integration.md](docs/integration.md) · [examples/](examples/README.md) · [the agent skill](skills/signalgate-integrate/SKILL.md) |
| Take a flow live, or write a rule by hand | [docs/flows-and-rules.md](docs/flows-and-rules.md) |
| Fix an error | [docs/troubleshooting.md](docs/troubleshooting.md) |
| Judge what it stops and what it does not | [docs/threat-model.md](docs/threat-model.md) |
| Understand the design and every setting | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Call the HTTP API from any language | [docs/api/openapi.yaml](docs/api/openapi.yaml) |
| Query your own checks and events | [docs/analytics.sql](docs/analytics.sql) |

## Roadmap

Planned for v0.2: `flows apply --force`, and keeping a flow's stored action
on `--replace`; SOCKS proxies in the Python client; a scenario benchmark; a
rendered API reference; a purge policy for deleted rules. Ideas and
questions go to [Discussions](https://github.com/SignalGate/signalgate/discussions);
to hear about releases, watch this repository with "Custom → Releases".

## Contributing

Contributions are accepted under the Apache License 2.0, with a Developer
Certificate of Origin sign-off on every commit (`git commit -s`); there is
no CLA. [CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the test tiers
and pull requests. Ask in
[Discussions](https://github.com/SignalGate/signalgate/discussions), or
start with an issue labelled
[good first issue](https://github.com/SignalGate/signalgate/labels/good%20first%20issue).

## Security

Report a vulnerability, or a way past detection, privately: through GitHub
private vulnerability reporting on this repository, or to
vasiliy.dronov@signalgate.ai. Never in a public issue. Reports are triaged
within 72 hours; [SECURITY.md](SECURITY.md) describes the process.

## License

Apache License 2.0: [LICENSE](LICENSE) and [NOTICE](NOTICE). The SignalGate
name and logo are trademarks, see [TRADEMARK.md](TRADEMARK.md).
