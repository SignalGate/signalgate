# Contributing to SignalGate Open Source

Thank you for helping. This page says how to propose a change, how to test
it and what a pull request needs. [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
applies to every space of the project.

## Before you start

- **Security issues go to private reporting**, never to a public issue,
  pull request or discussion, and so do ways past detection (traffic that
  evades the mined rules or the envelope checks):
  [SECURITY.md](SECURITY.md). A fix for one is developed in the private
  fork of its security advisory, not in a public pull request.
- For a larger change, open an issue or a
  [discussion](https://github.com/SignalGate/signalgate/discussions) first,
  so that we can agree on the approach before you write the code.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the design, the
  contracts and each package; read the part your change touches.

## Sign off your commits (DCO)

There is no contributor licence agreement. Contributions are accepted under
the Apache License 2.0 ([LICENSE](LICENSE)), the licence of the project, and
every commit carries a sign-off under the
[Developer Certificate of Origin](https://developercertificate.org/): it
says that you wrote the change, or otherwise have the right to submit it
under that licence.

```sh
git commit -s          # adds "Signed-off-by: Your Name <you@example.com>"
```

The `Signed-off-by` line must equal the commit's author, name and e-mail
address. CI checks every commit of a pull request; `make dco
DCO_BASE=<base>` runs the same check locally (`git rebase --signoff <base>`
signs off commits you have already made).

## Build and test

Building from source needs Go 1.26 or later, and Node.js 20 or later for
the collector: `make collector` builds the browser collector the binary
embeds, and `make build` writes `bin/signalgate`.

One row per part: what to install, and its commands. T0 needs no Docker,
T1 needs Docker, and T2 runs the whole stack.

| Part | Install | Tier and command |
|---|---|---|
| Server | Go 1.26 or later; Docker, with Compose 2.23 or later for the smoke | T0 `make test-short` (the Go unit tests); T1 `make test` (with Postgres, Valkey and ClickHouse in Docker, through testcontainers); T2 `make image && make smoke` (the `compose.yml` stack end to end on a local image) |
| Collector | Node 20 or later with npm | T0 `make test-report-collector` (`npm ci` and the tests), then `cd collector/browser && npm run typecheck` |
| Go client | Go, as for the server | T0 `cd clients/go && go vet ./... && go test -race ./...` |
| Node client | Node 20 or later with npm | T0 `cd clients/node && npm ci && npm test` |
| Python client | Python 3.10 or later with `requests` and `pytest` (T1 runs the `python3` of `clients/python/.venv` when it exists) | T0 `cd clients/python && python3 -m pytest` |
| Java client | a JDK 17 or later with Maven 3.9 (`JAVA_HOME` picks the JDK Maven runs on) | T0 `cd clients/java && mvn -B -s maven-settings.xml verify` (add `-o` once the dependencies are in your local Maven repository) |
| PHP client | PHP 8.1 or later with `ext-curl`, and Composer 2 | T0 `make test-report-clients-php`: Composer's install, then PHPUnit. Run Composer as the Makefile does, with `COMPOSER_HOME` in the client's ignored `.composer` directory, an empty `COMPOSER_AUTH` and `--no-plugins --no-scripts`, so no credential of yours is offered to Packagist; `composer install` runs no audit, but with no lock file it resolves against Packagist's security advisories and malware filter list. |
| .NET client | the .NET 10 SDK of the feature band `clients/dotnet/global.json` names, 10.0.404 or a later 10.0.4xx patch | T0 `make test-report-clients-dotnet`: `dotnet build -warnaserror`, then `dotnet test`. The build makes every analyzer and code-style warning an error, so CI installs that exact release. The Makefile and T1 find `dotnet` on `PATH`, in `DOTNET_ROOT` or in `~/.dotnet`, and run it with its telemetry off. |

`make test` and `make test-clients-t1` (T1: every client against a real
`signalgate serve`) need Docker, the second also every client's toolchain,
and CI runs both. Where Docker is not reachable, the tests that need it skip
with the reason "needs Docker, which is not reachable on this host" and the
others run. The server's Go tests run on Linux and macOS; on Windows, run
them in WSL. CI runs every suite on Linux, and the .NET, Python and PHP
clients also on Windows (PHP there on its latest release only). Its
`server-windows` job builds the server on Windows and runs the tests of the
server's Windows-only code, which are named `TestWindows…` and sit in
`_windows_test.go` files:
`go test -short -run '^TestWindows' ./cmd/... ./internal/...`. No CI job
runs on macOS. Each client's T1 runner runs only under the T1 harness,
`TestClients_T1`: no client's default suite collects it, and the default
`go test ./...` does not compile the harness.

`make test-budget` runs the test suites above (all but the smoke and the
type check), one after another, and fails when a test is skipped that `testdata/ci/skip-baseline.json`
does not allow: a skip that is meant to stay needs an entry there, with its
reason. A test that needs something a host can lack (the IPv6 loopback, a
connect to a full loopback accept queue that stays pending, a name lookup
the test can stall, Docker) checks for it first and skips with a reason
that names it. The baseline lists such a skip only for the platform where
it is expected, so CI's runners still run those tests, and a full run needs
Docker. On Node 25 and later the collector's tests need
`NODE_OPTIONS=--no-webstorage` (Node 20 to 24 do not know the flag and exit
9); `make test-budget` and `make test-report-collector` set it only where
Node accepts it.

The other checks CI runs, each a `make` target: `vet`, `fmt-check`,
`lint-openapi` (the API document's rules), `licenses` (every module the
binary links is under an allowed licence), `scan` (no credential, private
key or never-tracked file in what you commit), `check-examples` (the
examples compile against this checkout) and `collector` (the collector
build the binary embeds).

`make smoke` starts `compose.yml` from no volumes, then on the kept ones,
and checks health, ports, secrets, the demo, `doctor --strict`, the key and
admin-token rotations and a clean `down -v`; it took 59 s on an arm64 host.
An interrupted `make smoke` leaves the stack and its labelled secrets-copy
volume behind; run `docker compose --project-name=signalgate down -v` and
`docker volume rm $(docker volume ls -q --filter label=sgsmoke.run)` before
the next run.

## Code style

- Go: `gofmt` (`make fmt`, checked by `make fmt-check`) and a clean
  `go vet`.
- TypeScript: `tsc --noEmit` without errors, in the collector and the Node
  client.
- Python: the `ruff` and strict `mypy` settings of
  `clients/python/pyproject.toml`.
- Java: a compile for Java 17 with every `-Xlint` warning an error (the
  Java client's `pom.xml`), and no third-party runtime dependency.
- PHP: `declare(strict_types=1)` in every file, which `php -l` passes (the
  PHP client's `PackageTest` checks both), PHPUnit failing on a risky test,
  a warning, a notice or a deprecation, and no dependency but `ext-curl` and
  `ext-json`.
- C#: `dotnet build -warnaserror` with the recommended analyzers, every
  public member documented, the code style of `clients/dotnet/.editorconfig`
  (`make ci-clients-dotnet-format`, `dotnet format --verify-no-changes`),
  and no package dependency of the library.
- Tests: a change comes with tests at the lowest tier that can show it.
  Never commit a real key, token or password, not even in a test: tests
  generate theirs, and documentation shows only the documented example
  values.

## Changing the data-plane contract

The `/v1` contract is shared by the server, the browser collector and the
clients: the request and answer bodies, the envelope format, the
field table and `docs/api/openapi.yaml`. A change to it lands in **one pull
request** across `internal/server/dataplane` (and `internal/envelope` for
the envelope), the API document, the fixtures in `testdata/contract/`, the
collector and the six clients under `clients/`, and it is additive: a new optional member,
never a changed or removed one. Regenerating the test-only keypair means
regenerating every envelope vector in `testdata/contract/` in the same
pull request.

## Pull requests

- One topic per pull request, with its tests and its documentation (the
  README, `docs/`, the API document) updated.
- A line for the change under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
- Every commit signed off (see above), and CI green.
- A maintainer reviews every pull request before it is merged.
