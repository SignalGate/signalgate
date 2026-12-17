# Support policy

## Supported versions

SignalGate Open Source follows [Semantic Versioning](https://semver.org/),
with one version for every component of a release: the server image and
binaries, the browser collector and the six clients (Go, Node, Python,
Java, PHP and .NET).

| Version | What it receives |
|---|---|
| The latest minor release | bug fixes and security fixes, as patch releases |
| The previous minor release | security fixes only, for 3 months after the latest minor's first release |
| Older releases | nothing: upgrade to a supported release |

Before 1.0, a minor release may change behaviour; [CHANGELOG.md](../CHANGELOG.md)
names every such change and how to upgrade.

## Security patch window

A security fix ships within 7 days of triage for a critical issue and
within 14 days for any other, as a patch release of every supported minor
it affects ([SECURITY.md](../SECURITY.md)).

## Release cadence

A release a month, a minor or a patch, when there is something to ship.
Security fixes do not wait for it.

## Getting help

- Questions and ideas: GitHub Discussions.
- Bugs: GitHub issues, with the bug report form.
- Vulnerabilities, and ways past detection: private reporting, as
  [SECURITY.md](../SECURITY.md) says; never a public issue.
- Anything else: vasiliy.dronov@signalgate.ai.
