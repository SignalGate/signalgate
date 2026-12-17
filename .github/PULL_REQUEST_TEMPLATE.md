<!--
A security fix, a detection bypass or an evasion does not belong in a public
pull request: report it privately (SECURITY.md), and the fix is developed in
the advisory's private fork.
-->

## What this changes, and why

## How it was tested

<!-- The tiers you ran: make test-short, make test, make test-clients-t1, make smoke, the collector and client suites. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`, a `Signed-off-by` equal to the author; CONTRIBUTING.md).
- [ ] Tests cover the change, and `make vet fmt-check` pass.
- [ ] A change to the `/v1` contract (bodies, envelope, field table, `docs/api/openapi.yaml`) updates the server, the fixtures in `testdata/contract/`, the collector and all six clients in this pull request, additively.
- [ ] Documentation and the "Unreleased" section of CHANGELOG.md are updated.
- [ ] No real key, token or password anywhere in the change (`make scan`).
