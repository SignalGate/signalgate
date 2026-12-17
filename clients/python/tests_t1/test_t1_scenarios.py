"""The T1 runner of this client: every scenario of t1-scenarios.v1.json
against a real signalgate serve.

The repository's T1 harness (the Go test ``TestClients_T1``, run by
``make test-clients-t1``) boots the server, makes the scenarios' tenant, key
and rule, resolves each scenario for this client (the server's base URL, the
API keys, freshly sealed envelopes, the user_id ``t1-python-<scenario>``)
into a file, and runs ``python3 -m pytest tests_t1`` from clients/python with
``SIGNALGATE_T1_SCENARIOS`` naming it; afterwards it checks the rows the
server stored. The expectations are read here, from the fixture in place.

The default suite (``testpaths = ["tests"]``) never collects this directory.
Run without the harness's file, every test fails rather than skips.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from signalgate_oss import BASE_URL_HINT, CheckResult, Client, ServerError
from tests._contract import (
    check_outcome,
    counter_outcome,
    fixture_event,
    load_strict,
    load_t1,
    members,
    warn_outcome,
)
from tests.conftest import new_logger

SCENARIOS_VAR = "SIGNALGATE_T1_SCENARIOS"
# The file this runner appends the name of each completed scenario to (one per
# line, once every check of the scenario passed); the harness requires every
# scenario of the fixture there, in its order, so a scenario skipped or left
# out fails the run.
RESULTS_VAR = "SIGNALGATE_T1_RESULTS"

T1 = load_t1()


@pytest.fixture(scope="module")
def resolved() -> dict[str, dict[str, Any]]:
    """The harness's file: for each scenario of the fixture, in its order,
    the client's base URL and API key and the event, every directive
    replaced by its value."""
    path = os.environ.get(SCENARIOS_VAR)
    if not path:
        pytest.fail(
            f"{SCENARIOS_VAR} is not set: this runner is started by the T1 harness "
            "(make test-clients-t1), which boots a real signalgate serve and resolves "
            "the scenarios for it"
        )
    f = members(load_strict(Path(path)), path, ("contract", "version", "lang", "scenarios"))
    if (f["contract"], f["version"], f["lang"]) != ("client-t1-resolved", 1, "python"):
        pytest.fail(f"{path}: {f['contract']!r} {f['version']!r} for {f['lang']!r}")
    names = [s["name"] for s in T1["scenarios"]]
    got = [
        members(s, f"scenarios[{i}]", ("name", "base_url", "api_key", "event"))["name"]
        for i, s in enumerate(f["scenarios"])
    ]
    if got != names:
        pytest.fail(f"the resolved scenarios {got} are not the fixture's {names}")
    return {s["name"]: s for s in f["scenarios"]}


@pytest.fixture(scope="module")
def results() -> Path:
    """The harness's file of completed scenarios."""
    path = os.environ.get(RESULTS_VAR)
    if not path:
        pytest.fail(
            f"{RESULTS_VAR} is not set: the T1 harness names the file of completed scenarios"
        )
    return Path(path)


@pytest.mark.parametrize("sc", T1["scenarios"], ids=[s["name"] for s in T1["scenarios"]])
def test_t1_scenario(
    sc: dict[str, Any], resolved: dict[str, dict[str, Any]], results: Path
) -> None:
    """The scenario's calls on a fresh client, closed with a 2 s deadline at
    once (so a log is delivered by close()'s drain, not by a wait before it),
    then each outcome, the WARNING lines and the counters after close()
    compared with what follows from the fixture's expectation, summed over
    the calls: a log with no drop under any reason was sent, and the harness
    then checks the rows the server stored."""
    r = resolved[sc["name"]]
    ev = fixture_event(r["event"], datetime.now(timezone.utc))
    for text in (ev.user_id, ev.envelope or ""):
        assert not text.startswith("$") and "$lang" not in text, f"unresolved directive {text!r}"
    assert ev.user_id.startswith("t1-python-"), ev.user_id
    calls = sc.get("calls") or 1

    logger, logs = new_logger()
    client = Client(r["base_url"], r["api_key"], logger=logger)
    errs: list[str] = []
    first = -1
    try:
        for i in range(calls):
            if sc["call"] == "check":
                result: CheckResult | None = None
                error: BaseException | None = None
                try:
                    result = client.check(ev)
                except ServerError as exc:
                    error = exc
                errs += [
                    f"call {i + 1}: {e}"
                    for e in check_outcome(sc["expect"], BASE_URL_HINT, result, error)
                ]
            elif sc["call"] == "log":
                client.log(ev)
            else:
                pytest.fail(f"call {sc['call']!r}")
            if first < 0:
                first = logs.count(logging.WARNING)
    finally:
        client.close(timeout_s=2.0)
    errs += counter_outcome(sc["call"], sc["expect"], client.metrics(), calls)
    n = logs.count(logging.WARNING)
    if sc["call"] == "log":
        first = n
    errs += warn_outcome(sc["expect"].get("warn"), first, n)
    assert not errs, "\n".join(errs + logs.lines())
    with results.open("a", encoding="utf-8") as out:
        out.write(sc["name"] + "\n")
