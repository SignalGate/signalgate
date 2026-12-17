"""The shared contract fixtures, fed through the real HTTP transport: every
answer comes from a local stub server."""

from __future__ import annotations

import email.message
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from signalgate_oss import BASE_URL_HINT, MAX_ANSWER_BYTES, SDK_VERSION, CheckResult, ServerError

from ._contract import (
    REQUEST_ID,
    TS_DATETIME,
    TS_TEXT,
    answer_body,
    base_prefix,
    check_outcome,
    check_wire,
    client_time,
    counter_outcome,
    dropped,
    fixture_event,
    load_requests,
    load_responses,
    resolve_fill,
    warn_outcome,
)
from ._stub import TEST_CHECK_ID, accepted, answer, error_answer, verdict
from .conftest import TEST_API_KEY, sample_event, wait_for

REQUESTS = load_requests()
RESPONSES = load_responses()


def test_fixture_constants_match_the_client() -> None:
    assert REQUESTS["paths"] == {"check": "/v1/check", "log": "/v1/log"}
    assert RESPONSES["hint"] == BASE_URL_HINT
    assert RESPONSES["max_answer_bytes"] == MAX_ANSWER_BYTES


def _check_headers(headers: dict[str, str], header_names: list[str]) -> list[str]:
    errs = []
    lower = {k.lower(): v for k, v in headers.items()}
    for name, want in REQUESTS["headers"].items():
        got = lower.get(name.lower())
        if name == "Authorization":
            if want != "Bearer $api_key" or got != f"Bearer {TEST_API_KEY}":
                errs.append(f"Authorization = {got!r}, want {want!r} with the client's key")
        elif name == "Content-Type":
            msg = email.message.Message()
            msg["Content-Type"] = got or ""
            if not got or msg.get_content_type() != want:
                errs.append(f"Content-Type = {got!r}, want the media type {want!r}")
        elif name == "User-Agent":
            # The fixture's value is the first product of the header; a
            # comment ("(python/<version>; <os>)") may follow it.
            product = want.replace("$lang", "python").replace("$version", SDK_VERSION)
            if got != product and not (got or "").startswith(product + " "):
                errs.append(f"User-Agent = {got!r}, want the product {product!r} first")
        elif name == "X-Request-Id":
            if want != "$request_id" or not REQUEST_ID.match(got or ""):
                errs.append(
                    f"X-Request-Id = {got!r}, want a fresh 1 to 64 characters of [A-Za-z0-9._-]"
                )
        else:
            errs.append(f"header {name!r}: no rule in this test for the fixture's value {want!r}")
    sent = {n.lower() for n in header_names}
    for name in REQUESTS["forbidden_headers"]:
        if name.lower() in sent:
            errs.append(f"forbidden header {name} sent")
    return errs


@pytest.mark.parametrize("form", [TS_TEXT, TS_DATETIME])
@pytest.mark.parametrize("route", ["check", "log"])
@pytest.mark.parametrize("case", REQUESTS["cases"], ids=[c["name"] for c in REQUESTS["cases"]])
def test_contract_requests(case: dict[str, Any], route: str, form: str, stub, client) -> None:
    """Every event of requests.v1.json, given to check() and to log() (with
    an explicit timestamp as text and as an aware datetime), reaches the stub
    as exactly the fixture's wire body, at the fixture's path, with the
    fixture's headers on every attempt and none of the forbidden ones. The
    log side answers 503 first, so the retry is seen to resend the same bytes
    (the defaulted timestamp included) with a fresh X-Request-Id. The stub
    refuses a body over the server's 64 KiB cap with its 413, so an envelope
    sent as given where the fixture replaces it fails here as it would
    against the server; the case whose wire envelope is not the event's is
    warned once."""
    t = datetime.now(timezone.utc) - timedelta(minutes=1)
    now = t.replace(microsecond=t.microsecond // 1000 * 1000)

    def handle(h, req, n):
        if len(req.body) > 64 * 1024:
            error_answer(h, req, 413, "PAYLOAD_TOO_LARGE", "the request body is larger than 64 KiB")
        elif route == "check":
            verdict(h, req, "allow")
        elif n == 1:
            error_answer(h, req, 503, "INTERNAL_ERROR", "try again")
        else:
            accepted(h, req)

    s = stub(handle)
    c, logs = client(s.url, log_retry_base_ms=1)
    ev = fixture_event(case["event"], now, resolve_fill, form=form)
    before = datetime.now(timezone.utc)
    if route == "check":
        res = c.check(ev)
        assert not res.failed_open and res.check_id == TEST_CHECK_ID, res
        want_attempts = 1
    else:
        c.log(ev)
        assert wait_for(lambda: s.count() == 2, 5.0), c.metrics().snapshot_flat()
        want_attempts = 2
    after = datetime.now(timezone.utc)

    reqs = s.requests()
    assert len(reqs) == want_attempts
    path = REQUESTS["paths"][route]
    errs: list[str] = []
    for i, r in enumerate(reqs):
        if r.method != "POST" or r.path != path:
            errs.append(f"attempt {i + 1}: {r.method} {r.path}, want POST {path}")
        errs += _check_headers(r.headers, r.header_names)
        errs += check_wire(case["wire"], r.body, client_time(now), before, after)
    wire_envelope = case["wire"].get("envelope")
    replaced = int(wire_envelope is not None and resolve_fill(wire_envelope) != ev.envelope)
    if logs.count(logging.WARNING) != replaced:
        errs.append(f"{logs.count(logging.WARNING)} WARNING lines, want {replaced}: {logs.lines()}")
    if route == "log":
        if reqs[0].body != reqs[1].body:
            errs.append(f"the retry sent another body:\n{reqs[0].body!r}\n{reqs[1].body!r}")
        if reqs[0].header("X-Request-Id") == reqs[1].header("X-Request-Id"):
            errs.append("the retry reused X-Request-Id")
    assert not errs, "\n".join(errs)


@pytest.mark.parametrize("case", RESPONSES["cases"], ids=[c["name"] for c in RESPONSES["cases"]])
def test_contract_responses(case: dict[str, Any], stub, client) -> None:
    """Every answer of responses.v1.json, served by the stub, gives the
    fixture's outcome: the result or the error of check() (twice, so a "once"
    warning is seen not to repeat), or the fate of a log() after close(),
    with the attempts, the WARNING lines and the counters that follow from
    the case. A log expected sent is waited for at the stub, one expected
    dropped at its drop. The log retry base is 1 ms (the attempt count is the
    default 3 retries); every other option is the default."""
    body = answer_body(case)
    if case.get("body_bytes"):
        assert len(body) == case["body_bytes"]
    want_path = case.get("path") or "/v1/" + case["route"]
    paths: list[str] = []

    def handle(h, req, n):
        paths.append(req.path)
        answer(h, case["status"], case["headers"], body)

    s = stub(handle)
    c, logs = client(s.url + base_prefix(case), log_retry_base_ms=1)
    expect = case["expect"]
    errs: list[str] = []
    if case["route"] == "check":
        for call in (1, 2):
            result: CheckResult | None = None
            error: BaseException | None = None
            try:
                result = c.check(sample_event())
            except ServerError as exc:
                error = exc
            prefix = "" if call == 1 else "second call: "
            errs += [prefix + e for e in check_outcome(expect, RESPONSES["hint"], result, error)]
            if call == 1:
                errs += counter_outcome("check", expect, c.metrics())
                if expect.get("attempts") and s.count() != expect["attempts"]:
                    errs.append(f"{s.count()} requests, want {expect['attempts']}")
                first = logs.count(logging.WARNING)
        errs += warn_outcome(expect.get("warn"), first, logs.count(logging.WARNING))
    else:
        c.log(sample_event())
        if expect.get("log") == "sent":
            arrived = wait_for(lambda: s.count() >= 1, 10.0)
        else:
            arrived = wait_for(lambda: dropped(c.metrics()) == 1, 10.0)
        assert arrived, c.metrics().snapshot_flat()
        c.close(timeout_s=2.0)
        errs += counter_outcome("log", expect, c.metrics())
        if expect.get("attempts") and s.count() != expect["attempts"]:
            errs.append(f"{s.count()} requests, want {expect['attempts']}")
        n = logs.count(logging.WARNING)
        errs += warn_outcome(expect.get("warn"), n, n)
    errs += [f"request to {p}, want {want_path}" for p in paths if p != want_path]
    assert not errs, "\n".join(errs + logs.lines())


def test_timestamp_forms_send_the_same_text(stub, client) -> None:
    """An explicit timestamp given as the client-form text and as an aware
    datetime in another zone (sub-millisecond digits dropped) are sent as the
    same string."""
    s = stub(lambda h, req, n: verdict(h, req, "allow"))
    c, _ = client(s.url)
    when = datetime(2026, 4, 1, 13, 8, 50, 123999, tzinfo=timezone.utc)
    for ev in (
        sample_event(timestamp="2026-04-01T13:08:50.123Z"),
        sample_event(timestamp=when),
        sample_event(timestamp=when.astimezone(datetime.now().astimezone().tzinfo)),
    ):
        c.check(ev)
    stamps = [json.loads(r.body)["timestamp"] for r in s.requests()]
    assert stamps == ["2026-04-01T13:08:50.123Z"] * 3
