from __future__ import annotations

import logging
import time

import pytest

from signalgate_oss import (
    ACTION_ALLOW,
    ACTION_BLOCK,
    ACTION_DRY_RUN_BLOCK,
    BASE_URL_HINT,
    CheckResult,
    ConfigError,
    NetworkError,
    ServerError,
    TimeoutError,
)

from ._stub import TEST_CHECK_ID, answer, check_or_log, closed_port_url, error_answer, hold, verdict
from .conftest import sample_event

KNOWN_ACTIONS = (ACTION_ALLOW, ACTION_DRY_RUN_BLOCK, ACTION_BLOCK)


def test_check_happy_path(stub, client):
    """The stub's verdict is returned as given, with the answer's
    X-Request-Id."""
    s = stub(lambda h, req, n: verdict(h, req, "block"))
    c, _ = client(s.url)
    result = c.check(sample_event())

    assert result.action == ACTION_BLOCK and result.is_block()
    assert result.check_id == TEST_CHECK_ID
    assert result.envelope_error is None
    sent = s.requests()[0].header("X-Request-Id")
    assert sent and result.request_id == sent
    assert result.processing_time_us == 812
    assert result.failed_open is False


@pytest.mark.parametrize(
    ("action", "blocks"),
    [
        (ACTION_ALLOW, False),
        (ACTION_DRY_RUN_BLOCK, False),
        (ACTION_BLOCK, True),
        ("notify", False),
        ("", False),
    ],
)
def test_is_block_only_for_block(action, blocks):
    assert CheckResult(check_id="x", action=action).is_block() is blocks


def test_action_constants():
    assert (ACTION_ALLOW, ACTION_DRY_RUN_BLOCK, ACTION_BLOCK) == ("allow", "dry_run_block", "block")


def test_check_fail_open_on_timeout(stub, client):
    """A server that never answers: allow with failed_open within the
    timeout; check_failed_open_total == 1 and the DEBUG line's error_type is
    TimeoutError."""
    s = stub(lambda h, req, n: hold(h))
    c, logs = client(s.url, check_timeout_ms=100)
    start = time.monotonic()
    result = c.check(sample_event())
    assert time.monotonic() - start < 1.0
    assert result.failed_open is True and result.action == ACTION_ALLOW and result.check_id is None
    assert c.metrics().get("check_failed_open_total") == 1
    assert logs.failed_open() == ["TimeoutError"]


def test_check_fail_open_on_5xx(stub, client):
    """A 502 fails open, keeping the answer's request id."""
    s = stub(lambda h, req, n: error_answer(h, req, 502, "BAD_GATEWAY", "upstream"))
    c, _ = client(s.url)
    result = c.check(sample_event())
    assert result.failed_open is True and result.action == ACTION_ALLOW
    assert result.request_id and result.request_id == s.requests()[0].header("X-Request-Id")
    assert c.metrics().get("check_failed_open_total") == 1


def test_check_401_propagates(stub, client):
    """A 401 raises ServerError with the hint and the body's request id;
    nothing fails open."""
    s = stub(lambda h, req, n: error_answer(h, req, 401, "UNAUTHORIZED", "Invalid API key"))
    c, _ = client(s.url)
    with pytest.raises(ServerError) as exc_info:
        c.check(sample_event())
    e = exc_info.value
    assert (e.status_code, e.code, e.message) == (401, "UNAUTHORIZED", "Invalid API key")
    assert e.hint == BASE_URL_HINT and str(e).endswith("; " + BASE_URL_HINT)
    assert str(e) == f"[401] UNAUTHORIZED: Invalid API key; {BASE_URL_HINT}"
    assert e.request_id == s.requests()[0].header("X-Request-Id")
    assert e.details == []
    assert c.metrics().get("check_failed_open_total") == 0


def test_check_400_carries_details(stub, client):
    def handle(h, req, n):
        answer(
            h,
            400,
            {"Content-Type": "application/json"},
            '{"ok":false,"error":{"code":"VALIDATION_FAILED","message":"bad","request_id":"rid-9",'
            '"details":[{"field":"ip","issue":"invalid"},'
            '{"field":"custom","issue":"out_of_range","message":"17 keys"}]}}',
        )

    c, _ = client(stub(handle).url)
    with pytest.raises(ServerError) as exc_info:
        c.check(sample_event())
    e = exc_info.value
    assert [(d.field, d.issue, d.message) for d in e.details] == [
        ("ip", "invalid", None),
        ("custom", "out_of_range", "17 keys"),
    ]
    assert e.hint is None and e.request_id == "rid-9"


def test_check_fail_open_disabled_raises(stub, client):
    """With fail_open=False every failure is raised instead of an allow: a
    timeout as TimeoutError, no connection as NetworkError, a 5xx as
    ServerError with the body's code, a malformed 2xx as
    MALFORMED_RESPONSE."""
    slow = stub(lambda h, req, n: hold(h))
    c, _ = client(slow.url, fail_open=False, check_timeout_ms=50)
    with pytest.raises(TimeoutError):
        c.check(sample_event())

    c, _ = client(closed_port_url(), fail_open=False)
    with pytest.raises(NetworkError):
        c.check(sample_event())

    down = stub(lambda h, req, n: error_answer(h, req, 503, "INTERNAL_ERROR", "down"))
    c, _ = client(down.url, fail_open=False)
    with pytest.raises(ServerError) as exc_info:
        c.check(sample_event())
    assert (exc_info.value.status_code, exc_info.value.code) == (503, "INTERNAL_ERROR")

    bad = stub(
        lambda h, req, n: answer(
            h, 200, {"X-Request-Id": "rid-m"}, '{"ok":true,"data":{"action":"block"}}'
        )
    )
    c, _ = client(bad.url, fail_open=False)
    with pytest.raises(ServerError) as exc_info:
        c.check(sample_event())
    assert (exc_info.value.code, exc_info.value.status_code, exc_info.value.request_id) == (
        "MALFORMED_RESPONSE",
        200,
        "rid-m",
    )
    assert c.metrics().get("check_failed_open_total") == 0


def test_check_zero_retries(stub, client):
    """check() makes exactly one request on a failure."""
    s = stub(lambda h, req, n: error_answer(h, req, 503, "UNAVAILABLE", "upstream"))
    c, _ = client(s.url)
    assert c.check(sample_event()).failed_open
    assert s.count() == 1


@pytest.mark.parametrize(
    "body",
    [
        '{"ok":true,"data":{"action":"block"}}',
        '{"ok":true,"data":{"check_id":"x","action":"block"}} {"action":"allow"}',
        '{"ok":true,"data":{"check_id":"x","action":"block","processing_time_us":NaN}}',
        '﻿{"ok":true,"data":{"check_id":"x","action":"block"}}',
        '{"ok":true,"data":{"check_id":"x","action":"block"}',
    ],
    ids=[
        "no check_id",
        "data after the object",
        "a NaN literal",
        "a byte-order mark",
        "an unclosed object",
    ],
)
def test_check_malformed_response_fails_open(body, stub, client):
    """A malformed 2xx fails open by default: the made-up allow, counted,
    with MalformedResponse as the DEBUG line's error_type."""
    s = stub(lambda h, req, n: answer(h, 200, {"Content-Type": "application/json"}, body))
    c, logs = client(s.url)
    result = c.check(sample_event())
    assert result.failed_open and result.action == ACTION_ALLOW and not result.is_block()
    assert c.metrics().get("check_failed_open_total") == 1
    assert logs.failed_open() == ["MalformedResponse"]


def test_check_reads_only_typed_members(stub, client):
    """processing_time_us is taken only as an integer and envelope_error only
    as a non-empty string; unknown members are ignored."""
    s = stub(
        lambda h, req, n: answer(
            h,
            200,
            {},
            '{"ok":true,"data":{"check_id":"c","action":"allow","processing_time_us":18.5,'
            '"envelope_error":7,"extra":{"x":1}},"more":[]}',
        )
    )
    c, logs = client(s.url)
    r = c.check(sample_event())
    assert (r.check_id, r.action, r.processing_time_us, r.envelope_error, r.request_id) == (
        "c",
        "allow",
        None,
        None,
        None,
    )
    assert logs.count(logging.WARNING) == 0


def test_check_warns_once_per_envelope_code_and_action(stub, client):
    """Each distinct envelope_error code is warned once per client; each
    distinct unknown action is warned once, naming it, and passed through
    verbatim; a known action is never warned."""
    answers = [
        ("dry_run_block", "ENVELOPE_MISSING"),
        ("dry_run_block", "ENVELOPE_MISSING"),
        ("block", "ENVELOPE_KEY_UNKNOWN"),
        ("notify", None),
        ("notify", None),
        ("escalate", None),
        ("allow", None),
        ("dry_run_block", None),
        ("block", None),
    ]
    s = stub(lambda h, req, n: verdict(h, req, *answers[n - 1]))
    c, logs = client(s.url)
    results = [c.check(sample_event()) for _ in answers]
    assert [r.action for r in results] == [a for a, _ in answers]
    warned = [
        getattr(r, "sg_envelope_error", None) or getattr(r, "sg_action", None)
        for r in logs.records
        if r.levelno == logging.WARNING
    ]
    assert warned == ["ENVELOPE_MISSING", "ENVELOPE_KEY_UNKNOWN", "notify", "escalate"]
    assert any("notify" in r.getMessage() for r in logs.records if r.levelno == logging.WARNING)


def test_check_bounds_distinct_codes(stub, client):
    """A server sending endless distinct codes cannot grow the client: past 32
    distinct values the warnings stop."""
    s = stub(lambda h, req, n: verdict(h, req, "allow", "CODE_" + "X" * n))
    c, logs = client(s.url)
    for _ in range(40):
        c.check(sample_event())
    assert logs.count(logging.WARNING) == 32


def test_check_closed_port_fails_open(client):
    c, logs = client(closed_port_url())
    r = c.check(sample_event())
    assert r.failed_open and r.action == ACTION_ALLOW and r.request_id is None
    assert c.metrics().get("check_failed_open_total") == 1
    assert logs.failed_open() == ["NetworkError"]


def test_check_after_close(stub, client):
    """After close(), check() raises ConfigError without a request."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.close(timeout_s=1.0)
    with pytest.raises(ConfigError):
        c.check(sample_event())
    assert s.count() == 0
