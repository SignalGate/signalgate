"""Routing contract: check() and log() are separate calls to separate endpoints.

A check goes only to <base_url>/v1/check and never logs on the caller's
behalf; a log goes only to <base_url>/v1/log and never checks. These are the
regression guard that keeps the two paths apart.
"""

from __future__ import annotations

from signalgate_oss import CheckResult

from ._stub import check_or_log
from .conftest import sample_event, wait_for


def test_check_posts_only_to_check_url(stub, client):
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.check(sample_event())
    c.close(timeout_s=0.5)
    assert [r.path for r in s.requests()] == ["/v1/check"]


def test_log_posts_only_to_log_url(stub, client):
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.log(sample_event())
    assert wait_for(lambda: s.count() == 1)
    c.close(timeout_s=1.0)
    assert [r.path for r in s.requests()] == ["/v1/log"]


def test_check_returns_verdict_log_returns_none(stub, client):
    s = stub(check_or_log)
    c, _ = client(s.url)
    verdict = c.check(sample_event())
    assert isinstance(verdict, CheckResult) and verdict.action == "block"
    assert c.log(sample_event()) is None  # type: ignore[func-returns-value]


def test_check_then_log_uses_both_endpoints_independently(stub, client):
    """A funnel calls both, check before and log after; each call routes to
    its own endpoint and neither triggers the other."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.check(sample_event())
    c.log(sample_event())
    assert wait_for(lambda: s.count() == 2)
    c.close(timeout_s=1.0)
    paths = [r.path for r in s.requests()]
    assert paths.count("/v1/check") == 1 and paths.count("/v1/log") == 1
