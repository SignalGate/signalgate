from __future__ import annotations

import logging
import threading
import time

from ._contract import dropped
from ._stub import accepted, check_or_log, error_answer, hold
from .conftest import sample_event, wait_for


def test_log_enqueues_and_returns_fast(stub, client):
    """log() returns in well under 5 ms and the event is delivered."""
    s = stub(lambda h, req, n: accepted(h, req))
    c, _ = client(s.url)
    start = time.perf_counter()
    assert c.log(sample_event()) is None
    assert (time.perf_counter() - start) * 1000 < 5.0
    assert wait_for(lambda: s.count() == 1)


def test_log_retries_on_5xx_then_wins(stub, client):
    """First attempt 503, second 202: sent with no drop, two attempts with
    the same body (the timestamp defaulted at enqueue included) and a fresh
    X-Request-Id on each."""

    def handle(h, req, n):
        if n == 1:
            error_answer(h, req, 503, "UNAVAILABLE", "try again")
        else:
            accepted(h, req)

    s = stub(handle)
    c, _ = client(s.url, log_retry_base_ms=1)
    c.log(sample_event(timestamp=None))
    assert wait_for(lambda: s.count() == 2)
    c.close(timeout_s=1.0)
    assert dropped(c.metrics()) == 0, c.metrics().snapshot_flat()
    reqs = s.requests()
    assert len(reqs) == 2
    assert reqs[0].body == reqs[1].body
    r0, r1 = reqs[0].header("X-Request-Id"), reqs[1].header("X-Request-Id")
    assert r0 and r1 and r0 != r1


def test_log_4xx_is_not_retried(stub, client):
    """A log 4xx is dropped at once as rejected (not retry_exhausted), with a
    WARNING naming the status and the code."""
    s = stub(
        lambda h, req, n: error_answer(
            h, req, 422, "TIMESTAMP_OUT_OF_WINDOW", "timestamp is more than 10m0s away"
        )
    )
    c, logs = client(s.url, log_retry_base_ms=1)
    c.log(sample_event())
    assert wait_for(lambda: c.metrics().get("log_dropped_total", reason="rejected") == 1)
    c.close(timeout_s=1.0)
    assert s.count() == 1
    assert c.metrics().get("log_dropped_total", reason="retry_exhausted") == 0
    warned = [r for r in logs.records if r.levelno == logging.WARNING]
    assert len(warned) == 1
    assert warned[0].sg_status == 422 and warned[0].sg_code == "TIMESTAMP_OUT_OF_WINDOW"


def test_log_drops_when_queue_full(stub, client):
    """An over-capacity burst drops and counts queue_full at once, warned
    once."""
    s = stub(lambda h, req, n: hold(h))
    c, logs = client(s.url, log_queue_capacity=1)
    for i in range(20):
        start = time.perf_counter()
        c.log(sample_event())
        assert (time.perf_counter() - start) * 1000 < 5.0, f"log {i} blocked"
    assert c.metrics().get("log_dropped_total", reason="queue_full") >= 18
    assert logs.count(logging.WARNING) == 1
    c.close(timeout_s=0.1)


def test_close_drains_the_queue(stub, client):
    """After a burst of 100, close() delivers the queue within its deadline:
    the stub receives 100 and nothing is dropped."""

    def handle(h, req, n):
        time.sleep(0.001)
        accepted(h, req)

    s = stub(handle)
    c, _ = client(s.url, log_queue_capacity=200)
    for _ in range(100):
        c.log(sample_event())
    c.close(timeout_s=10.0)
    assert dropped(c.metrics()) == 0, c.metrics().snapshot_flat()
    assert s.count() == 100


def test_log_after_close(stub, client):
    """log() after close() drops the event as closed, without a request."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.close(timeout_s=1.0)
    c.log(sample_event())
    assert c.metrics().get("log_dropped_total", reason="closed") == 1
    assert s.count() == 0


def test_close_is_idempotent_and_quick_when_idle(stub, client):
    s = stub(check_or_log)
    c, _ = client(s.url)
    start = time.monotonic()
    for _ in range(3):
        c.close(timeout_s=5.0)
    assert time.monotonic() - start < 1.0


def test_close_joins_the_log_thread(stub, client):
    """After close() the worker thread of the client is gone."""
    s = stub(check_or_log)
    before = {t.ident for t in threading.enumerate() if t.name == "signalgate-oss-log"}
    c, _ = client(s.url)
    c.log(sample_event())
    c.close(timeout_s=2.0)
    after = {t.ident for t in threading.enumerate() if t.name == "signalgate-oss-log"}
    assert after <= before
