"""The ``Transport`` protocol is the real seam, not a type lie.

``Client`` is typed against ``signalgate_oss.Transport``; the production
``HttpTransport`` and an injected fake must both satisfy it. Every other test
drives the real transport against a stub; these are the only ones that
inject one.
"""

from __future__ import annotations

import json
import threading

from signalgate_oss import Halt, HttpResponse, HttpTransport, Transport

from ._contract import dropped
from .conftest import TEST_API_KEY, sample_event, wait_for


class FakeTransport:
    """A transport that answers a verdict or a 202 without a network, and
    records what it was given."""

    def __init__(self, raise_first: BaseException | None = None) -> None:
        self.calls: list[tuple[str, bytes, int, str, Halt | None]] = []
        self.closed = False
        self._raise_first = raise_first
        self._lock = threading.Lock()

    def post(
        self, url: str, body: bytes, *, timeout_ms: int, request_id: str, halt: Halt | None = None
    ) -> HttpResponse:
        with self._lock:
            self.calls.append((url, body, timeout_ms, request_id, halt))
            first = len(self.calls) == 1
        if first and self._raise_first is not None:
            raise self._raise_first
        if url.endswith("/check"):
            data = {"check_id": "c-1", "action": "allow", "processing_time_us": 3}
            return HttpResponse(
                200, {"x-request-id": "rid-f"}, json.dumps({"ok": True, "data": data}).encode()
            )
        return HttpResponse(202, {}, b'{"ok":true}')

    def close(self) -> None:
        self.closed = True


def test_fake_transport_satisfies_transport_protocol():
    assert isinstance(FakeTransport(), Transport)


def test_http_transport_satisfies_transport_protocol():
    transport = HttpTransport(api_key=TEST_API_KEY, user_agent="ua/0.0")
    try:
        assert isinstance(transport, Transport)
    finally:
        transport.close()


def test_client_accepts_a_protocol_typed_transport(client):
    """The seam takes the encoded bytes and the per-attempt values; the
    header lookup of an injected answer is case-insensitive; the log worker
    hands over its Halt."""
    transport: Transport = FakeTransport()
    c, _ = client("http://localhost:8080", http=transport, check_timeout_ms=1234, log_timeout_ms=99)
    result = c.check(sample_event())
    assert (result.check_id, result.action, result.request_id, result.failed_open) == (
        "c-1",
        "allow",
        "rid-f",
        False,
    )
    c.log(sample_event())
    assert isinstance(transport, FakeTransport)
    assert wait_for(lambda: len(transport.calls) == 2)
    (url1, body1, t1, rid1, halt1), (url2, _, t2, _, halt2) = transport.calls
    assert (url1, t1, halt1) == ("http://localhost:8080/v1/check", 1234, None)
    assert (url2, t2) == ("http://localhost:8080/v1/log", 99) and isinstance(halt2, Halt)
    assert json.loads(body1)["user_id"] == "u_123" and rid1


def test_close_leaves_an_injected_transport_open(client):
    transport = FakeTransport()
    c, _ = client("http://localhost:8080", http=transport)
    c.close(timeout_s=1.0)
    assert transport.closed is False


def test_worker_survives_an_unexpected_transport_error(client):
    """A transport that raises something other than the client's errors must
    not take the log worker down nor lose the event unseen: the next event
    is still delivered and the failed one is dropped as retry_exhausted."""
    transport = FakeTransport(raise_first=RuntimeError("simulated transport bug"))
    c, logs = client("http://localhost:8080", http=transport, log_retry_base_ms=1)
    c.log(sample_event())
    c.log(sample_event())
    assert wait_for(lambda: len(transport.calls) == 2), c.metrics().snapshot_flat()
    c.close(timeout_s=2.0)
    m = c.metrics()
    assert m.get("log_dropped_total", reason="retry_exhausted") == 1
    assert dropped(m) == 1 and len(transport.calls) == 2, m.snapshot_flat()
    assert any(r.levelname == "ERROR" for r in logs.records)


def test_halt_runs_callbacks_once():
    h = Halt()
    seen: list[int] = []
    unsubscribe = h.subscribe(lambda: seen.append(1))
    h.subscribe(lambda: seen.append(2))()
    h.set()
    h.set()
    assert seen == [1] and h.is_set() and h.wait(0)
    h.subscribe(lambda: seen.append(3))
    assert seen == [1, 3]
    unsubscribe()
