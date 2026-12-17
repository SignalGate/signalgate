"""Connecting to a name whose addresses span both families.

The addresses of the first address's family are tried in turn, each with a
share of the time left; the other family starts 300 ms after the first
connect began, or at once when the first family has failed; the first
connection wins and the others are closed; when none connects, the first
family's first error is reported (as Go's dialer does). A host whose IPv6
path drops packets is therefore reached over IPv4 at every budget.

The IPv6 listeners here are IPv6-only and share their port with an IPv4
listener; a listener whose accept queue is full drops the SYN of every new
connect, as a broken path does. The tests that need the IPv6 loopback skip,
by name, only where this host has no ``::1``, and the tests that need such a
listener only where this host resets a connect to a full accept queue.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
import urllib3.exceptions

from signalgate_oss import CheckResult, Client, TimeoutError

from ._contract import dropped
from ._stub import (
    HELD_CONNECT_REASON,
    Blackhole,
    Stub,
    check_or_log,
    full_queue_holds_a_connect,
    ipv6_loopback,
)
from .conftest import sample_event, wait_for

HAS_IPV6_LOOPBACK = ipv6_loopback()


def _localhost_is_dual_stack() -> bool:
    try:
        infos = socket.getaddrinfo("localhost", 80, 0, socket.SOCK_STREAM)
    except OSError:
        return False
    found = {info[4][0] for info in infos}
    return "::1" in found and "127.0.0.1" in found


needs_ipv6 = pytest.mark.skipif(not HAS_IPV6_LOOPBACK, reason="needs the IPv6 loopback ::1")
needs_dual_stack_localhost = pytest.mark.skipif(
    not (HAS_IPV6_LOOPBACK and _localhost_is_dual_stack()),
    reason="needs localhost to resolve to the IPv6 loopback ::1 and to 127.0.0.1",
)
needs_a_held_connect = pytest.mark.skipif(
    not full_queue_holds_a_connect("127.0.0.1"), reason=HELD_CONNECT_REASON
)
needs_a_held_ipv6_connect = pytest.mark.skipif(
    HAS_IPV6_LOOPBACK and not full_queue_holds_a_connect("::1"), reason=HELD_CONNECT_REASON
)


def _port(url: str) -> int:
    return int(url.rsplit(":", 1)[1])


def _stub_with_ipv6_blackhole(stub: Any) -> tuple[Stub, Blackhole]:
    """A live stub on 127.0.0.1:P and a SYN-dropping IPv6-only listener on
    [::1]:P (another port is drawn if [::1]:P is taken)."""
    for _ in range(5):
        s = stub(check_or_log)
        try:
            return s, Blackhole("::1", _port(s.url))
        except OSError:
            continue
    pytest.fail("no port is free on both 127.0.0.1 and ::1")


def _ipv6_blackhole_on_a_closed_ipv4_port() -> Blackhole:
    """A SYN-dropping IPv6-only listener on [::1]:P where nothing listens on
    127.0.0.1:P."""
    for _ in range(5):
        hole = Blackhole("::1")
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            refused = probe.connect_ex(("127.0.0.1", hole.port)) != 0
        finally:
            probe.close()
        if refused:
            return hole
        hole.close()
    pytest.fail("no IPv6 port without an IPv4 listener was found")


def _first_check(make_client: Callable[[], Client], bound_s: float) -> tuple[CheckResult, float]:
    """The verdict and the time of the first check of a fresh client (so the
    connect is part of it). When this host stalled the call past
    ``bound_s``, it is measured once more on another fresh client and the
    faster is kept: a regression is slow both times, a stall of the host is
    not."""
    best: tuple[CheckResult, float] | None = None
    for _ in range(2):
        c = make_client()
        start = time.monotonic()
        r = c.check(sample_event())
        elapsed = time.monotonic() - start
        if best is None or elapsed < best[1]:
            best = (r, elapsed)
        if r.action == "block" and not r.failed_open and elapsed < bound_s:
            break
    assert best is not None
    return best


@needs_a_held_ipv6_connect
@needs_dual_stack_localhost
@pytest.mark.parametrize("budget_ms", [500, 1000, 2000, 3000])
def test_a_name_whose_ipv6_path_drops_packets_is_reached_over_ipv4(budget_ms, stub, client):
    """The real localhost (::1 first on this host) with ::1 dropping SYNs
    and 127.0.0.1 answering: check() returns the server's verdict within
    0.45 s at every budget, 500 ms included."""
    s, hole = _stub_with_ipv6_blackhole(stub)
    try:
        r, elapsed = _first_check(
            lambda: client(f"http://localhost:{hole.port}", check_timeout_ms=budget_ms)[0], 0.45
        )
        assert r.action == "block" and not r.failed_open, r
        assert elapsed < 0.45, f"check() took {elapsed:.3f}s at {budget_ms} ms"
        assert s.count() >= 1
    finally:
        hole.close()


@needs_a_held_ipv6_connect
@needs_dual_stack_localhost
def test_log_with_its_default_timeout_is_delivered_over_ipv4(stub, client):
    """The same host with every log default (1000 ms per attempt): three
    log() calls are delivered, and close() returns within 1 s."""
    s, hole = _stub_with_ipv6_blackhole(stub)
    try:
        c, _ = client(f"http://localhost:{hole.port}")
        for _ in range(3):
            c.log(sample_event())
        start = time.monotonic()
        c.close()
        assert time.monotonic() - start < 1.0
        assert dropped(c.metrics()) == 0, c.metrics().snapshot_flat()
        assert s.count() == 3
    finally:
        hole.close()


@needs_a_held_ipv6_connect
@needs_dual_stack_localhost
def test_both_families_failing_reports_the_first_familys_error(client):
    """The real localhost with ::1 dropping SYNs and nothing on 127.0.0.1 at
    1000 ms: the IPv4 connect is refused (at once on Linux and macOS), the
    IPv6 one holds to the deadline, so the call ends at the deadline: it
    fails open with a TimeoutError as its DEBUG line's error_type, not a
    NetworkError, and with fail_open=False raises one. (Any error at the
    deadline is a timeout, so which family's error the race keeps is not
    seen here; test_one_familys_first_error_is_reported covers the
    first-error rule.)

    The budget stays under 2 s for Windows: there a full accept queue
    refuses too, and a refused connect is reported after about 2 s of SYN
    retries, so the IPv6 connect holds to the deadline only below that (and
    the IPv4 refusal comes after the deadline)."""
    hole = _ipv6_blackhole_on_a_closed_ipv4_port()
    try:
        url = f"http://localhost:{hole.port}"
        lenient, lenient_logs = client(url, check_timeout_ms=1000)
        strict, _ = client(url, check_timeout_ms=1000, fail_open=False)
        out: dict[str, Any] = {}

        def run(name: str, c: Client) -> None:
            start = time.monotonic()
            try:
                out[name] = c.check(sample_event())
            except Exception as exc:
                out[name] = exc
            out[name + "_s"] = time.monotonic() - start

        threads = [
            threading.Thread(target=run, args=("lenient", lenient)),
            threading.Thread(target=run, args=("strict", strict)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10.0)
        assert out["lenient"].failed_open, out
        assert lenient_logs.failed_open() == ["TimeoutError"]
        assert type(out["strict"]) is TimeoutError, out
        for name in ("lenient_s", "strict_s"):
            assert 0.9 <= out[name] <= 1.0 + 0.1, out
    finally:
        hole.close()


@needs_a_held_ipv6_connect
@needs_ipv6
def test_the_other_family_starts_after_300_ms(names, stub, client):
    """Through the injected resolver, in a fixed order: [::1 dropping SYNs,
    127.0.0.1 live] connects over IPv4 300 ms in, at a 500 ms budget."""
    s = stub(check_or_log)
    hole = Blackhole("::1")
    try:
        host = names.add([hole.address, ("127.0.0.1", _port(s.url))])
        r, elapsed = _first_check(
            lambda: client(f"http://{host}:{_port(s.url)}", check_timeout_ms=500)[0], 0.45
        )
        assert r.action == "block" and not r.failed_open, r
        assert 0.29 <= elapsed < 0.45, f"{elapsed:.3f}s"
    finally:
        hole.close()


@needs_ipv6
def test_the_other_family_starts_at_once_when_the_first_has_failed(names, stub, client):
    """[an IPv6 address that fails at once, 127.0.0.1 live]: the IPv4
    connect starts without waiting the 300 ms. The IPv6 address is ``::``
    on a port nothing listens on: Linux and macOS connect it to ``::1``,
    which refuses at once, and Windows refuses the address itself
    (WSAEADDRNOTAVAIL), while it reports a refused connect only after about
    2 s of SYN retries."""
    s = stub(check_or_log)
    closed = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    closed.bind(("::1", 0))
    port = closed.getsockname()[1]
    closed.close()  # nothing listens on [::1]:port
    host = names.add([("::", port), ("127.0.0.1", _port(s.url))])
    c, _ = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=2000)
    start = time.monotonic()
    r = c.check(sample_event())
    elapsed = time.monotonic() - start
    assert r.action == "block" and not r.failed_open, r
    assert elapsed < 0.2, f"{elapsed:.3f}s"


@needs_a_held_connect
def test_each_address_of_one_family_gets_its_share(names, stub, client, monkeypatch):
    """One family, [an address dropping SYNs, a live stub] at 1500 ms, with
    the least share of an address cut from 2 s to 1 s: the first address
    gets its share (an equal share of the time left, 0.75 s, raised to the
    least share), then the second answers, so the verdict comes 1.0 to 1.4 s
    in (given the whole budget, the first address would make the check fail
    open at 1.5 s).

    Windows answers a connect to a full accept queue with a refusal, which it
    reports after about 2 s of SYN retries: with the real 2 s least share
    the test would hang on which comes first. The 2 s value itself is
    checked by test_each_address_gets_a_share_of_the_time_left."""
    import signalgate_oss._http as http

    monkeypatch.setattr(http, "_MIN_ADDRESS_SHARE_S", 1.0)
    s = stub(check_or_log)
    hole = Blackhole()
    try:
        host = names.add([hole.address, ("127.0.0.1", _port(s.url))])
        c, _ = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=1500)
        start = time.monotonic()
        r = c.check(sample_event())
        elapsed = time.monotonic() - start
        assert r.action == "block" and not r.failed_open, r
        assert 1.0 <= elapsed <= 1.4, f"{elapsed:.3f}s"
    finally:
        hole.close()


@needs_a_held_connect
def test_one_familys_first_error_is_reported(names, client, monkeypatch):
    """One family, [an address dropping SYNs, an address that fails at once]
    at 2000 ms, with the least share of an address cut from 2 s to 0.5 s:
    the first address times out after its 1 s share and the second fails;
    the first error is reported (a TimeoutError, as Go's dialer reports it),
    not the last.

    Windows answers a connect to a full accept queue with a refusal, which it
    reports after about 2 s of SYN retries: the shorter share keeps the
    first address's timeout well inside that. The second address is
    ``0.0.0.0`` on a port nothing listens on: Linux and macOS connect it to
    127.0.0.1, which refuses at once, and Windows refuses the address itself
    (WSAEADDRNOTAVAIL), where a refused 127.0.0.1 would take about 2 s."""
    import signalgate_oss._http as http

    monkeypatch.setattr(http, "_MIN_ADDRESS_SHARE_S", 0.5)
    hole = Blackhole()
    closed = Blackhole()
    port = closed.port
    closed.close()
    try:
        host = names.add([hole.address, ("0.0.0.0", port)])
        c, _ = client(f"http://{host}:{hole.port}", check_timeout_ms=2000, fail_open=False)
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            c.check(sample_event())
        assert 1.0 <= time.monotonic() - start <= 1.4
    finally:
        hole.close()


@needs_a_held_ipv6_connect
@needs_a_held_connect
@needs_ipv6
def test_a_halt_during_the_race_ends_it_and_closes_both_sockets(names, monkeypatch):
    """With both families connecting ([::1, 127.0.0.1], both dropping SYNs),
    a Halt ends the connect within 100 ms, as a cut, and every socket of the
    race is closed."""
    from signalgate_oss._http import _Attempt, _lend, _local, _TrackedHTTPConnection

    v6, v4 = Blackhole("::1"), Blackhole()
    opened: list[socket.socket] = []
    real = _Attempt.connecting

    def connecting(self: _Attempt, sock: socket.socket) -> bool:
        opened.append(sock)
        return real(self, sock)

    monkeypatch.setattr(_Attempt, "connecting", connecting)
    host = names.add([v6.address, v4.address])
    conn = _TrackedHTTPConnection(host, v4.port, timeout=3.0)
    attempt = _Attempt(time.monotonic() + 3.0)
    _local.attempt = attempt
    try:
        _lend(conn)
    finally:
        _local.attempt = None
    out: dict[str, Any] = {}

    def run() -> None:
        try:
            conn.connect()
            out["error"] = None
        except BaseException as exc:
            out["error"] = exc
        out["at"] = time.monotonic()

    worker = threading.Thread(target=run, daemon=True)
    try:
        worker.start()
        assert wait_for(lambda: len(opened) == 2, timeout_s=2.0), opened
        time.sleep(0.05)
        halted = time.monotonic()
        attempt.halt()
        worker.join(1.0)
        assert not worker.is_alive()
        assert isinstance(out["error"], urllib3.exceptions.ConnectTimeoutError), out
        assert out["at"] - halted < 0.1, f"{out['at'] - halted:.3f}s"
        assert {s.family for s in opened} == {socket.AF_INET6, socket.AF_INET}
        assert all(s.fileno() == -1 for s in opened), opened
        assert attempt.finish() == "halt"
    finally:
        conn.close()
        v6.close()
        v4.close()
