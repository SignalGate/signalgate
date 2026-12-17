"""Hardening guarantees of the client, one test each, every one through the
real transport against a local stub."""

from __future__ import annotations

import gzip
import json
import logging
import math
import os
import socket
import threading
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from types import MappingProxyType
from typing import Any

import pytest
import urllib3.exceptions

from signalgate_oss import (
    BASE_URL_HINT,
    MAX_ANSWER_BYTES,
    Client,
    ConfigError,
    HttpTransport,
    NetworkError,
    ServerError,
)

from ._contract import dropped
from ._stub import (
    HELD_CONNECT_REASON,
    TEST_CHECK_ID,
    Addresses,
    Blackhole,
    RawStub,
    accepted,
    answer,
    check_or_log,
    client_gone,
    closed_port_url,
    dribble,
    error_answer,
    full_queue_holds_a_connect,
    hold,
    verdict,
)
from .conftest import TEST_API_KEY, new_logger, sample_event, wait_for


def test_custom_is_copied_at_the_call(stub, client):
    """One custom dict reused and changed across 200 log() calls: each event
    is encoded when log() is called, so every delivered body carries the
    value the dict (and its nested dict) held at its call, never a later
    one."""
    s = stub(lambda h, req, n: accepted(h, req))
    c, _ = client(s.url)
    custom: dict[str, Any] = {"n": 0, "nested": {"n": 0}}
    for i in range(200):
        custom["n"] = i
        custom["nested"]["n"] = i
        c.log(sample_event(custom=custom))
    custom["n"] = -1
    custom["nested"]["n"] = -1
    c.close(timeout_s=10.0)
    seen = set()
    for r in s.requests():
        body = json.loads(r.body)["custom"]
        assert body["n"] == body["nested"]["n"], body
        assert body["n"] not in seen
        seen.add(body["n"])
    assert seen == set(range(200))


def _circular() -> dict[str, Any]:
    d: dict[str, Any] = {}
    d["self"] = d
    return d


def _deep() -> list[Any]:
    v: list[Any] = []
    for _ in range(100_000):
        v = [v]
    return v


class _ExplodingMapping(dict):  # type: ignore[type-arg]
    def __iter__(self):  # type: ignore[no-untyped-def]
        raise RuntimeError("boom")

    def keys(self):  # type: ignore[no-untyped-def]
        raise RuntimeError("boom")


_PLUS_FIVE = timezone(timedelta(hours=5))

BAD_EVENTS: dict[str, Any] = {
    "no user_id": sample_event(user_id=""),
    "no ip": sample_event(ip=""),
    "no method": sample_event(method=""),
    "user_id None": sample_event(user_id=None),
    "user_id an int": sample_event(user_id=123),
    "ip bytes": sample_event(ip=b"203.0.113.42"),
    "user_id a lone surrogate": sample_event(user_id="u\ud800"),
    "envelope an int": sample_event(envelope=7),
    "envelope a lone surrogate": sample_event(envelope="sgo1.\udc80"),
    "timestamp naive": sample_event(timestamp=datetime(2026, 4, 1, 13, 8, 50)),
    "timestamp an int": sample_event(timestamp=1745251200000),
    "timestamp empty": sample_event(timestamp=""),
    "timestamp a date": sample_event(timestamp=date(2026, 4, 1)),
    "timestamp before year 1 in UTC": sample_event(timestamp=datetime(1, 1, 1, tzinfo=_PLUS_FIVE)),
    "custom a list": sample_event(custom=[1, 2]),
    "custom a string": sample_event(custom="plan=pro"),
    "custom a set": sample_event(custom={"tags": {"a", "b"}}),
    "custom bytes": sample_event(custom={"raw": b"\x00"}),
    "custom an object": sample_event(custom={"o": object()}),
    "custom a Decimal": sample_event(custom={"d": Decimal("1.5")}),
    "custom NaN": sample_event(custom={"x": math.nan}),
    "custom +Inf": sample_event(custom={"x": math.inf}),
    "custom circular": sample_event(custom=_circular()),
    "custom an int key": sample_event(custom={1: "a", "1": "b"}),
    "custom a nested tuple key": sample_event(custom={"n": {("a",): 1}}),
    "custom nested too deeply": sample_event(custom={"v": _deep()}),
    "custom a mapping that raises": sample_event(custom=_ExplodingMapping(a=1)),
    "not an Event (dict)": {"user_id": "u", "ip": "203.0.113.42", "method": "login"},
    "not an Event (None)": None,
}


@pytest.mark.parametrize("name", sorted(BAD_EVENTS))
def test_bad_events_are_refused(name, stub, client):
    """check() refuses an event it cannot send with ConfigError (never a raw
    TypeError, ValueError or UnicodeError) and no request; log() drops it as
    invalid_event with one WARNING and never raises."""
    ev = BAD_EVENTS[name]
    s = stub(check_or_log)
    c, logs = client(s.url)
    with pytest.raises(ConfigError) as exc_info:
        c.check(ev)
    assert type(exc_info.value) is ConfigError
    assert c.log(ev) is None
    m = c.metrics()
    assert m.get("log_dropped_total", reason="invalid_event") == 1
    assert logs.count(logging.WARNING) == 1
    c.close(timeout_s=1.0)
    assert s.count() == 0


def test_good_edge_events_are_sent(stub, client):
    """What the refusals must not catch: a mapping proxy, tuples (sent as
    arrays), booleans, None values, a str subclass, an aware datetime with
    microseconds."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    ev = sample_event(
        custom=MappingProxyType(
            {"t": (1, 2), "b": True, "z": None, "s": type("S", (str,), {})("x")}
        ),
        timestamp=datetime(2026, 4, 1, 18, 8, 50, 999999, tzinfo=_PLUS_FIVE),
    )
    assert c.check(ev).action == "block"
    body = json.loads(s.requests()[0].body)
    assert body["custom"] == {"t": [1, 2], "b": True, "z": None, "s": "x"}
    assert body["timestamp"] == "2026-04-01T13:08:50.999Z"


def test_log_without_envelope_is_sent(stub, client):
    """log() of an event without an envelope never raises and is sent with no
    envelope member."""
    s = stub(lambda h, req, n: accepted(h, req))
    c, _ = client(s.url)
    c.log(sample_event(envelope=None))
    assert wait_for(lambda: s.count() == 1)
    assert "envelope" not in json.loads(s.requests()[0].body)


@pytest.mark.parametrize(
    "options",
    [
        {"check_timeout_ms": 0},
        {"check_timeout_ms": -1},
        {"log_timeout_ms": 0},
        {"log_timeout_ms": -5},
        {"log_max_retries": -1},
        {"log_retry_base_ms": -1},
        {"log_queue_capacity": 0},
        {"log_queue_capacity": -1},
        {"check_timeout_ms": True},
        {"check_timeout_ms": 1.5},
        {"log_timeout_ms": "1000"},
        {"fail_open": "yes"},
    ],
    ids=lambda o: ",".join(f"{k}={v!r}" for k, v in o.items()),
)
def test_timeouts_below_one_millisecond_are_refused(options):
    """Timeouts below 1 ms are refused, as are negative retry counts and
    bases, a queue capacity below 1 and options of the wrong type."""
    logger, logs = new_logger()
    with pytest.raises(ConfigError):
        Client("http://localhost:8080", TEST_API_KEY, logger=logger, **options)
    assert logs.records == []


def test_smallest_valid_options_are_taken():
    logger, _ = new_logger()
    c = Client(
        "http://localhost:8080",
        TEST_API_KEY,
        logger=logger,
        check_timeout_ms=1,
        log_timeout_ms=1,
        log_max_retries=0,
        log_retry_base_ms=0,
        log_queue_capacity=1,
    )
    c.close(timeout_s=0.5)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_is_never_followed(status, stub, client):
    """For every redirect status check() raises REDIRECT_REFUSED with the hint
    and log() drops the event as rejected; the redirect's target (another
    server) receives nothing, so the bearer key is never forwarded."""
    other = stub(lambda h, req, n: verdict(h, req, "block"))
    s = stub(
        lambda h, req, n: answer(
            h, status, {"Location": other.url + req.path, "Content-Length": "0"}, ""
        )
    )
    c, _ = client(s.url, log_retry_base_ms=1)
    with pytest.raises(ServerError) as exc_info:
        c.check(sample_event())
    e = exc_info.value
    assert (e.status_code, e.code, e.hint) == (status, "REDIRECT_REFUSED", BASE_URL_HINT)
    assert other.url not in str(e)
    c.log(sample_event())
    assert wait_for(lambda: dropped(c.metrics()) == 1)
    assert c.metrics().get("log_dropped_total", reason="rejected") == 1
    assert s.count() == 2
    assert other.count() == 0


_GZIP_MIB = gzip.compress(b"\0" * (1 << 20), 9)  # one member: 1 MiB of zeros


def _redirect_answer(kind: str):
    """A 307 with a Location (the shape requests would follow) and a body that
    must not be read past the cap: endless on a kept-alive connection (a
    Content-Length of 1 TiB), endless until the close, or gzip members that
    inflate to 400 MiB."""

    def handle(h, req, n):
        head = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:9/elsewhere\r\n"
        if kind == "gzip":
            body = _GZIP_MIB * 400
            h.wfile.write(
                head
                + b"Content-Encoding: gzip\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
            )
            try:
                h.wfile.write(body)
                h.wfile.flush()
            except OSError:
                pass
            hold(h)
            return
        if kind == "keep-alive":
            head += b"Content-Length: " + str(1 << 40).encode() + b"\r\n\r\n"
        else:
            head += b"Connection: close\r\n\r\n"
        h.wfile.write(head)
        chunk = b"x" * (32 * 1024)
        try:
            while not h.stub.quit.is_set() and not client_gone(h):
                h.wfile.write(chunk)
        except OSError:
            pass
        h.close_connection = True

    return handle


def _in_thread(fn, timeout_s):
    """Run ``fn`` on a daemon thread; return (finished, its result or error,
    seconds taken). A call that never returns cannot hang the suite."""
    out: dict[str, Any] = {}

    def run():
        start = time.monotonic()
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 (handed back to the test)
            out["value"] = exc
        out["elapsed"] = time.monotonic() - start

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout_s)
    return not t.is_alive(), out.get("value"), out.get("elapsed")


@pytest.mark.parametrize("kind", ["keep-alive", "close", "gzip"])
def test_redirect_body_is_capped_and_never_inflated(kind, stub, client):
    """A 3xx with a Location is read like any other answer (requests would
    otherwise read and inflate its whole body before the client sees it): an
    endless or compressed redirect body still gives REDIRECT_REFUSED at once,
    with at most 64 KiB + 1 bytes read and nothing inflated."""
    s = stub(_redirect_answer(kind))
    c, _ = client(s.url, check_timeout_ms=1000)
    done, value, elapsed = _in_thread(lambda: c.check(sample_event()), 3.0)
    assert done, "check() did not return on a 307 with an endless or compressed body"
    assert isinstance(value, ServerError), value
    assert (value.status_code, value.code, value.hint) == (307, "REDIRECT_REFUSED", BASE_URL_HINT)
    assert elapsed < 1.0, f"check() took {elapsed:.3f}s with a 1000 ms timeout"

    tr = HttpTransport(TEST_API_KEY, "ua-test/0.0")
    try:
        done, resp, _ = _in_thread(
            lambda: tr.post(s.url + "/v1/check", b"{}", timeout_ms=1000, request_id="rid-1"),
            3.0,
        )
    finally:
        tr.close()
    assert done
    assert (resp.status_code, resp.truncated, resp.body) == (307, True, None), resp


def test_redirect_body_is_returned_as_sent(stub):
    """A compressed 3xx body under the cap comes back as the bytes on the wire,
    never inflated (40 gzip members: 42 KB sent, 40 MiB inflated)."""
    body = _GZIP_MIB * 40
    assert len(body) < MAX_ANSWER_BYTES
    s = stub(
        lambda h, req, n: answer(
            h,
            307,
            {"Location": "http://127.0.0.1:9/elsewhere", "Content-Encoding": "gzip"},
            body,
        )
    )
    tr = HttpTransport(TEST_API_KEY, "ua-test/0.0")
    try:
        resp = tr.post(s.url + "/v1/check", b"{}", timeout_ms=2000, request_id="rid-1")
    finally:
        tr.close()
    assert (resp.status_code, resp.truncated, resp.body_error) == (307, False, None)
    assert resp.body == body


def test_log_drops_a_redirect_with_an_endless_body_as_rejected(stub, client):
    """log() against a 307 whose body never ends drops each event as rejected
    at once (not at its 300 ms deadline); the worker lives on, and close()
    ends it."""
    s = stub(_redirect_answer("close"))
    c, _ = client(s.url, log_timeout_ms=300, log_retry_base_ms=1)
    c.log(sample_event())
    c.log(sample_event())
    assert wait_for(lambda: dropped(c.metrics()) == 2, timeout_s=0.4), c.metrics().snapshot_flat()
    m = c.metrics()
    assert m.get("log_dropped_total", reason="rejected") == 2, m.snapshot_flat()
    worker = c._log_worker._thread  # type: ignore[attr-defined]
    assert worker.is_alive()
    c.close(timeout_s=0.5)
    worker.join(1.0)
    assert not worker.is_alive()
    assert s.count() == 2


def test_log_backoff_is_interrupted_by_close(stub, client):
    """An event waiting out a 10 s backoff is dropped as closed when close()'s
    200 ms deadline passes; close() returns in time and no attempt follows."""
    s = stub(lambda h, req, n: error_answer(h, req, 503, "INTERNAL_ERROR", "down"))
    c, _ = client(s.url, log_retry_base_ms=10_000)
    c.log(sample_event())
    assert wait_for(lambda: s.count() == 1)
    start = time.monotonic()
    c.close(timeout_s=0.2)
    assert time.monotonic() - start < 0.2 + 0.3
    m = c.metrics()
    assert m.get("log_dropped_total", reason="closed") == 1, m.snapshot_flat()
    assert m.get("log_dropped_total", reason="retry_exhausted") == 0
    time.sleep(0.3)
    assert s.count() == 1


def test_close_aborts_the_attempt_in_flight(stub, client):
    """A server that never answers holds one event; close(100 ms) returns in
    time and counts it, with the queued rest, as closed."""
    s = stub(lambda h, req, n: hold(h))
    c, _ = client(s.url, log_timeout_ms=5000)
    for _ in range(5):
        c.log(sample_event())
    assert wait_for(lambda: s.count() == 1)
    start = time.monotonic()
    c.close(timeout_s=0.1)
    assert time.monotonic() - start < 0.1 + 0.3
    m = c.metrics()
    assert m.get("log_dropped_total", reason="closed") == 5, m.snapshot_flat()
    assert s.count() == 1


def _endless(status: int):
    def handle(h, req, n):
        h.send_response_only(status)
        h.send_header("Content-Type", "application/json")
        h.end_headers()
        h.wfile.write(
            (
                '{"ok":true,"data":{"check_id":"' + TEST_CHECK_ID + '","action":"block","pad":"'
            ).encode()
        )
        chunk = b"x" * (32 * 1024)
        try:
            while not h.stub.quit.is_set() and not client_gone(h):
                h.wfile.write(chunk)
        except OSError:
            pass
        h.close_connection = True

    return handle


def test_answer_body_is_capped(stub, client):
    """At most 64 KiB of an answer is read: an answer that never ends is cut
    at the cap at once (a 2xx is malformed and fails open; a 4xx raises with
    no code), instead of being read until the timeout."""
    s = stub(_endless(200))
    c, logs = client(s.url, check_timeout_ms=5000)
    start = time.monotonic()
    r = c.check(sample_event())
    assert r.failed_open and not r.is_block()
    assert time.monotonic() - start < 2.0
    assert logs.failed_open() == ["MalformedResponse"]

    s4 = stub(_endless(400))
    c4, _ = client(s4.url, check_timeout_ms=5000)
    with pytest.raises(ServerError) as exc_info:
        c4.check(sample_event())
    assert (exc_info.value.status_code, exc_info.value.code) == (400, "")

    tr = HttpTransport(TEST_API_KEY, "ua-test/0.0")
    try:
        resp = tr.post(s.url + "/v1/check", b"{}", timeout_ms=3000, request_id="rid-1")
    finally:
        tr.close()
    assert (resp.status_code, resp.truncated, resp.body, resp.body_error) == (200, True, None, None)
    assert MAX_ANSWER_BYTES == 65536


_VERDICT = ('{"ok":true,"data":{"check_id":"' + TEST_CHECK_ID + '","action":"block"}}').encode()


def test_dribbling_body_fails_open_within_the_timeout(stub, client):
    """The check deadline covers the answer's body: a server that sends a
    200's headers and then the body a byte every 20 ms (each socket read
    succeeds, so a per-read timeout never fires) makes check() fail open as a
    timeout within the 200 ms timeout plus 100 ms."""

    def handle(h, req, n):
        h.send_response_only(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(_VERDICT)))
        h.end_headers()
        h.wfile.flush()
        dribble(h, _VERDICT, 0.02)

    s = stub(handle)
    c, logs = client(s.url, check_timeout_ms=200)
    start = time.monotonic()
    r = c.check(sample_event())
    elapsed = time.monotonic() - start
    assert r.failed_open and not r.is_block(), r
    assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
    assert logs.failed_open() == ["TimeoutError"]


def test_dribbling_headers_fail_open_within_the_timeout(stub, client):
    """The deadline also covers the wait for the status line and headers: a
    server that sends them a byte every 20 ms makes check() fail open within
    the timeout plus 100 ms."""
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(_VERDICT)).encode()
        + b"\r\n\r\n"
        + _VERDICT
    )
    s = stub(lambda h, req, n: dribble(h, head, 0.02))
    c, logs = client(s.url, check_timeout_ms=200)
    start = time.monotonic()
    r = c.check(sample_event())
    elapsed = time.monotonic() - start
    assert r.failed_open and not r.is_block(), r
    assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
    assert logs.failed_open() == ["TimeoutError"]


def _close_framed(framing: str, status: bytes = b"200 OK", endless: bool = False, sent=None):
    """An answer that ends its connection (http.client drops ``conn.sock`` as
    soon as its headers are read) with a body dribbled a byte every 20 ms:
    ``close`` (HTTP/1.1, Connection: close, a Content-Length), ``http10``
    (HTTP/1.0, a Content-Length) or ``eof`` (HTTP/1.1, no Content-Length: the
    body ends with the connection)."""

    def handle(h, req, n):
        if framing == "http10":
            head = b"HTTP/1.0 " + status + b"\r\nContent-Length: %d\r\n" % len(_VERDICT)
        elif framing == "close":
            head = b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n"
            head += b"Content-Length: %d\r\n" % len(_VERDICT)
        else:
            head = b"HTTP/1.1 " + status + b"\r\n"
        h.wfile.write(head + b"Content-Type: application/json\r\n\r\n")
        h.wfile.flush()
        if sent is not None:
            sent.set()
        dribble(h, _VERDICT * (1000 if endless else 1), 0.02)

    return handle


@pytest.mark.parametrize("framing", ["close", "http10", "eof", "reused then close"])
def test_dribbling_close_framed_body_fails_open_within_the_timeout(framing, stub, client):
    """The deadline cuts the body of an answer that ends its connection, on a
    new connection or on a kept-alive one: a 200's body dribbled a byte every
    20 ms makes check() fail open within the 200 ms timeout plus 100 ms."""
    dribbled = _close_framed(framing.removeprefix("reused then "))

    def handle(h, req, n):
        if framing.startswith("reused") and n == 1:
            verdict(h, req, "block")
        else:
            dribbled(h, req, n)

    s = stub(handle)
    c, logs = client(s.url, check_timeout_ms=200)
    if framing.startswith("reused"):
        assert c.check(sample_event()).action == "block"
    start = time.monotonic()
    r = c.check(sample_event())
    elapsed = time.monotonic() - start
    assert r.failed_open and not r.is_block(), r
    assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
    assert logs.failed_open() == ["TimeoutError"]
    if framing.startswith("reused"):
        reqs = s.requests()
        assert len(reqs) == 2 and reqs[0].client_port == reqs[1].client_port


@pytest.mark.parametrize("framing", ["close", "http10", "eof"])
def test_close_cuts_a_log_attempt_on_a_close_framed_answer(framing, stub, client):
    """close(100 ms) cuts a log attempt whose answer (a 503 that ends its
    connection) is still dribbling its body, returns in time and counts the
    event closed; the worker is gone."""
    sent = threading.Event()
    s = stub(_close_framed(framing, b"503 Service Unavailable", endless=True, sent=sent))
    c, _ = client(s.url, log_timeout_ms=5000)
    c.log(sample_event())
    assert sent.wait(2.0)
    time.sleep(0.05)  # the client is now reading the body
    worker = c._log_worker._thread  # type: ignore[attr-defined]
    start = time.monotonic()
    c.close(timeout_s=0.1)
    assert time.monotonic() - start < 0.1 + 0.3
    m = c.metrics()
    assert m.get("log_dropped_total", reason="closed") == 1, m.snapshot_flat()
    worker.join(0.5)
    assert not worker.is_alive()
    assert s.count() == 1


def _tls_dribble(conn: socket.socket, raw: RawStub) -> None:
    """Read the ClientHello, then answer with the header of a 16 KiB TLS
    handshake record and its body a byte every 20 ms, for up to 5 s."""
    hello = conn.recv(4096)
    raw.hello = hello  # type: ignore[attr-defined]
    conn.sendall(b"\x16\x03\x03\x40\x00")
    for _ in range(250):
        if raw.quit.is_set():
            return
        conn.sendall(b"\x00")
        time.sleep(0.02)


def test_dribbling_tls_handshake_fails_open_within_the_timeout(client):
    """The deadline covers the TLS handshake, which runs on a socket the
    connection does not show yet: a server that dribbles its handshake makes
    check() fail open within the 200 ms timeout plus 100 ms."""
    raw = RawStub(_tls_dribble)
    try:
        c, logs = client(f"https://127.0.0.1:{raw.port}", check_timeout_ms=200)
        start = time.monotonic()
        r = c.check(sample_event())
        elapsed = time.monotonic() - start
        assert r.failed_open and not r.is_block(), r
        assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
        assert logs.failed_open() == ["TimeoutError"]
        assert getattr(raw, "hello", b"")[:1] == b"\x16"  # a TLS ClientHello
    finally:
        raw.close()


def test_the_ca_bundle_is_loaded_outside_the_deadline(client, monkeypatch):
    """Loading the CA bundle is reported to take hundreds of ms with the
    OpenSSL 3.0 of some python.org builds for Windows (CPython gh-95031), and
    nothing interrupts it: a client of an https server loads it when it is
    made, so with a load of 400 ms the
    dribbled handshake still fails open within the 200 ms timeout plus 100
    ms, and no call loads it."""
    import ssl

    import requests.adapters

    import signalgate_oss._http as http

    loads: list[float] = []
    load = ssl.SSLContext.load_verify_locations

    def slow_load(self, *args, **kwargs):
        loads.append(time.monotonic())
        time.sleep(0.4)
        return load(self, *args, **kwargs)

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", slow_load)
    monkeypatch.setattr(http, "_tls_contexts", {})
    # requests 2.32.0 to 2.32.4 load the bundle themselves, at import.
    made = 0 if getattr(requests.adapters, "_preloaded_ssl_context", None) is not None else 1
    raw = RawStub(_tls_dribble)
    try:
        c, _ = client(f"https://127.0.0.1:{raw.port}", check_timeout_ms=200)
        assert len(loads) == made  # when the client was made
        start = time.monotonic()
        r = c.check(sample_event())
        elapsed = time.monotonic() - start
        assert r.failed_open and not r.is_block(), r
        assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
        assert len(loads) == made, "a call loaded the CA bundle"
        assert getattr(raw, "hello", b"")[:1] == b"\x16"
    finally:
        raw.close()


def test_the_ca_bundle_is_preloaded_only_where_a_connection_uses_it(monkeypatch):
    """preload_tls loads requests' default bundle once, and nothing where no
    connection would use it: under requests 2.32.0 to 2.32.4, which hand the
    pools a context of their own, and with REQUESTS_CA_BUNDLE or
    CURL_CA_BUNDLE set, which replace the default bundle."""
    import ssl

    import requests.adapters

    import signalgate_oss._http as http

    loads: list[object] = []
    load = ssl.SSLContext.load_verify_locations

    def counted(self, *args, **kwargs):
        loads.append(args)
        return load(self, *args, **kwargs)

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", counted)
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setattr(requests.adapters, "_preloaded_ssl_context", object(), raising=False)
    monkeypatch.setattr(http, "_tls_contexts", {})
    http.preload_tls()
    assert loads == [] and http._tls_contexts == {}, "loaded beside requests' own context"

    monkeypatch.setattr(requests.adapters, "_preloaded_ssl_context", None, raising=False)
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.setenv(name, "/elsewhere/bundle.pem")
        http.preload_tls()
        assert loads == [] and http._tls_contexts == {}, f"loaded with {name} set"
        monkeypatch.delenv(name)

    http.preload_tls()
    http.preload_tls()
    assert len(loads) == 1 and list(http._tls_contexts) == [http.DEFAULT_CA_BUNDLE_PATH]


def test_the_preloaded_context_serves_only_the_default_settings(monkeypatch):
    """The preloaded context serves a connection that verifies against the
    preloaded bundle with urllib3's defaults, and no other: another bundle, a
    CA directory, no verification, a client certificate, a context of its own
    or an https proxy leave the connection to urllib3."""
    from urllib3.util.url import parse_url

    import signalgate_oss._http as http
    from signalgate_oss._http import _preloaded_context, _TrackedHTTPSConnection

    context = http._urllib3_ssl.create_urllib3_context()
    monkeypatch.setattr(http, "_tls_contexts", {"bundle.pem": context})

    def conn(**settings):
        c = _TrackedHTTPSConnection("127.0.0.1", 443)
        c.cert_reqs, c.ca_certs = "CERT_REQUIRED", "bundle.pem"
        for name, value in settings.items():
            setattr(c, name, value)
        return c

    assert _preloaded_context(conn()) is context
    assert _preloaded_context(conn(cert_reqs=None)) is context  # urllib3's default
    assert _preloaded_context(conn(proxy=parse_url("http://proxy:3128"))) is context
    for settings in (
        {"ca_certs": "other.pem"},
        {"ca_certs": None},
        {"ca_cert_dir": "/etc/ssl/certs"},
        {"cert_reqs": "CERT_NONE"},
        {"cert_file": "client.pem"},
        {"ssl_context": object()},
        {"assert_fingerprint": "00" * 32},
        {"proxy": parse_url("https://proxy:3128")},
    ):
        assert _preloaded_context(conn(**settings)) is None, settings

    # The class urllib3 builds its contexts from, replaced after the preload
    # (as truststore.inject_into_ssl does): the connection is left to urllib3.
    class Injected(http._urllib3_ssl.SSLContext):
        pass

    monkeypatch.setattr(http._urllib3_ssl, "SSLContext", Injected)
    assert _preloaded_context(conn()) is None


def test_a_connection_that_reconnects_uses_the_preloaded_context_again(monkeypatch):
    """The swap is undone after each connect, so a connection urllib3
    connects again (after the server closed it) still verifies against the
    preloaded bundle and loads nothing."""
    import ssl

    import signalgate_oss._http as http

    monkeypatch.setattr(http, "_tls_contexts", {})
    monkeypatch.setattr("requests.adapters._preloaded_ssl_context", None, raising=False)
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)
    http.preload_tls()
    loads: list[object] = []
    load = ssl.SSLContext.load_verify_locations

    def counted(self, *args, **kwargs):
        loads.append(args)
        return load(self, *args, **kwargs)

    def counted_default(self, *args, **kwargs):
        loads.append("default")

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", counted)
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", counted_default)
    raw = RawStub(lambda conn, raw: conn.recv(4096))
    try:
        c = http._TrackedHTTPSConnection(
            "127.0.0.1", raw.port, cert_reqs="CERT_REQUIRED", ca_certs=http.DEFAULT_CA_BUNDLE_PATH
        )
        for _ in range(2):
            try:
                c.connect()
            except Exception:
                pass  # the stub closes before any handshake answer
            c.close()
            assert c.ca_certs == http.DEFAULT_CA_BUNDLE_PATH and c.ssl_context is None
        assert loads == []
    finally:
        raw.close()


def test_log_attempt_deadline_covers_the_body(stub, client):
    """A log attempt's timeout covers the body too, and a 2xx counts as sent
    whatever its body: a 202 whose body stalls is sent after one attempt,
    with no drop and no retry."""

    def handle(h, req, n):
        h.send_response_only(202)
        h.send_header("Content-Length", "11")
        h.end_headers()
        h.wfile.write(b'{"ok"')
        h.wfile.flush()
        hold(h)

    s = stub(handle)
    c, _ = client(s.url, log_timeout_ms=100)
    c.log(sample_event())
    assert wait_for(lambda: s.count() == 1)
    c.close(timeout_s=1.0)
    assert dropped(c.metrics()) == 0, c.metrics().snapshot_flat()
    assert s.count() == 1


def test_proxy_from_environment(stub, client, monkeypatch):
    """The client honours HTTP_PROXY and NO_PROXY: built for a host that does
    not resolve, it reaches the server through the proxy given in HTTP_PROXY
    (the absolute URL and the bearer key arrive there), and goes direct
    (failing open, the proxy unasked) when the host is in NO_PROXY."""
    seen: list[Any] = []

    def proxy_handle(h, req, n):
        seen.append(req)
        verdict(h, req, "block")

    proxy = stub(proxy_handle)
    monkeypatch.setenv("HTTP_PROXY", proxy.url)
    monkeypatch.setenv("NO_PROXY", "")
    c, _ = client("http://signalgate-proxy-test.invalid:8080", check_timeout_ms=2000)
    assert c.check(sample_event()).action == "block"
    assert len(seen) == 1
    assert seen[0].path == "http://signalgate-proxy-test.invalid:8080/v1/check"
    assert seen[0].header("Authorization") == f"Bearer {TEST_API_KEY}"

    monkeypatch.setenv("NO_PROXY", "signalgate-proxy-test.invalid")
    c2, _ = client("http://signalgate-proxy-test.invalid:8080", check_timeout_ms=2000)
    assert c2.check(sample_event()).failed_open
    assert len(seen) == 1


def test_netrc_never_replaces_the_bearer(stub, client, monkeypatch, tmp_path):
    """requests reads ~/.netrc (or $NETRC) and puts its credentials for the
    host in Authorization; the client's bearer key must win."""
    s = stub(check_or_log)
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login someone password not-the-key\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    c, _ = client(s.url)
    c.check(sample_event())
    assert s.requests()[0].header("Authorization") == f"Bearer {TEST_API_KEY}"


def test_connections_are_reused(stub, client):
    """A fully read answer returns its connection to the pool: consecutive
    calls reuse one connection."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    for _ in range(3):
        c.check(sample_event())
    ports = {r.client_port for r in s.requests()}
    assert len(ports) == 1, ports


def test_a_cut_connection_is_not_reused(stub, client):
    """After an attempt the deadline cut, the next call opens a fresh
    connection and gets its answer."""

    def handle(h, req, n):
        if n == 1:
            hold(h)
        else:
            verdict(h, req, "block")

    s = stub(handle)
    c, _ = client(s.url, check_timeout_ms=100)
    assert c.check(sample_event()).failed_open
    assert c.check(sample_event()).action == "block"
    reqs = s.requests()
    assert len(reqs) == 2 and reqs[0].client_port != reqs[1].client_port


def test_deadline_thread_ends_with_close(stub):
    """The deadline thread of a client's own transport stops at close()."""
    s = stub(check_or_log)
    logger, _ = new_logger()
    c = Client(s.url, TEST_API_KEY, logger=logger)
    c.check(sample_event())
    thread = c._transport._watchdog._thread  # type: ignore[attr-defined]
    assert thread is not None and thread.is_alive()
    c.close(timeout_s=1.0)
    thread.join(1.0)
    assert not thread.is_alive()


def test_socket_shutdown_is_harmless_on_a_closed_socket():
    from signalgate_oss._http import _shutdown

    class Conn:
        sock = socket.socket()

    Conn.sock.close()
    _shutdown(Conn())
    _shutdown(object())


def test_dribbling_proxy_fails_open_within_the_timeout(stub, client, monkeypatch):
    """The deadline holds through an HTTP proxy too (the proxy's pools are
    tracked like the direct ones)."""

    def handle(h, req, n):
        h.send_response_only(200)
        h.send_header("Content-Length", str(len(_VERDICT)))
        h.end_headers()
        h.wfile.flush()
        dribble(h, _VERDICT, 0.02)

    proxy = stub(handle)
    monkeypatch.setenv("HTTP_PROXY", proxy.url)
    monkeypatch.setenv("NO_PROXY", "")
    c, _ = client("http://signalgate-proxy-test.invalid:8080", check_timeout_ms=200)
    start = time.monotonic()
    r = c.check(sample_event())
    elapsed = time.monotonic() - start
    assert r.failed_open and proxy.count() == 1, r
    assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"


def _shut_down(a: socket.socket, b: socket.socket) -> bool:
    """Whether ``a``, one end of the socket pair ``a``-``b``, was shut down:
    its peer ``b`` then reads the end of the stream. (A send from ``b`` is no
    probe: Linux refuses it with EPIPE once ``a`` stopped receiving, and on
    Windows, whose socket pair is a TCP connection, the data that reaches
    ``a`` resets it.)"""
    b.settimeout(2.0)
    try:
        return b.recv(1) == b""
    except TimeoutError:
        return False


def _untouched(a: socket.socket, b: socket.socket) -> bool:
    """Whether the socket pair ``a``-``b`` still carries data both ways."""
    a.settimeout(2.0)
    b.settimeout(2.0)
    try:
        b.sendall(b"x")
        a.sendall(b"y")
        return a.recv(1) == b"x" and b.recv(1) == b"y"
    except OSError:
        return False


def test_a_late_cut_never_reaches_a_returned_connection():
    """A cut of an attempt whose connection went back to the pool (where
    another call may already use it) leaves that connection alone; a cut
    while the connection is lent shuts its socket down."""
    from signalgate_oss._http import _Attempt, _lend, _local, _opened, _take_back

    class Conn:
        def __init__(self, sock: socket.socket | None) -> None:
            self.sock = sock

    # How the connection is lent and what happens before the cut:
    #   returned  - a kept-alive connection, back in the pool: no cut reaches it;
    #   lent      - a kept-alive connection, still lent: the cut shuts it down;
    #   dropped   - http.client dropped conn.sock (an answer that ends the
    #               connection) while the body is still read: the cut still
    #               shuts the socket down, through the attempt's own descriptor;
    #   opened    - a new connection reports the socket it opened: the same.
    for case in ("returned", "lent", "dropped", "opened"):
        a, b = socket.socketpair()
        try:
            conn = Conn(None if case == "opened" else a)
            attempt = _Attempt(time.monotonic() + 60)
            _local.attempt = attempt
            try:
                _lend(conn)
            finally:
                _local.attempt = None
            if case == "opened":
                _opened(conn, a)
                conn.sock = a
            own = attempt._sock  # type: ignore[attr-defined]
            assert own is not None and own.fileno() != a.fileno(), case
            if case == "returned":
                _take_back(conn)
                assert own.fileno() == -1, "the attempt's descriptor stays open after detach"
            if case == "dropped":
                conn.sock = None
            attempt.cut("deadline")
            if case == "returned":
                assert _untouched(a, b), case
            else:
                assert _shut_down(a, b), case
            assert attempt.finish() == "deadline"
            assert own.fileno() == -1, "the attempt's descriptor stays open after finish"
        finally:
            a.close()
            b.close()


def test_a_cut_before_the_socket_exists_lands_when_it_opens():
    """A deadline that passes while the connection is still connecting shuts
    the socket down as soon as the connection reports it."""
    from signalgate_oss._http import _Attempt, _lend, _local, _opened

    class Conn:
        sock = None

    a, b = socket.socketpair()
    try:
        conn = Conn()
        attempt = _Attempt(time.monotonic() + 60)
        _local.attempt = attempt
        try:
            _lend(conn)
        finally:
            _local.attempt = None
        attempt.cut("deadline")
        _opened(conn, a)
        assert _shut_down(a, b)
        attempt.finish()
        c, d = socket.socketpair()
        try:
            _opened(conn, c)  # after finish: ignored
            assert _untouched(c, d)
        finally:
            c.close()
            d.close()
    finally:
        a.close()
        b.close()


# ---------------------------------------------------------------------------
# The connect phase under the one deadline: name resolution, every address of
# the name, and a cut while connecting. Made-up host names resolve through an
# injected getaddrinfo (the seam urllib3 and the client both call); the
# connects themselves are real, to loopback listeners. A test that connects
# to a Blackhole skips on a host that resets a connect to a full accept
# queue.
# ---------------------------------------------------------------------------

needs_a_held_connect = pytest.mark.skipif(
    not full_queue_holds_a_connect("127.0.0.1"), reason=HELD_CONNECT_REASON
)


def _port(url: str) -> int:
    return int(url.rsplit(":", 1)[1])


@needs_a_held_connect
@pytest.mark.parametrize("shape", ["two listeners", "one listener four times"])
def test_connect_over_several_addresses_fails_open_within_the_timeout(shape, names, client):
    """Every address of the name drops the SYN: check() fails open within the
    200 ms timeout plus 100 ms, however many addresses the name has (each
    address no longer gets the whole budget in turn)."""
    holes = [Blackhole(), Blackhole()] if shape == "two listeners" else [Blackhole()]
    try:
        addresses = [h.address for h in holes] if len(holes) == 2 else [holes[0].address] * 4
        host = names.add(addresses)
        c, logs = client(f"http://{host}:{holes[0].port}", check_timeout_ms=200)
        start = time.monotonic()
        r = c.check(sample_event())
        elapsed = time.monotonic() - start
        assert r.failed_open and not r.is_block(), r
        assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
        assert logs.failed_open() == ["TimeoutError"]
        assert names.calls[host] == 1
    finally:
        for h in holes:
            h.close()


def _timed_check(c: Client) -> tuple[Any, float]:
    start = time.monotonic()
    r = c.check(sample_event())
    return r, time.monotonic() - start


def test_a_resolver_that_does_not_answer_fails_open_within_the_timeout(names, stub, client):
    """A resolver that holds the name for seconds: each check() fails open
    within the 200 ms timeout plus 100 ms; two checks at the same time share
    one lookup, a check after both gave up starts a fresh one (no one waited
    for the first any more), and once the resolver answers the next check()
    connects."""
    from signalgate_oss._http import _in_flight

    s = stub(check_or_log)
    release = threading.Event()

    def slow() -> Addresses:
        release.wait(5.0)
        return [("127.0.0.1", _port(s.url))]

    host = names.add(slow)
    try:
        c, logs = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=200)
        both: list[tuple[Any, float]] = []
        threads = [threading.Thread(target=lambda: both.append(_timed_check(c))) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(2.0)
        assert names.calls[host] == 1
        both.append(_timed_check(c))
        assert names.calls[host] == 2
        assert len(both) == 3
        for r, elapsed in both:
            assert r.failed_open and not r.is_block(), r
            assert elapsed <= 0.2 + 0.1, f"check() took {elapsed:.3f}s with a 200 ms timeout"
        assert logs.failed_open() == ["TimeoutError"] * 3
        assert s.count() == 0
    finally:
        release.set()
    assert wait_for(lambda: not any(key[0] == host for key in list(_in_flight)))
    assert c.check(sample_event()).action == "block"
    assert s.count() == 1


def test_a_lookup_no_one_waits_for_is_forgotten(names, stub, client):
    """A getaddrinfo that stalls 3 s once (one lost query): the check that
    waits for it fails open at its 200 ms timeout, and since no one waits for
    that lookup any more, the next check starts a fresh one and gets the
    verdict instead of waiting for the stalled lookup to return."""
    s = stub(check_or_log)
    release = threading.Event()
    stalled = threading.Event()

    def stall_once() -> Addresses:
        if not stalled.is_set():
            stalled.set()
            release.wait(3.0)
        return [("127.0.0.1", _port(s.url))]

    host = names.add(stall_once)
    try:
        c, _ = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=200)
        r, elapsed = _timed_check(c)
        assert r.failed_open and elapsed <= 0.2 + 0.1, (r, elapsed)
        r, elapsed = _timed_check(c)
        assert r.action == "block" and not r.failed_open, r
        assert elapsed <= 0.2 + 0.1, f"{elapsed:.3f}s"
        assert names.calls[host] == 2
        assert s.count() == 1
    finally:
        release.set()


def test_helper_threads_per_name_are_capped(names, stub, client):
    """A resolver that never answers: each check that gives up leaves a
    lookup no one waits for, so the next starts another, but never more than
    4 are in flight for one name; past the cap a check waits for the newest
    of them (and fails open within its timeout). Once the resolver answers,
    a check connects."""
    from signalgate_oss._http import _MAX_LOOKUPS_PER_NAME, _in_flight

    assert _MAX_LOOKUPS_PER_NAME == 4
    s = stub(check_or_log)
    release = threading.Event()
    lock = threading.Lock()
    active = [0, 0]  # in flight now, most in flight at once

    def held() -> Addresses:
        with lock:
            active[0] += 1
            active[1] = max(active)
        try:
            release.wait(10.0)
        finally:
            with lock:
                active[0] -= 1
        return [("127.0.0.1", _port(s.url))]

    host = names.add(held)
    try:
        c, _ = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=100)
        for i in range(8):
            r, elapsed = _timed_check(c)
            assert r.failed_open and elapsed <= 0.1 + 0.1, (i, r, elapsed)
            assert names.calls[host] == min(i + 1, 4)
        late: list[tuple[Any, float]] = []
        threads = [threading.Thread(target=lambda: late.append(_timed_check(c))) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(2.0)
        assert len(late) == 6 and all(r.failed_open for r, _ in late)
        assert names.calls[host] == 4
        assert active[1] == 4
        assert max(n for key, n in list(_in_flight.items()) if key[0] == host) == 4
    finally:
        release.set()
    assert wait_for(lambda: not any(key[0] == host for key in list(_in_flight)))
    assert active[0] == 0
    assert c.check(sample_event()).action == "block"
    assert names.calls[host] == 5


def test_a_name_that_does_not_resolve_fails_open_as_a_network_error(monkeypatch, client):
    """A resolver error is no timeout: check() fails open at once, with
    NetworkError as its DEBUG line's error_type, and with fail_open=False
    raises one."""
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host == "sg-unknown.test":
            raise socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided, or not known")
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    c, logs = client("http://sg-unknown.test:8080", check_timeout_ms=2000)
    start = time.monotonic()
    assert c.check(sample_event()).failed_open
    assert time.monotonic() - start < 0.5
    assert logs.failed_open() == ["NetworkError"]
    strict, _ = client("http://sg-unknown.test:8080", check_timeout_ms=2000, fail_open=False)
    with pytest.raises(NetworkError, match="gaierror"):
        strict.check(sample_event())


def test_a_refused_address_falls_through_to_the_next(names, stub, client):
    """The addresses of a name are tried in order: a refused first address
    leaves the rest of its 5 s share, and the budget, to the next, which
    answers. Linux and macOS report the refusal at once; Windows only after
    about 2 s of SYN retries, which the 10000 ms budget leaves room for."""
    s = stub(check_or_log)
    host = names.add([("127.0.0.1", _port(closed_port_url())), ("127.0.0.1", _port(s.url))])
    c, _ = client(f"http://{host}:{_port(s.url)}", check_timeout_ms=10000)
    start = time.monotonic()
    assert c.check(sample_event()).action == "block"
    assert time.monotonic() - start < 5.0
    assert s.count() == 1


@pytest.mark.parametrize(
    ("left", "remaining", "share"),
    [(1, 3.0, 3.0), (2, 3.0, 2.0), (2, 10.0, 5.0), (4, 10.0, 2.5), (3, 1.0, 1.0), (2, 0.2, 0.2)],
)
def test_each_address_gets_a_share_of_the_time_left(left, remaining, share):
    """An equal share of the time left per remaining address, at least 2 s
    of it (as Go's dialer), never past the attempt's deadline."""
    from signalgate_oss._http import _address_deadline

    assert _address_deadline(100.0, 100.0 + remaining, left) == pytest.approx(100.0 + share)


@pytest.mark.parametrize(
    "phase", ["resolving", pytest.param("connecting", marks=needs_a_held_connect)]
)
def test_close_cuts_a_log_attempt_that_is_still_connecting(phase, names, client):
    """close(100 ms) cuts a log attempt that is still resolving the name or
    connecting to an address that drops the SYN: it returns in time, the
    event is counted closed and the worker is gone. A resolving attempt is
    cut before the name answers, so it never reaches the address, and a
    closed port stands for it."""
    hole = Blackhole() if phase == "connecting" else None
    address = hole.address if hole is not None else ("127.0.0.1", _port(closed_port_url()))
    release = threading.Event()
    asked = threading.Event()

    def answer() -> Addresses:
        asked.set()
        if phase == "resolving":
            release.wait(5.0)
        return [address, address]

    host = names.add(answer)
    try:
        c, _ = client(f"http://{host}:{address[1]}", log_timeout_ms=3000, log_max_retries=0)
        c.log(sample_event())
        assert asked.wait(2.0)
        time.sleep(0.05)  # the attempt now waits for the name or the handshake
        worker = c._log_worker._thread  # type: ignore[attr-defined]
        start = time.monotonic()
        c.close(timeout_s=0.1)
        assert time.monotonic() - start < 0.1 + 0.3
        m = c.metrics()
        assert m.get("log_dropped_total", reason="closed") == 1, m.snapshot_flat()
        assert m.get("log_dropped_total", reason="retry_exhausted") == 0
        worker.join(0.5)
        assert not worker.is_alive()
    finally:
        release.set()
        if hole is not None:
            hole.close()


def _lent(conn: Any, deadline_s: float) -> Any:
    from signalgate_oss._http import _Attempt, _lend, _local

    attempt = _Attempt(time.monotonic() + deadline_s)
    _local.attempt = attempt
    try:
        _lend(conn)
    finally:
        _local.attempt = None
    return attempt


@needs_a_held_connect
@pytest.mark.parametrize("when", ["before", "during"])
def test_a_cut_ends_a_connect_that_has_not_completed(when):
    """A cut before the connect starts keeps it from starting, and a cut
    during the handshake ends it at once, although the socket's own timeout
    is 3 s (shutdown(2) of a connecting socket ends the wait without an error
    on some systems, so the cut itself is checked)."""
    from signalgate_oss._http import _TrackedHTTPConnection

    hole = Blackhole()
    conn = _TrackedHTTPConnection("127.0.0.1", hole.port, timeout=3.0)
    try:
        attempt = _lent(conn, 3.0)
        if when == "before":
            attempt.cut("halt")
        else:
            threading.Timer(0.1, attempt.halt).start()
        start = time.monotonic()
        with pytest.raises(urllib3.exceptions.ConnectTimeoutError):
            conn.connect()
        elapsed = time.monotonic() - start
        assert elapsed < (0.05 if when == "before" else 0.1 + 0.1), f"{elapsed:.3f}s"
        assert attempt.finish() == "halt"
    finally:
        conn.close()
        hole.close()


def test_the_connect_keeps_urllib3s_socket_options_and_source_address(stub):
    """A lent connection connects with urllib3's default socket options
    (TCP_NODELAY), the options and source address it was given, and a socket
    timeout within what is left of the attempt."""
    from signalgate_oss._http import _TrackedHTTPConnection

    s = stub(check_or_log)
    default = _TrackedHTTPConnection("127.0.0.1", _port(s.url), timeout=2.0)
    given = _TrackedHTTPConnection(
        "127.0.0.1",
        _port(s.url),
        timeout=2.0,
        source_address=("127.0.0.1", 0),
        socket_options=[
            (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
            (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        ],
    )
    try:
        for conn in (default, given):
            attempt = _lent(conn, 1.5)
            conn.connect()
            assert conn.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
            assert 0 < conn.sock.gettimeout() <= 1.5
            assert conn.sock.getpeername()[1] == _port(s.url)
            attempt.finish()
        assert given.sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0
        assert given.sock.getsockname()[0] == "127.0.0.1"
    finally:
        default.close()
        given.close()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
# A fork of a process with threads is the case under test.
@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_a_forked_child_does_not_wait_for_the_parents_lookup(names):
    """A lookup the parent has in flight at a fork, with a thread of the
    parent waiting for it, has no helper thread in the child: the child
    starts its own instead of waiting for it."""
    from signalgate_oss._http import _Attempt, _lookups, _resolve

    release = threading.Event()

    def slow() -> Addresses:
        release.wait(5.0)
        return [("127.0.0.1", 9)]

    host = names.add(slow)
    waiting = threading.Thread(
        target=_resolve, args=(_Attempt(time.monotonic() + 5.0), host, 80, socket.AF_INET)
    )
    try:
        waiting.start()
        assert wait_for(lambda: any(key[0] == host for key in list(_lookups)))
        pid = os.fork()
        if pid == 0:  # the child: report through the exit code only
            code = 1
            try:
                names.table[host] = [("127.0.0.1", 9)]
                child = _resolve(_Attempt(time.monotonic() + 1.0), host, 80, socket.AF_INET)
                code = 0 if child.done and child.result else 2
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        release.set()
        waiting.join(5.0)


def test_a_cut_is_seen_when_the_connect_completes_at_once(monkeypatch):
    """A connect can complete at once (the non-blocking connect returns 0),
    and a cut that came just before it could not shut a socket that was not
    connecting yet: the cut is still seen, and the socket is not used. A
    connect that completes at once with no cut is used, with a socket timeout
    within what is left of the attempt."""
    import signalgate_oss._http as http
    from signalgate_oss._http import _Attempt, _Cut, _race

    class Immediate:
        timeout: float | None = None
        closed = False

        def __init__(self, cut: _Attempt | None) -> None:
            self._cut = cut

        def connect_ex(self, address: Any) -> int:
            if self._cut is not None:
                self._cut.cut("halt")  # lands after the socket joined the race
            return 0

        def fileno(self) -> int:
            return -1

        def settimeout(self, value: float) -> None:
            self.timeout = value

        def close(self) -> None:
            self.closed = True

    class Conn:
        sock = None

    info = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 9))
    attempt = _Attempt(time.monotonic() + 1.0)
    attempt.attach(Conn())
    sock: Any = Immediate(None)
    monkeypatch.setattr(http, "_open_socket", lambda conn, info: sock)
    assert _race(Conn(), attempt, [info], None) is sock
    assert sock.timeout is not None and 0 < sock.timeout <= 1.0 and not sock.closed

    attempt = _Attempt(time.monotonic() + 1.0)
    sock = Immediate(attempt)
    with pytest.raises(_Cut):
        _race(Conn(), attempt, [info], None)
    assert sock.closed and sock.timeout is None
