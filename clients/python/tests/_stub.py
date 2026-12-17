"""A local HTTP stub server, so every test drives the client's real transport.

The stub records every request and answers through a handler function
``handle(h, req, n)``: ``h`` is the request handler (write the answer with
:func:`answer` or by hand), ``req`` the recorded request and ``n`` its
1-based number.
"""

from __future__ import annotations

import functools
import json
import select
import socket
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

TEST_CHECK_ID = "019a7c2e-5b1f-7d3a-9c4e-2f6b8a1d3e57"


@dataclass
class StubRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    header_names: list[str] = field(default_factory=list)
    client_port: int = 0

    def header(self, name: str) -> str | None:
        want = name.lower()
        for k, v in self.headers.items():
            if k.lower() == want:
                return v
        return None


Handle = Callable[["_Handler", StubRequest, int], None]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    stub: Stub  # set on the per-stub subclass

    def do_POST(self) -> None:  # noqa: N802 (the stdlib's name)
        self._serve()

    def do_GET(self) -> None:  # noqa: N802
        self._serve()

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        req = StubRequest(
            method=self.command,
            path=self.path,
            headers={k: v for k, v in self.headers.items()},
            body=body,
            header_names=[k for k in self.headers.keys()],
            client_port=self.client_address[1],
        )
        n = self.stub._record(req)
        try:
            self.stub.handle(self, req, n)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None


class Stub:
    def __init__(self, handle: Handle) -> None:
        self.handle = handle
        self.quit = threading.Event()
        self._lock = threading.Lock()
        self._requests: list[StubRequest] = []
        handler = type("StubHandler", (_Handler,), {"stub": self})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.01,), daemon=True
        )
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def _record(self, req: StubRequest) -> int:
        with self._lock:
            self._requests.append(req)
            return len(self._requests)

    def count(self) -> int:
        with self._lock:
            return len(self._requests)

    def requests(self) -> list[StubRequest]:
        with self._lock:
            return list(self._requests)

    def close(self) -> None:
        self.quit.set()
        self._server.shutdown()
        self._server.server_close()


def answer(h: _Handler, status: int, headers: Mapping[str, str], body: bytes | str) -> None:
    """Write ``status`` with exactly ``headers`` (plus a Content-Length when
    they carry none) and ``body``."""
    data = body.encode("utf-8") if isinstance(body, str) else body
    h.send_response_only(status)
    names = {k.lower() for k in headers}
    for k, v in headers.items():
        h.send_header(k, v)
    if "content-length" not in names:
        h.send_header("Content-Length", str(len(data)))
    h.end_headers()
    h.wfile.write(data)
    h.wfile.flush()


def json_headers(req: StubRequest) -> dict[str, str]:
    return {
        "Content-Type": "application/json; charset=utf-8",
        "X-Request-Id": req.header("X-Request-Id") or "",
    }


def verdict(h: _Handler, req: StubRequest, action: str, envelope_error: str | None = None) -> None:
    """Answer a check with ``action``, echoing the request's X-Request-Id."""
    data: dict[str, Any] = {"check_id": TEST_CHECK_ID, "action": action, "processing_time_us": 812}
    if envelope_error:
        data["envelope_error"] = envelope_error
    answer(h, 200, json_headers(req), json.dumps({"ok": True, "data": data}))


def accepted(h: _Handler, req: StubRequest) -> None:
    """Answer a log with 202."""
    answer(h, 202, json_headers(req), '{"ok":true}')


def error_answer(h: _Handler, req: StubRequest, status: int, code: str, message: str) -> None:
    """Answer ``status`` with a SignalGate error body."""
    rid = req.header("X-Request-Id") or ""
    body = {"ok": False, "error": {"code": code, "message": message, "request_id": rid}}
    answer(h, status, json_headers(req), json.dumps(body))


def check_or_log(h: _Handler, req: StubRequest, _n: int) -> None:
    """Answer a check with block and a log with 202."""
    if req.path.endswith("/check"):
        verdict(h, req, "block")
    else:
        accepted(h, req)


def client_gone(h: _Handler) -> bool:
    """Whether the client closed its end of the connection."""
    try:
        readable, _, _ = select.select([h.connection], [], [], 0)
        if not readable:
            return False
        return h.connection.recv(1, socket.MSG_PEEK) == b""
    except (OSError, ValueError):
        return True


def hold(h: _Handler) -> None:
    """Block the handler until the client gives up or the stub closes."""
    while not h.stub.quit.wait(0.01):
        if client_gone(h):
            return
    h.close_connection = True


def dribble(h: _Handler, data: bytes, every_s: float) -> None:
    """Write ``data`` one byte every ``every_s`` seconds until done, the
    client goes away or the stub closes."""
    for i in range(len(data)):
        if h.stub.quit.is_set() or client_gone(h):
            break
        try:
            h.wfile.write(data[i : i + 1])
            h.wfile.flush()
        except OSError:
            break
        time.sleep(every_s)
    h.close_connection = True


class RawStub:
    """A loopback TCP server for what http.server cannot write (a TLS
    handshake that never ends): each accepted connection goes to
    ``handle(sock, stub)`` on its own thread, and is closed after it."""

    def __init__(self, handle: Callable[[socket.socket, RawStub], None]) -> None:
        self.handle = handle
        self.quit = threading.Event()
        self.accepted = 0
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self._listener.settimeout(0.01)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._listener.getsockname()[1])

    def _serve(self) -> None:
        while not self.quit.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10)
            self.handle(conn, self)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self.quit.set()
        self._thread.join(1.0)
        self._listener.close()


def closed_port_url() -> str:
    """An http URL on loopback where nothing listens."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


class Blackhole:
    """A loopback listener whose accept queue is full, so the SYN of every
    new connect to it is dropped and the connect hangs until the client gives
    up (the listener never accepts). On Windows a full accept queue refuses
    the connect instead, and the client reports the refusal only after about
    2 s of SYN retries: there a connect to it hangs for about 2 s, no longer.
    On a host that resets such a connect instead, the constructor raises;
    :func:`full_queue_holds_a_connect` probes for that.

    ``host`` is ``127.0.0.1`` or ``::1``; an IPv6 one is IPv6-only, so it can
    share its port with an IPv4 listener (``port`` 0 picks a free one)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            if family == socket.AF_INET6:
                self._listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            self._listener.bind((host, port))
            self._listener.listen(1)
        except OSError:
            self._listener.close()
            raise
        self.address: tuple[str, int] = self._listener.getsockname()[:2]
        self._fillers: list[socket.socket] = []
        for _ in range(64):
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(0.1)
            try:
                s.connect(self.address)
            except TimeoutError:
                s.close()
                return
            except OSError:
                s.close()
                self.close()
                raise
            self._fillers.append(s)
        self.close()
        raise RuntimeError("the accept queue of the blackhole listener never filled")

    @property
    def port(self) -> int:
        return self.address[1]

    def close(self) -> None:
        for s in self._fillers:
            s.close()
        self._listener.close()


# The skip reason of every test that needs a Blackhole, on a host that resets
# a connect to a full accept queue.
HELD_CONNECT_REASON = (
    "needs a connect to a full loopback accept queue to stay pending; this host resets it"
)


@functools.cache
def full_queue_holds_a_connect(host: str = "127.0.0.1") -> bool:
    """Whether a new connect to a :class:`Blackhole` on ``host`` stays
    pending for 0.1 s, so that the listener stands for a path that drops
    packets. Linux leaves such a connect pending and Windows refuses it only
    after about 2 s; a host that answers it with a reset (macOS 27 does)
    cannot set up a Blackhole. Probed once per host in a process; every
    socket it opens is closed."""
    try:
        hole = Blackhole(host)
    except (ConnectionError, RuntimeError):
        return False
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
            s.settimeout(0.1)
            try:
                s.connect(hole.address)
            except TimeoutError:
                return True
            except ConnectionError:
                pass
            return False
    finally:
        hole.close()


def ipv6_loopback() -> bool:
    """Whether this host has the IPv6 loopback address ::1."""
    if not socket.has_ipv6:
        return False
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        s.bind(("::1", 0))
    except OSError:
        return False
    finally:
        s.close()
    return True


Addresses = Sequence[tuple[str, int]]


class Names:
    """Made-up host names and what getaddrinfo answers for them, in order:
    an address holding ``:`` is answered as IPv6, any other as IPv4."""

    def __init__(self) -> None:
        self.table: dict[str, Addresses | Callable[[], Addresses]] = {}
        self.calls: Counter[str] = Counter()

    def add(self, answer: Addresses | Callable[[], Addresses]) -> str:
        host = f"sg-{uuid.uuid4().hex[:12]}.test"
        self.table[host] = answer
        return host

    def answer(self, host: str) -> list[Any]:
        self.calls[host] += 1
        entry = self.table[host]
        addresses = entry() if callable(entry) else entry
        out: list[Any] = []
        for ip, port in addresses:
            if ":" in ip:
                family, address = socket.AF_INET6, (ip, port, 0, 0)
            else:
                family, address = socket.AF_INET, (ip, port)
            out.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address))
        return out
