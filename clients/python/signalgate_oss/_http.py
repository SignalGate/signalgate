"""The HTTP seam: the Transport protocol and the production transport."""

from __future__ import annotations

import builtins
import errno
import heapq
import ipaddress
import itertools
import math
import os
import queue
import select
import socket
import sys
import threading
import time
import weakref
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from http.cookiejar import DefaultCookiePolicy
from typing import Any, Protocol, runtime_checkable

import requests
import urllib3.exceptions
from requests.adapters import HTTPAdapter
from requests.auth import AuthBase
from requests.utils import DEFAULT_CA_BUNDLE_PATH
from urllib3 import poolmanager as _poolmanager
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import connection as _urllib3_connection
from urllib3.util import ssl_ as _urllib3_ssl
from urllib3.util.retry import Retry
from urllib3.util.timeout import Timeout

from ._baseurl import origin_of
from ._constants import MAX_ANSWER_BYTES
from ._errors import NetworkError, SignalGateError, TimeoutError

# urllib3 2.x raises this for a name that does not resolve; 1.26 raises a
# NewConnectionError.
_NameResolutionError: Any = getattr(urllib3.exceptions, "NameResolutionError", None)


@dataclass(frozen=True)
class HttpResponse:
    """One answer, whatever its status.

    ``body`` holds at most :data:`~signalgate_oss.MAX_ANSWER_BYTES`;
    ``truncated`` reports a longer answer, whose ``body`` is then ``None``.
    ``body_error`` is a :class:`~signalgate_oss.TimeoutError` or
    :class:`~signalgate_oss.NetworkError` when the status and headers arrived
    but reading the body failed (``body`` is then ``None``, and the client
    decides on the status alone). ``headers`` is looked up case-insensitively.
    """

    status_code: int
    headers: Mapping[str, str]
    body: bytes | None
    truncated: bool = False
    body_error: SignalGateError | None = None


def _noop() -> None:
    return None


class Halt:
    """A one-shot stop signal.

    The log worker hands one to :meth:`Transport.post`; ``Client.close()``
    sets it when its deadline passes, which interrupts the backoff wait and
    aborts the attempt in flight. A transport may :meth:`subscribe` to it;
    one that ignores it only delays ``close()`` by its own timeout.
    """

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._callbacks: dict[int, Callable[[], None]] = {}
        self._ids = itertools.count()

    def set(self) -> None:
        """Set the signal and run every subscribed callback once."""
        with self._lock:
            if self._event.is_set():
                return
            self._event.set()
            callbacks = list(self._callbacks.values())
            self._callbacks.clear()
        for callback in callbacks:
            try:
                callback()
            except Exception:
                pass

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        """Wait up to ``timeout`` seconds; ``True`` when the signal is set."""
        return self._event.wait(timeout)

    def subscribe(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Run ``callback`` when the signal is set (at once if it is already
        set); returns the function that unsubscribes it."""
        with self._lock:
            if not self._event.is_set():
                key = next(self._ids)
                self._callbacks[key] = callback

                def unsubscribe() -> None:
                    with self._lock:
                        self._callbacks.pop(key, None)

                return unsubscribe
        callback()
        return _noop


@runtime_checkable
class Transport(Protocol):
    """The injectable HTTP seam, chiefly so tests can substitute a fake for
    the network.

    ``post`` makes one POST attempt with ``body`` (the JSON bytes the client
    encoded), within ``timeout_ms`` (the deadline covers resolving the host
    name, connecting, waiting for the answer and reading its body), sending
    ``request_id`` as ``X-Request-Id``. It returns the answer whatever its
    status, and raises :class:`~signalgate_oss.TimeoutError` or
    :class:`~signalgate_oss.NetworkError` only when no answer arrived.
    ``halt``, when given, is set by ``Client.close()`` at its deadline: the
    attempt should then end at once (as a ``NetworkError``).
    """

    def post(
        self,
        url: str,
        body: bytes,
        *,
        timeout_ms: int,
        request_id: str,
        halt: Halt | None = None,
    ) -> HttpResponse: ...

    def close(self) -> None: ...


# ---------------------------------------------------------------------------
# The deadline of one attempt. requests and urllib3 apply a timeout to each
# socket operation, so a server that sends its answer a byte at a time could
# hold a call far past its timeout. Each attempt is therefore registered with
# a watchdog thread that, at the deadline (or when the Halt is set), shuts the
# attempt's socket down, which ends a blocked connect, TLS handshake, proxy
# tunnel, header read or body read at once. Resolving the name and choosing
# among its addresses are bounded by the deadline too (see "Connecting within
# the deadline" below).
#
# The attempt shuts down its own descriptor of the connection's socket, not
# ``conn.sock``: http.client sets ``conn.sock`` to None as soon as the headers
# of an answer that ends the connection (``Connection: close``, HTTP/1.0, a
# body delimited by the close) have arrived, while the body is still read
# through the socket's file object; and a TLS handshake runs on a socket
# object that ``conn.sock`` does not show yet. shutdown(2) acts on the socket
# itself, whichever descriptor names it.
# ---------------------------------------------------------------------------


def _shutdown_socket(sock: Any) -> None:
    try:
        # socket.socket.shutdown, not SSLSocket.shutdown: only the socket is
        # shut, the TLS object of the reading thread is left alone.
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except (OSError, ValueError, TypeError):
        pass


def _shutdown(conn: Any) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        _shutdown_socket(sock)


def _dup(sock: Any) -> socket.socket | None:
    """A descriptor of its own for ``sock``'s socket (plain, TLS or a
    tunnel's), or None when ``sock`` has none."""
    try:
        fd = sock.fileno()
        if not isinstance(fd, int) or fd < 0:
            return None
        return socket.fromfd(
            fd,
            getattr(sock, "family", socket.AF_INET),
            getattr(sock, "type", socket.SOCK_STREAM),
        )
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _close_socket(sock: socket.socket | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


class _Attempt:
    """One attempt: its deadline, its connection while urllib3 lends it one,
    a descriptor of its own for that connection's socket, the sockets still
    connecting for it, and why it was cut short (``"deadline"`` or
    ``"halt"``), if it was.

    The connection and the descriptor are held only between the pool lending
    the connection (``attach``) and taking it back (``detach``), and a cut
    shuts the socket down under the same lock: once the connection is back in
    the pool, where another call may pick it up, no cut of this attempt can
    reach it. The descriptor is closed at ``detach`` and ``finish``. A cut
    also shuts down every socket that is still connecting (one per address
    family while the families race), so it ends the whole connect at once
    (on Windows, where that shutdown fails, the race sees the cut between
    the slices of its wait, see ``_wait_connected``).
    """

    __slots__ = ("deadline", "reason", "_lock", "_conn", "_sock", "_racing", "_done", "_wake")

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.reason: str | None = None
        self._lock = threading.Lock()
        self._conn: Any = None
        self._sock: socket.socket | None = None
        self._racing: set[socket.socket] = set()
        self._done = False
        # Woken by a cut: the wait for a name resolution in flight.
        self._wake: Callable[[], None] | None = None

    def connecting(self, sock: socket.socket) -> bool:
        """``sock`` is about to connect for this attempt: from now on a cut
        shuts it down. False when the attempt is already cut or done, and the
        connect must not start."""
        with self._lock:
            if self._done or self.reason is not None:
                return False
            self._racing.add(sock)
            return True

    def settled(self, sock: socket.socket) -> None:
        """``sock`` connected or failed and leaves the race (the one that
        connected is held through ``opened`` from here)."""
        with self._lock:
            self._racing.discard(sock)

    def sockets_after_fork(self) -> list[Any]:
        """In a child process made by os.fork: every socket object this
        attempt refers to. The lock is not taken: a thread of the parent may
        have held it at the fork."""
        conn = self._conn
        return [self._sock, getattr(conn, "sock", None), *self._racing]

    def attach(self, conn: Any) -> None:
        """The pool lent ``conn`` (a kept-alive one already has a socket)."""
        with self._lock:
            if self._done:
                return
            self._conn = conn
            sock = getattr(conn, "sock", None)
            self._hold(_dup(sock) if sock is not None else None)
            if self.reason is not None:
                self._shut()

    def opened(self, conn: Any, sock: Any) -> None:
        """The lent ``conn`` opened ``sock``, which is not connected yet."""
        with self._lock:
            if self._done or self._conn is not conn:
                return
            self._hold(_dup(sock))
            if self.reason is not None:
                self._shut()

    def detach(self, conn: Any) -> None:
        with self._lock:
            if self._conn is conn:
                self._conn = None
                self._hold(None)

    def cut(self, reason: str) -> None:
        with self._lock:
            if self._done or self.reason is not None:
                return
            self.reason = reason
            self._shut()
            wake, self._wake = self._wake, None
        if wake is not None:
            wake()

    def on_cut(self, wake: Callable[[], None]) -> Callable[[], None]:
        """Run ``wake`` when the attempt is cut (at once if it is already cut
        or done); returns the function that unsubscribes it."""
        with self._lock:
            if self.reason is None and not self._done:
                self._wake = wake

                def unsubscribe() -> None:
                    with self._lock:
                        if self._wake is wake:
                            self._wake = None

                return unsubscribe
        wake()
        return _noop

    def halt(self) -> None:
        self.cut("halt")

    def finish(self) -> str | None:
        """Mark the attempt done (no later cut touches its connection) and
        return why it was cut, if it was."""
        with self._lock:
            self._done = True
            self._conn = None
            self._hold(None)
            return self.reason

    def _hold(self, sock: socket.socket | None) -> None:
        old, self._sock = self._sock, sock
        _close_socket(old)

    def _shut(self) -> None:
        for sock in self._racing:
            _shutdown_socket(sock)
        if self._sock is not None:
            _shutdown_socket(self._sock)
        if self._conn is not None:
            _shutdown(self._conn)

    def expired(self) -> bool:
        return time.monotonic() >= self.deadline


class _Watchdog:
    """One daemon thread per transport that cuts every attempt at its
    deadline. Started on the first attempt, stopped by ``close()``."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._heap: list[tuple[float, int, _Attempt]] = []
        self._seq = itertools.count()
        self._thread: threading.Thread | None = None
        self._stopped = False

    def arm(self, attempt: _Attempt) -> None:
        with self._cond:
            if self._stopped:
                return
            heapq.heappush(self._heap, (attempt.deadline, next(self._seq), attempt))
            if self._thread is None:
                self._thread = threading.Thread(
                    target=self._run, name="signalgate-oss-deadline", daemon=True
                )
                self._thread.start()
            self._cond.notify()

    def _run(self) -> None:
        while True:
            due: list[_Attempt] = []
            with self._cond:
                while not due:
                    if self._stopped:
                        return
                    now = time.monotonic()
                    while self._heap and self._heap[0][0] <= now:
                        due.append(heapq.heappop(self._heap)[2])
                    if not due:
                        self._cond.wait(self._heap[0][0] - now if self._heap else None)
            for attempt in due:
                attempt.cut("deadline")

    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._heap.clear()
            self._cond.notify()


_local = threading.local()

# The attribute a lent connection carries: the attempt it is lent to.
_OWNER = "_signalgate_oss_attempt"


def _lend(conn: Any) -> None:
    attempt = getattr(_local, "attempt", None)
    if attempt is not None and conn is not None:
        setattr(conn, _OWNER, attempt)
        attempt.attach(conn)


def _take_back(conn: Any) -> None:
    attempt = getattr(conn, _OWNER, None)
    if attempt is not None:
        attempt.detach(conn)
        setattr(conn, _OWNER, None)


def _opened(conn: Any, sock: Any) -> None:
    attempt = getattr(conn, _OWNER, None)
    if attempt is not None:
        attempt.opened(conn, sock)


# ---------------------------------------------------------------------------
# Connecting within the deadline. urllib3 resolves the host with no timeout
# and then gives each address it got the whole connect timeout in turn, and
# until it returns a cut has no socket to shut down. A lent connection
# therefore connects itself: the name is resolved on a helper thread that the
# attempt waits for only until its deadline or a cut; the addresses are raced
# by family as Go's dialer races them (the first family's addresses in turn,
# each with a share of what is left of the budget, the other family's from
# 300 ms on, or at once when the first family has failed); and each socket is
# handed to the attempt before it connects, so a cut ends the connect at once.
# ---------------------------------------------------------------------------


class _Lookup:
    """One getaddrinfo call in flight, shared by every attempt that asks for
    the same name while one waits for it. When the last attempt waiting for
    it gives up, the name is forgotten (as Go's resolver forgets a lookup no
    one shares), so the next attempt starts a fresh lookup instead of
    waiting for one that may never answer."""

    __slots__ = ("done", "result", "error", "_lock", "_waiters")

    def __init__(self) -> None:
        self.done = False
        self.result: list[Any] = []
        self.error: BaseException | None = None
        self._lock = threading.Lock()
        self._waiters: set[threading.Event] = set()

    def join(self, waiter: threading.Event) -> None:
        with self._lock:
            if not self.done:
                self._waiters.add(waiter)
                return
        waiter.set()

    def leave(self, waiter: threading.Event) -> bool:
        """Stop waiting; True when the lookup is still running and no one
        waits for it any more."""
        with self._lock:
            self._waiters.discard(waiter)
            return not self.done and not self._waiters

    def complete(self, result: list[Any], error: BaseException | None) -> None:
        with self._lock:
            self.result, self.error, self.done = result, error, True
            waiters, self._waiters = self._waiters, set()
        for waiter in waiters:
            waiter.set()


# At most this many lookups of one name are in flight, each on a helper thread
# that lives until the system resolver answers or gives up; at the cap an
# attempt waits for the newest of them instead of starting another.
_MAX_LOOKUPS_PER_NAME = 4

_LookupKey = tuple[str, int, int]

# The lookup of each name that a new attempt joins, while one waits for it.
_lookups: dict[_LookupKey, _Lookup] = {}
# The newest lookup of each name still in flight (waited for or not), and how
# many of that name's lookups are in flight.
_newest: dict[_LookupKey, _Lookup] = {}
_in_flight: dict[_LookupKey, int] = {}
_lookups_lock = threading.Lock()


def _forget_lookups() -> None:
    # A forked child has none of the parent's helper threads: a lookup the
    # parent had in flight would never complete there.
    global _lookups_lock
    _lookups.clear()
    _newest.clear()
    _in_flight.clear()
    _lookups_lock = threading.Lock()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _lookup_for(key: _LookupKey) -> tuple[_Lookup, bool]:
    """The lookup an attempt for ``key`` waits for, and whether it is new
    (the caller starts it). Called under _lookups_lock."""
    lookup = _lookups.get(key)
    if lookup is not None:
        return lookup, False
    newest = _newest.get(key)
    if newest is not None and _in_flight.get(key, 0) >= _MAX_LOOKUPS_PER_NAME:
        return newest, False
    lookup = _Lookup()
    _lookups[key] = _newest[key] = lookup
    _in_flight[key] = _in_flight.get(key, 0) + 1
    return lookup, True


def _resolve(attempt: _Attempt, host: str, port: int, family: int) -> _Lookup:
    """The answer of ``getaddrinfo`` for ``host``, waited for until the
    attempt's deadline or a cut; the returned lookup is not ``done`` when the
    wait ended first. An address literal is converted on the calling thread,
    since that never asks a resolver."""
    if _is_ip_literal(host):
        lookup = _Lookup()
        try:
            infos = socket.getaddrinfo(
                host, port, family, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST
            )
        except Exception as exc:
            lookup.complete([], exc)
        else:
            lookup.complete(list(infos), None)
        return lookup
    key = (host, port, int(family))
    waiter = threading.Event()
    with _lookups_lock:
        lookup, start = _lookup_for(key)
        lookup.join(waiter)
    if start:

        def run() -> None:
            result: list[Any] = []
            error: BaseException | None = None
            try:
                result = list(socket.getaddrinfo(host, port, family, socket.SOCK_STREAM))
            except BaseException as exc:
                error = exc
            finally:
                with _lookups_lock:
                    left = _in_flight.pop(key, 0) - 1
                    if left > 0:
                        _in_flight[key] = left
                    if _lookups.get(key) is lookup:
                        del _lookups[key]
                    if _newest.get(key) is lookup:
                        del _newest[key]
                lookup.complete(result, error)

        try:
            threading.Thread(target=run, name="signalgate-oss-resolve", daemon=True).start()
        except RuntimeError:
            run()  # no thread can be started (the interpreter is exiting)
    unsubscribe = attempt.on_cut(waiter.set)
    try:
        waiter.wait(max(attempt.deadline - time.monotonic(), 0.0))
    finally:
        unsubscribe()
        with _lookups_lock:
            if lookup.leave(waiter) and _lookups.get(key) is lookup:
                del _lookups[key]
    return lookup


# Below this, a share of the budget is too short for one address, and the
# share is taken from the addresses at the end of the list (as Go's dialer).
_MIN_ADDRESS_SHARE_S = 2.0


def _address_deadline(now: float, deadline: float, left: int) -> float:
    """When the connect to one of ``left`` remaining addresses must end: an
    equal share of the time left, but at least 2 s of it."""
    remaining = deadline - now
    share = remaining / max(left, 1)
    if share < _MIN_ADDRESS_SHARE_S:
        share = min(remaining, _MIN_ADDRESS_SHARE_S)
    return now + share


# How long the first address family has the connect to itself before the
# other family's first address starts (Go's default fallback delay).
_FALLBACK_DELAY_S = 0.3

# Where the connect is waited for with select() (Windows, which has no
# poll()), the longest one wait lasts before the race looks for a cut again.
_CUT_SLICE_S = 0.01

# What a non-blocking connect returns while the handshake is under way.
_IN_PROGRESS = frozenset(
    {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, errno.EALREADY}
    | {getattr(errno, "WSAEWOULDBLOCK", errno.EWOULDBLOCK)}
)


class _Cut(OSError):
    """The attempt was cut while connecting."""


class _Racer:
    """The addresses of one family, tried in turn (as Go's dialSerial): one
    socket connecting at a time, each address with its share of the time
    left, and the first error kept."""

    __slots__ = ("infos", "next", "sock", "until", "error")

    def __init__(self, infos: list[Any]) -> None:
        self.infos = infos
        self.next = 0
        self.sock: socket.socket | None = None
        self.until = 0.0
        self.error: OSError | None = None

    def failed(self, exc: OSError) -> None:
        if self.error is None:
            self.error = exc

    def exhausted(self) -> bool:
        return self.sock is None and self.next >= len(self.infos)


def _open_socket(conn: Any, info: Any) -> socket.socket:
    """A non-blocking socket for the address ``info`` with urllib3's socket
    options (the default TCP_NODELAY included) and source address."""
    family, kind, proto, _name, _address = info
    sock = socket.socket(family, kind, proto)
    try:
        for option in getattr(conn, "socket_options", None) or ():
            sock.setsockopt(*option)
        source = getattr(conn, "source_address", None)
        if source:
            sock.bind(source)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _drop(racer: _Racer, attempt: _Attempt) -> None:
    sock, racer.sock = racer.sock, None
    if sock is not None:
        attempt.settled(sock)
        sock.close()


def _advance(racer: _Racer, conn: Any, attempt: _Attempt, timeout: float | None) -> Any:
    """Start the connect to the racer's next address, passing over those
    that fail at once; returns a socket that connected at once, else None."""
    while racer.sock is None and racer.next < len(racer.infos):
        now = time.monotonic()
        if attempt.reason is not None or now >= attempt.deadline:
            return None
        info = racer.infos[racer.next]
        until = _address_deadline(now, attempt.deadline, len(racer.infos) - racer.next)
        if timeout is not None:
            until = min(until, now + timeout)
        racer.next += 1
        try:
            sock = _open_socket(conn, info)
        except OSError as exc:
            racer.failed(exc)
            continue
        if not attempt.connecting(sock):  # cut already: no connect starts
            sock.close()
            return None
        racer.sock, racer.until = sock, until
        try:
            rc = sock.connect_ex(info[4])
        except OSError as exc:
            _drop(racer, attempt)
            racer.failed(exc)
            continue
        if rc == 0:
            racer.sock = None
            return sock
        if rc not in _IN_PROGRESS:
            _drop(racer, attempt)
            racer.failed(OSError(rc, os.strerror(rc)))
    return None


def _wait_connected(socks: list[socket.socket], timeout_s: float) -> set[int]:
    """Wait up to ``timeout_s`` for any of ``socks`` to end its handshake
    (connected, failed, or shut down by a cut); the descriptors that did.
    Where select() is the wait (Windows) it returns after at most
    ``_CUT_SLICE_S``, and the caller looks for a cut before it waits again."""
    if hasattr(select, "poll"):
        poller = select.poll()
        for sock in socks:
            poller.register(sock, select.POLLOUT)
        return {fd for fd, _ in poller.poll(max(math.ceil(timeout_s * 1000.0), 0))}
    # Windows reports a failed connect in the exceptional set. A shutdown of
    # a socket that is still connecting fails there (WSAENOTCONN) and the
    # select() goes on waiting, so a cut is looked for between slices.
    _, writable, failed = select.select([], socks, socks, min(max(timeout_s, 0.0), _CUT_SLICE_S))
    return {sock.fileno() for sock in (*writable, *failed)}


def _race(conn: Any, attempt: _Attempt, infos: list[Any], timeout: float | None) -> Any:
    """Connect to one of ``infos`` within the attempt's deadline, the address
    families raced as Go's dialer races them: the addresses of the first
    address's family are tried in turn; the other family's start 300 ms
    after the first, or at once when the first family has failed; the first
    socket to connect wins, and every other one is closed. When none
    connects, the first family's first error is raised (``_Cut`` for a cut,
    a TimeoutError when the deadline passed before any address failed)."""
    first = infos[0][0]
    primary = _Racer([info for info in infos if info[0] == first])
    others = [info for info in infos if info[0] != first]
    fallback = _Racer(others) if others else None
    racers = [primary]
    fallback_at = time.monotonic() + _FALLBACK_DELAY_S
    winner: Any = None
    try:
        while winner is None and attempt.reason is None:
            now = time.monotonic()
            if now >= attempt.deadline:
                break
            waiting = fallback is not None and len(racers) == 1
            if fallback is not None and waiting and (now >= fallback_at or primary.exhausted()):
                racers.append(fallback)
                waiting = False
            for racer in racers:
                if racer.sock is None:
                    winner = _advance(racer, conn, attempt, timeout)
                    if winner is not None:
                        break
            if winner is not None or attempt.reason is not None:
                break
            busy = [(racer, racer.sock) for racer in racers if racer.sock is not None]
            if not busy:
                if waiting:
                    continue  # the first family failed: the other starts now
                break  # every address failed
            wake = min(min(racer.until for racer, _ in busy), attempt.deadline)
            if waiting:
                wake = min(wake, fallback_at)
            done = _wait_connected([sock for _, sock in busy], wake - time.monotonic())
            if attempt.reason is not None:
                break
            now = time.monotonic()
            for racer, sock in busy:
                if sock.fileno() in done:
                    err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err == 0:
                        racer.sock, winner = None, sock
                        break
                    _drop(racer, attempt)
                    racer.failed(OSError(err, os.strerror(err)))
                elif now >= racer.until:
                    _drop(racer, attempt)
                    racer.failed(builtins.TimeoutError("timed out"))
    except BaseException:
        if winner is not None:
            attempt.settled(winner)
            winner.close()
        raise
    finally:
        for racer in racers:
            _drop(racer, attempt)
    if winner is not None:
        attempt.opened(conn, winner)
        attempt.settled(winner)
        # A shutdown of a connecting socket ends its handshake with no error
        # on some systems, and one before the connect began is refused: a cut
        # is therefore looked at here, once the socket is connected.
        if attempt.reason is not None:
            winner.close()
            raise _Cut(errno.ECONNABORTED, "the attempt was cut short")
        winner.settimeout(max(attempt.deadline - time.monotonic(), 0.001))
        return winner
    if attempt.reason is not None:
        raise _Cut(errno.ECONNABORTED, "the attempt was cut short")
    error = primary.error or (fallback.error if fallback is not None else None)
    if error is None:  # the deadline passed while every address was connecting
        raise builtins.TimeoutError("timed out")
    raise error


def _connect_timeout(conn: Any) -> urllib3.exceptions.ConnectTimeoutError:
    return urllib3.exceptions.ConnectTimeoutError(
        conn, f"Connection to {conn.host} timed out. (connect timeout={conn.timeout})"
    )


def _connect(conn: Any, attempt: _Attempt) -> socket.socket:
    """``HTTPConnection._new_conn`` within the attempt's deadline, with
    urllib3's socket options, source address and errors."""
    host = str(getattr(conn, "_dns_host", None) or conn.host)
    port = int(conn.port)
    if host.startswith("["):
        host = host.strip("[]")
    try:
        host.encode("idna")
    except UnicodeError:
        raise urllib3.exceptions.LocationParseError(f"'{host}', label empty or too long") from None
    timeout = conn.timeout if isinstance(conn.timeout, (int, float)) else None
    lookup = _resolve(attempt, host, port, _urllib3_connection.allowed_gai_family())
    if not lookup.done or attempt.reason is not None or attempt.expired():
        raise _connect_timeout(conn)
    if lookup.error is not None:
        if _NameResolutionError is not None and isinstance(lookup.error, socket.gaierror):
            raise _NameResolutionError(conn.host, conn, lookup.error) from lookup.error
        raise urllib3.exceptions.NewConnectionError(
            conn, f"Failed to establish a new connection: {lookup.error}"
        ) from lookup.error
    if not lookup.result:
        raise urllib3.exceptions.NewConnectionError(
            conn, "Failed to establish a new connection: getaddrinfo returns an empty list"
        )
    try:
        sock: socket.socket = _race(conn, attempt, lookup.result, timeout)
    except OSError as err:
        if (
            attempt.reason is not None
            or attempt.expired()
            or isinstance(err, (builtins.TimeoutError, _Cut))
        ):
            raise _connect_timeout(conn) from err
        raise urllib3.exceptions.NewConnectionError(
            conn, f"Failed to establish a new connection: {err}"
        ) from err
    sys.audit("http.client.connect", conn, conn.host, conn.port)
    return sock


# ---------------------------------------------------------------------------
# The TLS context. For each new connection urllib3 builds an SSLContext and
# loads into it the CA bundle requests names (requests 2.32.0 to 2.32.4 loaded
# its default bundle once, at import; the later releases do not). That load
# runs in the calling thread between the connect and the handshake, and no
# shutdown of the socket ends it: a few ms with a recent OpenSSL, reported at
# hundreds of ms with the OpenSSL 3.0 of python.org's Windows builds
# (CPython issue gh-95031), all of it taken from the deadline. A client
# of an https server therefore loads requests' default bundle (certifi's)
# once, when it is made, and each connection that verifies against that
# bundle with urllib3's default settings uses that context. A connection with
# other settings (REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE, a client certificate,
# an https proxy) is left to urllib3, which loads its bundle for each new
# connection.
# ---------------------------------------------------------------------------

# The preloaded TLS context of each CA bundle path. Its connections share it,
# as the pools of requests 2.32.0 to 2.32.4 share requests' own.
_tls_contexts: dict[str, Any] = {}
_tls_lock = threading.Lock()

# The settings of a connection that make urllib3 change or extend the context
# it is given, or verify otherwise than against ca_certs alone.
_TLS_SETTINGS = (
    "ssl_context",
    "ca_cert_dir",
    "ca_cert_data",
    "cert_file",
    "key_file",
    "key_password",
    "assert_hostname",
    "assert_fingerprint",
    "ssl_version",
    "ssl_minimum_version",
    "ssl_maximum_version",
)


def preload_tls() -> None:
    """Load requests' default CA bundle into a TLS context, once per process,
    for the https connections that verify against it (see above). Nothing is
    loaded where no connection would use it: requests 2.32.0 to 2.32.4 hand
    every pool a context of their own, loaded at import, and a bundle named
    by REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE replaces the default one."""
    bundle = DEFAULT_CA_BUNDLE_PATH
    if not isinstance(bundle, str) or bundle in _tls_contexts:
        return
    if getattr(requests.adapters, "_preloaded_ssl_context", None) is not None:
        return
    if os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE"):
        return
    with _tls_lock:
        if bundle in _tls_contexts:
            return
        try:
            context = _urllib3_ssl.create_urllib3_context()
            context.load_verify_locations(bundle)
        except Exception:
            return  # each connection builds its own, and reports what fails
        _tls_contexts[bundle] = context


def _preloaded_context(conn: Any) -> Any:
    """The preloaded context for ``conn``, when it verifies against a
    preloaded bundle with urllib3's default settings; else None."""
    ca_certs = getattr(conn, "ca_certs", None)
    context = _tls_contexts.get(ca_certs) if isinstance(ca_certs, str) else None
    # Not once the class urllib3 builds its contexts from was replaced
    # (truststore.inject_into_ssl, pyOpenSSL) after the preload: urllib3
    # would build a context of the new class, which may trust other roots.
    if context is None or type(context) is not _urllib3_ssl.SSLContext:
        return None
    if any(getattr(conn, name, None) is not None for name in _TLS_SETTINGS):
        return None
    required = _urllib3_ssl.resolve_cert_reqs("CERT_REQUIRED")
    if _urllib3_ssl.resolve_cert_reqs(getattr(conn, "cert_reqs", None)) != required:
        return None
    # The TLS session with an https proxy is verified with the same settings.
    proxy = getattr(conn, "proxy", None)
    if proxy is not None and getattr(proxy, "scheme", None) != "http":
        return None
    return context


class _TrackedHTTPConnection(HTTPConnection):
    """A connection that, when lent to an attempt, connects within the
    attempt's deadline and hands each socket it opens to the attempt before
    connecting it (so before any proxy tunnel, TLS handshake or request)."""

    def _new_conn(self) -> socket.socket:
        attempt = getattr(self, _OWNER, None)
        if attempt is None:
            return super()._new_conn()
        return _connect(self, attempt)


class _TrackedHTTPSConnection(HTTPSConnection):
    def _new_conn(self) -> socket.socket:
        attempt = getattr(self, _OWNER, None)
        if attempt is None:
            return super()._new_conn()
        return _connect(self, attempt)

    def connect(self) -> None:
        context = _preloaded_context(self)
        if context is None:
            super().connect()
            return
        # urllib3 loads ca_certs into any context it is given, so the bundle,
        # which is in the context already, is held back for this connect.
        ca_certs, self.ca_certs, self.ssl_context = self.ca_certs, None, context
        try:
            super().connect()
        finally:
            self.ca_certs, self.ssl_context = ca_certs, None


# Every queue of a tracked pool of this process, for the child of an os.fork.
_queues: weakref.WeakSet[_PoolQueue] = weakref.WeakSet()
_queues_lock = threading.Lock()


class _PoolQueue(queue.LifoQueue[Any]):
    """The queue of idle connections of a tracked pool: urllib3's LifoQueue,
    remembered (weakly) so that a forked child can give it new locks (see
    ``_renew_locks``), also once its pool has closed it."""

    def __init__(self, maxsize: int = 0) -> None:
        super().__init__(maxsize)
        with _queues_lock:
            _queues.add(self)


class _TrackedHTTPPool(HTTPConnectionPool):
    """A pool that tells the current attempt which connection it lent (before
    any proxy tunnel, request or answer) and when it took it back, and whose
    connections report every socket they open."""

    ConnectionCls = _TrackedHTTPConnection
    QueueCls = _PoolQueue

    def _get_conn(self, *args: Any, **kwargs: Any) -> Any:
        conn = super()._get_conn(*args, **kwargs)
        _lend(conn)
        return conn

    def _put_conn(self, conn: Any) -> None:
        _take_back(conn)
        super()._put_conn(conn)


class _TrackedHTTPSPool(HTTPSConnectionPool):
    # Without the ssl module urllib3's HTTPSConnection is a placeholder class,
    # which is kept so that urllib3 still reports why https cannot work.
    if issubclass(HTTPSConnection, HTTPConnection):
        ConnectionCls = _TrackedHTTPSConnection
    QueueCls = _PoolQueue

    def _get_conn(self, *args: Any, **kwargs: Any) -> Any:
        conn = super()._get_conn(*args, **kwargs)
        _lend(conn)
        return conn

    def _put_conn(self, conn: Any) -> None:
        _take_back(conn)
        super()._put_conn(conn)


_TRACKED_POOLS = {"http": _TrackedHTTPPool, "https": _TrackedHTTPSPool}


def _track(manager: Any) -> None:
    """Make ``manager`` (a urllib3 PoolManager or ProxyManager) build tracked
    pools. A manager with other pool classes (SOCKS) is left as it is."""
    classes = getattr(manager, "pool_classes_by_scheme", None)
    if classes is _poolmanager.pool_classes_by_scheme or (
        isinstance(classes, Mapping)
        and classes.get("http") is HTTPConnectionPool
        and classes.get("https") is HTTPSConnectionPool
    ):
        manager.pool_classes_by_scheme = dict(_TRACKED_POOLS)


class _Adapter(HTTPAdapter):
    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **kwargs)  # type: ignore[no-untyped-call,unused-ignore]
        _track(self.poolmanager)

    def proxy_manager_for(self, proxy: Any, **proxy_kwargs: Any) -> Any:
        manager = super().proxy_manager_for(proxy, **proxy_kwargs)  # type: ignore[no-untyped-call,unused-ignore]
        _track(manager)
        return manager


class _Session(requests.Session):
    """A session that never looks for a redirect target.

    Even with ``allow_redirects=False``, ``Session.send`` runs
    ``resolve_redirects`` once to prepare ``Response.next``, and that reads,
    and inflates, the whole body of any 3xx carrying a Location header before
    ``send`` returns: past the cap and the deadline. With no target, a 3xx is
    returned untouched and its body is read like any other answer's.
    """

    def get_redirect_target(self, resp: requests.Response) -> str | None:
        return None


class _BearerAuth(AuthBase):
    """Sets the bearer key. Passing an auth object also keeps requests from
    reading ~/.netrc, whose entry for the host would replace the key."""

    def __init__(self, api_key: str) -> None:
        self._header = f"Bearer {api_key}"

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        r.headers["Authorization"] = self._header
        return r

    def __repr__(self) -> str:
        return "<bearer key>"


def _cause(exc: BaseException) -> str:
    """A short description of the innermost cause of ``exc`` that repeats no
    URL: the error class and, for an OS error, its strerror."""
    seen: set[int] = set()
    node: BaseException | None = exc
    deepest = exc
    while node is not None and id(node) not in seen:
        seen.add(id(node))
        deepest = node
        reason = getattr(node, "reason", None)
        if isinstance(reason, BaseException):
            node = reason
            continue
        if node.args and isinstance(node.args[0], BaseException):
            node = node.args[0]
            continue
        node = node.__cause__ or node.__context__
    if isinstance(deepest, OSError) and deepest.strerror:
        return f"{type(deepest).__name__}: {deepest.strerror}"
    return type(deepest).__name__


_TIMEOUT_TYPES = (
    requests.exceptions.Timeout,
    urllib3.exceptions.TimeoutError,
    builtins.TimeoutError,
)


def _classify(attempt: _Attempt, exc: BaseException, what: str) -> SignalGateError:
    if attempt.reason == "halt":
        return NetworkError(f"cancelled {what}: the client is closing")
    if attempt.reason == "deadline" or attempt.expired() or isinstance(exc, _TIMEOUT_TYPES):
        return TimeoutError(f"timed out {what}")
    return NetworkError(f"network error {what}: {_cause(exc)}")


# ---------------------------------------------------------------------------
# After os.fork. The child runs only the thread that called fork, and it has
# a copy of every descriptor of the parent: the sockets of the parent's
# kept-alive connections included. Used in the child, those would carry the
# child's requests on the parent's connections (each process could read the
# other's answer), and the deadline thread would be missing. The child
# therefore drops the parent's pool without a word on the wire: its copy of
# each such descriptor is closed with close(2) alone, which leaves the
# connection open for the parent (a shutdown would end it for both), and it
# starts a new pool and a new deadline thread of its own.
#
# Nothing in the child may wait on a lock that existed before the fork: a
# thread of the parent may have held it, and in the child it stays held for
# ever. So the parent's pools and session are never closed here (their
# close() takes such locks), and each pool's queue of idle connections gets a
# new lock, in place, before its pool is dropped: urllib3 2.x drains that
# queue under its lock when the pool is freed (when the child drops the
# parent's session) and at interpreter exit (for a pool still alive then),
# and a thread of the parent that was lending or returning a connection at
# the fork held it. The queues of the tracked pools are remembered for this
# (_PoolQueue), so a pool closed before the fork is covered too; the queues
# of the other pools (a SOCKS proxy's) are found through the session.
# ---------------------------------------------------------------------------


def _renew_locks(q: Any) -> None:
    """Give ``q`` (a ``queue.Queue``) a new lock, and new Conditions on it,
    in place, so that whoever holds ``q`` (the pool's finalizer included)
    takes the new one."""
    if not isinstance(q, queue.Queue):
        return
    mutex = threading.Lock()
    q.mutex = mutex
    q.not_empty = threading.Condition(mutex)
    q.not_full = threading.Condition(mutex)
    q.all_tasks_done = threading.Condition(mutex)


def _close_copy(sock: Any) -> None:
    """Close this process's descriptor of ``sock`` with close(2) alone. The
    socket object is detached first, so nothing later closes or shuts down
    that descriptor number (which the process may reuse)."""
    if sock is None:
        return
    if not isinstance(sock, socket.socket):
        # urllib3's TLS-in-TLS wrapper holds the socket it runs over.
        sock = getattr(sock, "socket", None)
        if not isinstance(sock, socket.socket):
            return
    try:
        fd = socket.socket.detach(sock)
    except (OSError, ValueError, TypeError):
        return
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _pool_queues(session: Any) -> list[queue.Queue[Any]]:
    """The queue of idle connections of every pool ``session`` holds (a
    SOCKS proxy's included), read without taking a lock (a thread of the
    parent may have held one)."""
    found: list[queue.Queue[Any]] = []
    adapters = getattr(session, "adapters", None)
    seen: set[int] = set()
    for adapter in list(adapters.values()) if isinstance(adapters, Mapping) else []:
        if id(adapter) in seen:
            continue
        seen.add(id(adapter))
        managers: list[Any] = [getattr(adapter, "poolmanager", None)]
        proxies = getattr(adapter, "proxy_manager", None)
        if isinstance(proxies, Mapping):
            managers.extend(proxies.values())
        for manager in managers:
            pools = getattr(getattr(manager, "pools", None), "_container", None)
            for pool in list(pools.values()) if isinstance(pools, Mapping) else []:
                q = getattr(pool, "pool", None)
                if isinstance(q, queue.Queue):
                    found.append(q)
    return found


def _idle_sockets(q: queue.Queue[Any]) -> list[Any]:
    """The sockets of the connections idle in ``q``, read without its lock."""
    items = getattr(q, "queue", None)
    conns = list(items) if isinstance(items, Iterable) else []
    return [getattr(conn, "sock", None) for conn in conns]


# Every transport of this process, for the child of an os.fork.
_transports: weakref.WeakSet[HttpTransport] = weakref.WeakSet()
_transports_lock = threading.Lock()


def _restart_after_fork() -> None:
    global _queues_lock, _transports_lock, _tls_lock
    _forget_lookups()
    _tls_lock = threading.Lock()
    _queues_lock = threading.Lock()
    for q in list(_queues):
        _renew_locks(q)
    _transports_lock = threading.Lock()
    for transport in list(_transports):
        try:
            transport._restart_after_fork()
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_restart_after_fork)


class HttpTransport:
    """The production transport: one pooled ``requests.Session``.

    It honours the proxy settings requests reads (``HTTP_PROXY``,
    ``HTTPS_PROXY``, ``NO_PROXY``), follows no redirect (a 3xx is returned as
    the answer, so the API key never reaches another host), never reads
    ``~/.netrc``, keeps no cookie, asks for an uncompressed answer and reads
    at most :data:`~signalgate_oss.MAX_ANSWER_BYTES` of it whatever its
    status (a redirect's included), never inflating it, all within the
    attempt's one deadline, however the answer is framed. It never logs; its
    error messages name the server by ``scheme://host:port`` only.

    In a child process made by ``os.fork`` it starts again with a pool and a
    deadline thread of its own, so the child never sends on a connection the
    parent opened.
    """

    def __init__(
        self,
        api_key: str,
        user_agent: str,
        *,
        pool_connections: int = 10,
        pool_maxsize: int = 10,
    ) -> None:
        self._auth = _BearerAuth(api_key)
        self._user_agent = user_agent
        self._pool_connections = pool_connections
        self._pool_maxsize = pool_maxsize
        self._session = self._new_session()
        self._watchdog = _Watchdog()
        # The attempts in flight, whose connections are not in the pool.
        self._attempts: set[_Attempt] = set()
        self._closed = False
        with _transports_lock:
            _transports.add(self)

    def _new_session(self) -> _Session:
        session = _Session()
        session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        adapter = _Adapter(
            pool_connections=self._pool_connections,
            pool_maxsize=self._pool_maxsize,
            max_retries=Retry(
                total=0, redirect=False, raise_on_redirect=False, raise_on_status=False
            ),
        )
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    def _restart_after_fork(self) -> None:
        """Called in a child process made by ``os.fork`` (see above): give
        the parent's pool queues new locks, close this process's copies of
        the parent's connections, idle or in flight, with close(2) alone, and
        start a new pool and a new deadline thread (started by the child's
        first attempt). A transport closed before the fork stays closed."""
        old, attempts = self._session, list(self._attempts)
        self._attempts = set()
        self._watchdog = _Watchdog()
        if self._closed:
            self._watchdog.stop()
        else:
            self._session = self._new_session()
        copies: list[Any] = []
        for q in _pool_queues(old):
            # The old session, and with it each of its pools, is dropped at
            # the return (unless the transport is closed): each pool's queue
            # gets a new lock first (a tracked queue has one already).
            _renew_locks(q)
            copies.extend(_idle_sockets(q))
        for attempt in attempts:
            copies.extend(attempt.sockets_after_fork())
        for sock in copies:
            _close_copy(sock)

    def post(
        self,
        url: str,
        body: bytes,
        *,
        timeout_ms: int,
        request_id: str,
        halt: Halt | None = None,
    ) -> HttpResponse:
        server = origin_of(url)
        if self._closed:
            raise NetworkError(f"the transport to {server} is closed")
        timeout_s = timeout_ms / 1000.0
        attempt = _Attempt(time.monotonic() + timeout_s)
        attempts = self._attempts
        attempts.add(attempt)
        self._watchdog.arm(attempt)
        unsubscribe = halt.subscribe(attempt.halt) if halt is not None else _noop
        try:
            return self._post(attempt, url, body, timeout_s, request_id, server)
        finally:
            unsubscribe()
            attempt.finish()
            attempts.discard(attempt)

    def _post(
        self,
        attempt: _Attempt,
        url: str,
        body: bytes,
        timeout_s: float,
        request_id: str,
        server: str,
    ) -> HttpResponse:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": self._user_agent,
            "X-Request-Id": request_id,
        }
        _local.attempt = attempt
        try:
            resp = self._session.post(
                url,
                data=body,
                headers=headers,
                auth=self._auth,
                # requests passes a urllib3 Timeout through as it is (its stubs
                # name only floats and tuples).
                timeout=Timeout(total=max(timeout_s, 0.001)),  # type: ignore[arg-type]
                allow_redirects=False,
                stream=True,
            )
        except Exception as exc:
            attempt.finish()
            raise _classify(attempt, exc, f"calling {server}") from exc
        finally:
            _local.attempt = None

        clean = False
        try:
            data = bytearray()
            truncated = False
            body_error: SignalGateError | None = None
            eof = False
            try:
                while not attempt.expired():
                    chunk = resp.raw.read(MAX_ANSWER_BYTES + 1 - len(data), decode_content=False)
                    if not chunk:
                        eof = True
                        break
                    data += chunk
                    if len(data) > MAX_ANSWER_BYTES:
                        truncated = True
                        break
                else:
                    body_error = TimeoutError(f"timed out reading the answer of {server}")
            except Exception as exc:
                body_error = _classify(attempt, exc, f"reading the answer of {server}")
            if attempt.finish() is not None and body_error is None and not truncated:
                # The watchdog shut the socket: the end it caused is no answer.
                body_error = _classify(attempt, OSError(), f"reading the answer of {server}")
            clean = eof and body_error is None
            return HttpResponse(
                status_code=resp.status_code,
                headers=resp.headers,
                body=bytes(data) if clean else None,
                truncated=truncated,
                body_error=body_error,
            )
        finally:
            if clean:
                # The whole answer was read: the connection goes back to the
                # pool for the next call.
                try:
                    resp.raw.release_conn()
                except Exception:
                    pass
            resp.close()

    def close(self) -> None:
        """Release the pooled connections and stop the deadline thread."""
        self._closed = True
        self._watchdog.stop()
        try:
            self._session.close()
        except Exception:
            pass
