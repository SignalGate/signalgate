from __future__ import annotations

import logging
import threading
import uuid
from collections import deque

from ._errors import NetworkError, TimeoutError
from ._http import Halt, Transport
from ._logging import AnyLogger, emit
from ._metrics import Metrics
from ._wire import server_error

# One retry wait is capped at this many seconds, whatever the retry count and
# base.
_MAX_BACKOFF_S = 60.0

# How long close() waits, after its deadline cut the work in flight, for the
# worker to finish the event in flight.
_CLOSE_GRACE_S = 0.1


def new_request_id() -> str:
    """A fresh X-Request-Id: a random UUID (36 characters of [0-9a-f-],
    inside the 1 to 64 characters of [A-Za-z0-9._-] the server keeps)."""
    return str(uuid.uuid4())


def backoff_s(base_ms: int, attempt: int) -> float:
    """``base × 2^attempt`` in seconds, capped."""
    return min(base_ms * float(2 ** min(attempt, 32)) / 1000.0, _MAX_BACKOFF_S)


class LogWorker:
    """The one daemon thread that delivers the bounded log queue with retries.

    Each queued body was encoded by ``Client.log()`` on the caller's thread
    and is sent unchanged on every attempt. Every accepted event ends exactly
    once, by the time ``stop()`` has returned: sent, or counted in
    ``log_dropped_total{reason=retry_exhausted|rejected|closed}``.

    The thread starts with the first event accepted in this process, so a
    client that has not logged yet has no thread, and a child process made
    by ``os.fork`` starts its own (see :meth:`restart_after_fork`).
    """

    def __init__(
        self,
        transport: Transport,
        metrics: Metrics,
        *,
        log_url: str,
        origin: str,
        capacity: int,
        max_retries: int,
        retry_base_ms: int,
        log_timeout_ms: int,
        logger: AnyLogger,
    ) -> None:
        self._transport = transport
        self._metrics = metrics
        self._url = log_url
        self._origin = origin
        self._capacity = capacity
        self._max_retries = max_retries
        self._retry_base_ms = retry_base_ms
        self._timeout_ms = log_timeout_ms
        self._logger = logger
        self._cond = threading.Condition()
        self._items: deque[bytes] = deque()
        self._stopped = False
        self._queue_full_warned = False
        # Set by stop() when its deadline passes: it interrupts the backoff
        # wait and aborts the attempt in flight.
        self._halt = Halt()
        # Started by the first event accepted in this process (enqueue).
        self._thread: threading.Thread | None = None

    def restart_after_fork(self) -> None:
        """Called in a child process made by ``os.fork``: the parent's
        thread does not run here, and its lock, Condition and Halt may be in
        a state that thread left them in. The child gets new ones and an
        empty queue (the events queued before the fork are the parent's to
        deliver and count); its thread starts with the first event it
        accepts. A worker stopped before the fork stays stopped."""
        self._cond = threading.Condition()
        self._items = deque()
        self._queue_full_warned = False
        self._halt = Halt()
        self._thread = None

    def _start(self) -> bool:
        """Start the thread (called under the Condition); False when no
        thread can be started (the interpreter is exiting)."""
        thread = threading.Thread(target=self._run, name="signalgate-oss-log", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            return False
        self._thread = thread
        return True

    def enqueue(self, body: bytes) -> None:
        """The non-blocking put behind ``Client.log()``: a full queue or a
        stopped worker drops at once."""
        warn_full = False
        reason = ""
        with self._cond:
            if self._stopped:
                reason = "closed"
            elif len(self._items) >= self._capacity:
                reason = "queue_full"
                warn_full = not self._queue_full_warned
                self._queue_full_warned = True
            else:
                self._items.append(body)
                if self._thread is None and not self._start():
                    # Nothing could ever deliver it.
                    self._items.pop()
                    reason = "closed"
                self._cond.notify()
        if reason == "closed":
            self.drop("closed")
        elif reason == "queue_full":
            self._metrics.inc("log_dropped_total", reason="queue_full")
            if warn_full:
                emit(
                    self._logger,
                    logging.WARNING,
                    "signalgate_oss: log dropped: the queue is full "
                    "(warned once; every drop is counted in log_dropped_total)",
                    server=self._origin,
                    capacity=self._capacity,
                )

    def drop(self, reason: str) -> None:
        """Count a drop for ``reason`` and log it at DEBUG."""
        self._metrics.inc("log_dropped_total", reason=reason)
        emit(
            self._logger,
            logging.DEBUG,
            "signalgate_oss: log dropped",
            server=self._origin,
            reason=reason,
        )

    def _take(self) -> bytes | None:
        with self._cond:
            while not self._items and not self._stopped:
                self._cond.wait()
            if not self._items:
                return None
            return self._items.popleft()

    def _run(self) -> None:
        while True:
            body = self._take()
            if body is None:
                return
            if self._halt.is_set():
                self.drop("closed")
                continue
            self._deliver_safe(body)

    def _deliver_safe(self, body: bytes) -> None:
        """Keep one failing event from taking the worker down: an unexpected
        exception (possible only in an injected transport) is counted as
        retry_exhausted."""
        try:
            self._deliver(body)
        except Exception as exc:
            self._metrics.inc("log_dropped_total", reason="retry_exhausted")
            emit(
                self._logger,
                logging.ERROR,
                "signalgate_oss: the log transport raised an unexpected error",
                server=self._origin,
                error_type=type(exc).__name__,
            )

    def _deliver(self, body: bytes) -> None:
        """Run the attempts for one event: up to max_retries + 1, each with a
        fresh X-Request-Id and its own timeout, with an exponential backoff
        between them. Only network errors and 5xx answers are retried; a 3xx
        or 4xx is dropped at once as rejected, with a WARNING."""
        attempt = 0
        while True:
            request_id = new_request_id()
            try:
                resp = self._transport.post(
                    self._url,
                    body,
                    timeout_ms=self._timeout_ms,
                    request_id=request_id,
                    halt=self._halt,
                )
            except (TimeoutError, NetworkError):
                if self._halt.is_set():
                    self.drop("closed")
                    return
            else:
                status = resp.status_code
                if 200 <= status < 300:
                    return
                if status < 500:
                    self._metrics.inc("log_dropped_total", reason="rejected")
                    se = server_error(resp)
                    attrs: dict[str, object] = {
                        "server": self._origin,
                        "status": se.status_code,
                        "code": se.code,
                        "error": str(se),
                    }
                    if se.request_id:
                        attrs["request_id"] = se.request_id
                    emit(
                        self._logger,
                        logging.WARNING,
                        "signalgate_oss: log dropped: the server refused it",
                        **attrs,
                    )
                    return
            if attempt >= self._max_retries:
                self.drop("retry_exhausted")
                return
            emit(
                self._logger,
                logging.DEBUG,
                "signalgate_oss: log attempt failed; retrying",
                server=self._origin,
                attempt=attempt + 1,
                request_id=request_id,
            )
            if self._halt.wait(backoff_s(self._retry_base_ms, attempt)):
                self.drop("closed")
                return
            attempt += 1

    def stop(self, deadline_s: float) -> None:
        """The idempotent shutdown behind ``Client.close()``: no new event is
        accepted; the worker keeps delivering (retries and backoff included)
        until the queue is empty or ``deadline_s`` has passed; then the
        attempt or backoff in flight is interrupted and every event left is
        counted as closed. Returns within the deadline plus a short grace."""
        with self._cond:
            if self._stopped:
                return
            self._stopped = True
            thread = self._thread
            self._cond.notify_all()
        if thread is not None:
            thread.join(deadline_s)
            if not thread.is_alive():
                return
        self._halt.set()
        # The worker and this loop both take from the queue; each event is
        # taken by exactly one of them.
        while True:
            with self._cond:
                if not self._items:
                    break
                self._items.popleft()
            self.drop("closed")
        if thread is not None:
            thread.join(_CLOSE_GRACE_S)
