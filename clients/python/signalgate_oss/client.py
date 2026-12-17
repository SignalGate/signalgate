from __future__ import annotations

import logging
import os
import threading
import weakref
from datetime import datetime, timezone
from typing import Any

from ._baseurl import parse_base_url
from ._constants import (
    DEFAULT_CHECK_TIMEOUT_MS,
    DEFAULT_LOG_MAX_RETRIES,
    DEFAULT_LOG_QUEUE_CAPACITY,
    DEFAULT_LOG_RETRY_BASE_MS,
    DEFAULT_LOG_TIMEOUT_MS,
    KNOWN_ACTIONS,
    MAX_ENVELOPE_BYTES,
    SDK_VERSION,
)
from ._errors import ConfigError, NetworkError, ServerError, SignalGateError, TimeoutError
from ._http import HttpResponse, HttpTransport, Transport, preload_tls
from ._log_worker import LogWorker, new_request_id
from ._logging import AnyLogger, OnceSet, default_logger, emit
from ._metrics import Metrics
from ._models import CheckResult
from ._ua import build_user_agent
from ._wire import encode_event, header, parse_verdict, server_error

# Every client of this process, for the child of an os.fork (see
# _restart_clients_after_fork). Weak: a client nobody holds is not kept.
_clients: weakref.WeakSet[Client] = weakref.WeakSet()
_clients_lock = threading.Lock()


def _restart_clients_after_fork() -> None:
    # The child runs only the thread that called fork: every lock a thread
    # of the parent held is held for ever here, so nothing below takes one
    # that existed before the fork.
    global _clients_lock
    _clients_lock = threading.Lock()
    for client in list(_clients):
        try:
            client._restart_after_fork()
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_restart_clients_after_fork)


def _int_option(name: str, value: object, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, got {value}")
    return value


def _check_api_key(api_key: object) -> str:
    if not isinstance(api_key, str) or api_key == "":
        raise ConfigError("api_key must be a non-empty string")
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in api_key):
        raise ConfigError("api_key must be visible ASCII, with no space or control character")
    return api_key


class Client:
    """Client for one SignalGate Open Source server.

    ``base_url`` (for example ``"http://localhost:8080"``) is required: an
    absolute ``http`` or ``https`` URL without user info, query or fragment
    (a path prefix is kept). A ``base_url`` that holds an ``@`` anywhere is
    refused; write an ``@`` of a path as ``%40``. The client calls only
    ``<base_url>/v1/check`` and ``<base_url>/v1/log``; it has no default host
    and reads no SignalGate environment variable.

    ``api_key`` is the server's API key for your tenant (sent as
    ``Authorization: Bearer``); it must be non-empty visible ASCII. Each
    timeout must be at least 1 ms, the retry count and base at least 0 and
    the queue capacity at least 1. An invalid configuration raises
    :class:`ConfigError`, whose message never repeats the base URL or the key.

    The constructor logs the server's ``scheme://host:port`` once at INFO.
    The first :meth:`log` starts one daemon thread for the log queue, so
    pair the client with :meth:`close` (or use it as a context manager). The
    client is thread-safe: build one, share it.

    A client built before ``os.fork`` (a pre-forking server such as gunicorn
    with ``--preload``) works in the child: the child gets its own connection
    pool, deadline thread, log thread (started by its first ``log()``), an
    empty log queue and counters at zero; the events queued in the parent at
    the fork stay the parent's. Call :meth:`close` in every process.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        check_timeout_ms: int = DEFAULT_CHECK_TIMEOUT_MS,
        log_timeout_ms: int = DEFAULT_LOG_TIMEOUT_MS,
        log_queue_capacity: int = DEFAULT_LOG_QUEUE_CAPACITY,
        log_max_retries: int = DEFAULT_LOG_MAX_RETRIES,
        log_retry_base_ms: int = DEFAULT_LOG_RETRY_BASE_MS,
        fail_open: bool = True,
        http: Transport | None = None,
        logger: AnyLogger | None = None,
    ) -> None:
        endpoints = parse_base_url(base_url)
        key = _check_api_key(api_key)
        self._check_timeout_ms = _int_option("check_timeout_ms", check_timeout_ms, 1)
        self._log_timeout_ms = _int_option("log_timeout_ms", log_timeout_ms, 1)
        capacity = _int_option("log_queue_capacity", log_queue_capacity, 1)
        retries = _int_option("log_max_retries", log_max_retries, 0)
        retry_base = _int_option("log_retry_base_ms", log_retry_base_ms, 0)
        if not isinstance(fail_open, bool):
            raise ConfigError(f"fail_open must be a bool, got {type(fail_open).__name__}")
        if http is not None and not (
            callable(getattr(http, "post", None)) and callable(getattr(http, "close", None))
        ):
            raise ConfigError("http must be a Transport: an object with post() and close()")
        if logger is not None and not isinstance(logger, (logging.Logger, logging.LoggerAdapter)):
            raise ConfigError("logger must be a logging.Logger or logging.LoggerAdapter")

        self._check_url = endpoints.check
        self._origin = endpoints.origin
        self._fail_open = fail_open
        self._logger: AnyLogger = logger if logger is not None else default_logger()
        self._metrics = Metrics()
        builds_tls = http is None or isinstance(http, HttpTransport)
        if builds_tls and endpoints.origin.startswith("https:"):
            # The CA bundle is loaded now, outside any call's deadline.
            preload_tls()
        self._transport: Transport = (
            http if http is not None else HttpTransport(key, build_user_agent())
        )
        self._owns_transport = http is None
        self._envelope_warned = OnceSet()
        self._action_warned = OnceSet()
        self._replaced_warned = OnceSet()
        self._close_lock = threading.Lock()
        self._closed = False
        self._log_worker = LogWorker(
            self._transport,
            self._metrics,
            log_url=endpoints.log,
            origin=endpoints.origin,
            capacity=capacity,
            max_retries=retries,
            retry_base_ms=retry_base,
            log_timeout_ms=self._log_timeout_ms,
            logger=self._logger,
        )
        with _clients_lock:
            _clients.add(self)
        emit(
            self._logger,
            logging.INFO,
            "signalgate_oss: client ready",
            server=endpoints.origin,
            version=SDK_VERSION,
        )

    def _restart_after_fork(self) -> None:
        """Called in a child process made by ``os.fork``. The child's client
        is a client of its own: zeroed counters, new locks, the once-only
        warnings not yet given, and a log worker with an empty queue whose
        thread starts with the child's first ``log()``. The transport the
        client built restarts itself (a new pool and deadline thread); a
        client closed before the fork stays closed."""
        self._metrics._restart()
        self._envelope_warned = OnceSet()
        self._action_warned = OnceSet()
        self._replaced_warned = OnceSet()
        self._close_lock = threading.Lock()
        self._log_worker.restart_after_fork()

    def metrics(self) -> Metrics:
        """The client's counters, read through ``get()`` or ``snapshot()``."""
        return self._metrics

    def _encode(self, event: Any) -> bytes:
        """The body of ``event`` (ConfigError when it cannot be sent),
        warning once when its envelope was replaced."""
        encoded = encode_event(event, datetime.now(timezone.utc))
        if encoded.envelope_replaced and self._replaced_warned.first("envelope"):
            emit(
                self._logger,
                logging.WARNING,
                "signalgate_oss: an envelope longer than the server accepts was replaced "
                "by a fixed oversized one, which the server answers as an invalid envelope "
                "(warned once)",
                server=self._origin,
                max_bytes=MAX_ENVELOPE_BYTES,
            )
        return encoded.body

    def check(self, event: Any) -> CheckResult:
        """The synchronous gate: call it before the action you are gating and
        act on the verdict (only ``result.is_block()`` blocks).

        One attempt, never retried, within ``check_timeout_ms`` (the deadline
        covers connecting, waiting and reading the answer). With fail-open on
        (the default), a timeout, no connection, a 5xx or a malformed 2xx
        returns an allow with ``failed_open=True``, so an outage cannot block
        your traffic. A 3xx (never followed) or a 4xx raises
        :class:`ServerError`: the request is wrong (a bad API key, a base URL
        that is not this server, a bad event), and the error says so; do not
        treat it as an allow. An event that cannot be sent raises
        :class:`ConfigError` without a request. An envelope longer than the
        server accepts (48 KiB as the body carries it) is replaced by a fixed
        oversized one, so the server still answers a verdict, with an
        ``envelope_error``; the first replacement is warned.

        ``check()`` never logs on your behalf: call :meth:`log` separately
        once the action has completed.
        """
        if self._closed:
            raise ConfigError("client is closed")
        body = self._encode(event)
        try:
            resp = self._transport.post(
                self._check_url,
                body,
                timeout_ms=self._check_timeout_ms,
                request_id=new_request_id(),
            )
        except TimeoutError as exc:
            return self._failed_open("TimeoutError", exc, None)
        except NetworkError as exc:
            return self._failed_open("NetworkError", exc, None)
        return self._verdict(resp)

    def _verdict(self, resp: HttpResponse) -> CheckResult:
        answer_id = header(resp, "X-Request-Id")
        status = resp.status_code
        if status >= 500:
            return self._failed_open("ServerError", server_error(resp), answer_id)
        if status >= 300:  # a 3xx (never followed) or a 4xx
            raise server_error(resp)
        if resp.body_error is not None:
            kind = "TimeoutError" if isinstance(resp.body_error, TimeoutError) else "NetworkError"
            return self._failed_open(kind, resp.body_error, answer_id)
        result = parse_verdict(resp)
        if result is None:
            return self._failed_open(
                "MalformedResponse",
                ServerError(
                    status,
                    "MALFORMED_RESPONSE",
                    "the answer has no string action and check_id, or is longer than 64 KiB",
                    answer_id,
                ),
                answer_id,
            )
        code = result.envelope_error
        if code is not None and self._envelope_warned.first(code):
            emit(
                self._logger,
                logging.WARNING,
                "signalgate_oss: check answered with an envelope_error; the verdict is the "
                "tenant's invalid_envelope_action or a stricter one from a rule on request "
                "fields (warned once per code)",
                server=self._origin,
                envelope_error=code,
                request_id=answer_id,
            )
        if result.action not in KNOWN_ACTIONS and self._action_warned.first(result.action):
            emit(
                self._logger,
                logging.WARNING,
                "signalgate_oss: check answered with an unknown action; it is passed through "
                "and does not block (warned once per action)",
                server=self._origin,
                action=result.action,
                request_id=answer_id,
            )
        return result

    def _failed_open(
        self, error_type: str, exc: SignalGateError, answer_id: str | None
    ) -> CheckResult:
        """Make up the failed-open allow (keeping the answer's request id),
        counted and logged at DEBUG with ``error_type``, or, with fail-open
        off, raise ``exc``."""
        if not self._fail_open:
            raise exc
        self._metrics.inc("check_failed_open_total")
        emit(
            self._logger,
            logging.DEBUG,
            "signalgate_oss: check failed open",
            server=self._origin,
            error_type=error_type,
            error=str(exc),
        )
        return CheckResult(check_id=None, action="allow", request_id=answer_id, failed_open=True)

    def log(self, event: Any) -> None:
        """Fire-and-forget telemetry: call it after the action completes.

        It encodes the event on your thread, enqueues it and returns at once;
        it never blocks and never raises. Each drop is counted in
        :meth:`metrics` as ``log_dropped_total{reason}`` (``queue_full``,
        ``closed``, ``retry_exhausted``, ``rejected``, ``invalid_event``); a
        refused or unencodable event is also logged at WARNING.
        """
        try:
            if self._closed:
                self._log_worker.drop("closed")
                return
            try:
                body = self._encode(event)
            except ConfigError as exc:
                self._metrics.inc("log_dropped_total", reason="invalid_event")
                emit(
                    self._logger,
                    logging.WARNING,
                    "signalgate_oss: log dropped: the event cannot be sent",
                    server=self._origin,
                    error=str(exc),
                )
                return
            self._log_worker.enqueue(body)
        except Exception as exc:  # never reached by a valid client; log() must not raise
            self._metrics.inc("log_dropped_total", reason="invalid_event")
            emit(
                self._logger,
                logging.WARNING,
                "signalgate_oss: log dropped: the event cannot be sent",
                server=self._origin,
                error_type=type(exc).__name__,
            )

    def close(self, timeout_s: float | None = None) -> None:
        """Shut the client down.

        ``log()`` stops accepting events; the queued ones are delivered
        (retries included) until the queue is empty or ``timeout_s`` has
        passed (default: five times ``log_timeout_ms``); then the attempt or
        backoff in flight is interrupted and every event left is counted as
        ``log_dropped_total{reason="closed"}``. It returns within the timeout
        plus about 100 ms. Idempotent; it closes the transport only if the
        client owns it (an injected ``http`` is left open). After ``close()``,
        ``check()`` raises :class:`ConfigError`.
        """
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        deadline = (5 * self._log_timeout_ms) / 1000.0
        if (
            isinstance(timeout_s, (int, float))
            and not isinstance(timeout_s, bool)
            and timeout_s > 0
        ):
            deadline = float(timeout_s)
        self._log_worker.stop(deadline)
        if self._owns_transport:
            self._transport.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
