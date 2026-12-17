from __future__ import annotations

from collections.abc import Mapping
from dataclasses import KW_ONLY, dataclass
from datetime import datetime
from typing import Any

from ._constants import ACTION_BLOCK


@dataclass(frozen=True)
class Event:
    """The input of both ``check()`` and ``log()``: one request of an end user
    at one step of your funnel.

    ``user_id``, ``ip`` and ``method`` are required non-empty strings. The
    server bounds ``user_id`` and ``method`` to 128 characters and validates
    ``ip``; the client sends them unchanged. Pass the client IP from your
    framework's trusted-proxy setting.

    The rest are keyword-only and optional:

    - ``timestamp``: ``None`` means now, taken when ``check()`` is called or
      when ``log()`` enqueues the event (a retried log resends the same
      value). A timezone-aware ``datetime`` is sent as UTC RFC 3339 with
      milliseconds (``2026-04-01T13:08:50.123Z``); a naive one is refused,
      since its zone is unknown. A string is sent as given (the server takes
      RFC 3339).
    - ``envelope``: the opaque ``"sgo1.…"`` string from the browser
      collector, forwarded verbatim; ``None`` or ``""`` when the collector
      could not run (the server then answers ``envelope_error``
      ``ENVELOPE_MISSING``).
    - ``custom``: an optional JSON object of your own (the server takes at
      most 16 keys and 1 KiB), a mapping with string keys: ``None`` is left
      out, ``{}`` is sent. It is encoded when ``check()`` or ``log()`` is
      called, on your thread, so it may be reused or changed as soon as the
      call returns. Integers keep every digit.

    An event that cannot be sent (a missing or wrong-typed member, a
    ``custom`` value that is not JSON) makes ``check()`` raise
    :class:`~signalgate_oss.ConfigError` and ``log()`` drop it.
    """

    user_id: str
    ip: str
    method: str
    _: KW_ONLY
    timestamp: str | datetime | None = None
    envelope: str | None = None
    custom: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class CheckResult:
    """The verdict returned by ``check()``.

    Attributes:
        check_id: the server's UUIDv7 id of this check (the id the admin
            plane's explain route takes); ``None`` when the client failed
            open.
        action: the verdict, verbatim: ``allow``, ``dry_run_block``,
            ``block``, or an action of a later server.
        envelope_error: the server's code for an envelope it could not use
            (for example ``ENVELOPE_MISSING``); ``None`` when the envelope
            was fine. The verdict is then the tenant's
            ``invalid_envelope_action``, or a stricter one from a rule on
            request fields (``ip``, ``method``, ``tenant_id``, ``user_id``).
        processing_time_us: the server's processing time in microseconds;
            ``None`` when the answer carries none.
        request_id: the ``X-Request-Id`` header of the server's answer;
            ``None`` when there was no answer or it had none.
        failed_open: ``True`` only for an allow the client made up because
            the server gave no verdict (a timeout, no connection, a 5xx or a
            malformed answer). It is never read from the wire.
    """

    check_id: str | None
    action: str
    envelope_error: str | None = None
    processing_time_us: int | None = None
    request_id: str | None = None
    failed_open: bool = False

    def is_block(self) -> bool:
        """Whether the verdict blocks: only ``block`` does."""
        return self.action == ACTION_BLOCK
