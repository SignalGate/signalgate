from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


class SignalGateError(Exception):
    """The root of every error this client raises.

    Exactly four classes derive from it: :class:`ConfigError`,
    :class:`TimeoutError`, :class:`NetworkError` and :class:`ServerError`.
    """


class ConfigError(SignalGateError):
    """An invalid configuration (from the Client constructor), an event that
    cannot be sent (from ``check()``: a missing ``user_id``, ``ip`` or
    ``method``, a wrong-typed member, a ``custom`` value that is not JSON),
    or a call on a closed client."""


class TimeoutError(SignalGateError):
    """A request exceeded its deadline (raised by ``check()`` only with
    ``fail_open=False``; otherwise it fails open)."""


class NetworkError(SignalGateError):
    """No answer arrived: a DNS, connection, TLS or I/O failure (raised by
    ``check()`` only with ``fail_open=False``; otherwise it fails open)."""


@dataclass(frozen=True)
class Detail:
    """One entry of a server error's details: the request field and what is
    wrong with it, for example ``Detail(field="ip", issue="invalid")``."""

    field: str
    issue: str
    message: str | None = None


class ServerError(SignalGateError):
    """An answer that refuses the request.

    Raised by ``check()`` for a 3xx (a redirect is never followed: code
    ``REDIRECT_REFUSED``) and a 4xx, and, with ``fail_open=False``, for a 5xx
    or a malformed 2xx (code ``MALFORMED_RESPONSE``). A 4xx is a bug in the
    integration (a bad API key, a base URL that is not this server, a bad
    event); a bad envelope never gives one (it is a 200 verdict with an
    ``envelope_error``).

    Attributes:
        status_code: the HTTP status of the answer.
        code: the error code of the answer's body (for example
            ``UNAUTHORIZED``), ``""`` when the answer carries no SignalGate
            error (another kind of server, or a body over 64 KiB).
        message: the server's message, verbatim (``""`` when none).
        request_id: the error body's ``request_id``, else the answer's
            ``X-Request-Id`` header, else ``None``.
        details: the body's details (empty when it has none).
        hint: :data:`~signalgate_oss.BASE_URL_HINT` for a 401, a 404 or a
            refused redirect, else ``None``; ``str(error)`` ends with it.
    """

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        request_id: str | None = None,
        details: Sequence[Detail] | None = None,
        hint: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.request_id = request_id
        self.details: list[Detail] = list(details) if details else []
        self.hint = hint
        super().__init__(self._render())

    def _render(self) -> str:
        """``[<status>] <CODE>: <message>; <hint>``, leaving out the parts the
        answer did not carry."""
        out = f"[{self.status_code}]"
        if self.code:
            out += f" {self.code}"
        if self.message and self.code:
            out += f": {self.message}"
        elif self.message:
            out += f" {self.message}"
        elif not self.code:
            out += " the answer carries no SignalGate Open Source error"
        if self.hint:
            out += f"; {self.hint}"
        return out

    def __str__(self) -> str:
        return self._render()
