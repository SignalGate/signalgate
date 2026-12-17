"""How the client logs.

The client writes to the standard library's :mod:`logging`: the logger given
to ``Client(logger=...)``, else ``logging.getLogger("signalgate_oss")``. It
writes:

- INFO once, from the constructor: the server it calls (``scheme://host:port``
  only) and the client version;
- WARNING once per distinct ``envelope_error`` code and once per distinct
  unknown action a check answer carries;
- WARNING for every log event the server refuses (a 3xx or 4xx) and every
  event ``log()`` cannot encode, once for the first queue-full drop, and once
  for the first envelope replaced because it was longer than the server
  accepts;
- DEBUG for what an outage causes (a failed-open check, a retried or
  exhausted log, a drop at close); the counters of ``metrics()`` count each
  failed-open check and each drop;
- ERROR only when an injected transport raises something unexpected.

No line carries the API key, a request body, an event value or a URL other
than the server's ``scheme://host:port``. Each line's message ends with its
attributes as ``key=value`` pairs, and each attribute is also on the record as
``sg_<key>`` (for example ``record.sg_server``).
"""

from __future__ import annotations

import logging
import threading
from typing import Any, TypeAlias

from ._constants import MAX_DISTINCT_VALUES

LOGGER_NAME = "signalgate_oss"

AnyLogger: TypeAlias = "logging.Logger | logging.LoggerAdapter[logging.Logger]"


def default_logger() -> logging.Logger:
    return logging.getLogger(LOGGER_NAME)


def emit(logger: AnyLogger, level: int, message: str, **attrs: Any) -> None:
    """Write ``message`` with ``attrs`` at ``level``; a failing logger never
    reaches the caller."""
    try:
        if not logger.isEnabledFor(level):
            return
        extra = {f"sg_{k}": v for k, v in attrs.items()}
        if attrs:
            rendered = " ".join(f"{k}={v}" for k, v in attrs.items())
            logger.log(level, "%s: %s", message, rendered, extra=extra)
        else:
            logger.log(level, "%s", message, extra=extra)
    except Exception:
        pass


class OnceSet:
    """Remembers up to MAX_DISTINCT_VALUES values, for once-only warnings."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: set[str] = set()

    def first(self, value: str) -> bool:
        """Whether ``value`` is new (and remember it); a value past the bound
        is never new."""
        with self._lock:
            if value in self._seen or len(self._seen) >= MAX_DISTINCT_VALUES:
                return False
            self._seen.add(value)
            return True
