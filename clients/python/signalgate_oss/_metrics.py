from __future__ import annotations

import threading
from typing import Any


class Metrics:
    """Thread-safe labelled counters.

    A counter is identified by its name plus its set of label pairs; label
    order is irrelevant. The client increments them; callers read them through
    :meth:`get`, :meth:`snapshot` and :meth:`snapshot_flat`.

    The counters: ``check_failed_open_total`` and
    ``log_dropped_total{reason}``.

    In a child process made by ``os.fork`` the counters of every client start
    again at zero (the parent's stay the parent's).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, frozenset[tuple[str, str]]], int] = {}

    def _restart(self) -> None:
        """Zero every counter with a new lock: in a child process the lock
        may be held by a thread of the parent that does not exist here."""
        self._lock = threading.Lock()
        self._counters = {}

    @staticmethod
    def _key(name: str, labels: dict[str, Any]) -> tuple[str, frozenset[tuple[str, str]]]:
        return name, frozenset((k, str(v)) for k, v in labels.items())

    def inc(self, name: str, amount: int = 1, **labels: Any) -> None:
        key = self._key(name, labels)
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + amount

    def get(self, name: str, **labels: Any) -> int:
        """The value of the counter ``name`` with exactly ``labels`` (0 when
        it was never incremented)."""
        key = self._key(name, labels)
        with self._lock:
            return self._counters.get(key, 0)

    def snapshot(self) -> dict[tuple[str, frozenset[tuple[str, str]]], int]:
        with self._lock:
            return dict(self._counters)

    def snapshot_flat(self) -> dict[str, int]:
        """Snapshot with flat, stable string keys instead of tuple keys.

        Unlabelled counters render as ``"name"``; labelled counters render in
        Prometheus exposition style with labels sorted by key, e.g.
        ``'log_dropped_total{reason="queue_full"}'``. Keys are deterministic,
        so consumers can diff two snapshots for a metrics-delta loop.
        """
        with self._lock:
            counters = dict(self._counters)
        flat: dict[str, int] = {}
        for (name, labels), value in counters.items():
            if labels:
                rendered = ",".join(f'{k}="{v}"' for k, v in sorted(labels))
                flat[f"{name}{{{rendered}}}"] = value
            else:
                flat[name] = value
        return flat
