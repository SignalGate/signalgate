"""``Metrics.snapshot_flat()``: flat string keys for delta loops."""

from __future__ import annotations

from signalgate_oss import Metrics


def test_snapshot_flat_renders_unlabeled_counters_as_bare_names():
    m = Metrics()
    m.inc("check_failed_open_total")
    m.inc("check_failed_open_total")
    assert m.snapshot_flat() == {"check_failed_open_total": 2}


def test_snapshot_flat_renders_labels_in_prometheus_style():
    m = Metrics()
    m.inc("log_dropped_total", reason="queue_full")
    m.inc("log_dropped_total", reason="closed")
    flat = m.snapshot_flat()
    assert flat['log_dropped_total{reason="queue_full"}'] == 1
    assert flat['log_dropped_total{reason="closed"}'] == 1


def test_snapshot_flat_sorts_multiple_labels_deterministically():
    m = Metrics()
    m.inc("x_total", zeta="2", alpha="1")
    m.inc("x_total", alpha="1", zeta="2")  # same counter, kwargs reordered
    assert m.snapshot_flat() == {'x_total{alpha="1",zeta="2"}': 2}


def test_snapshot_flat_agrees_with_snapshot_totals():
    m = Metrics()
    m.inc("a_total")
    m.inc("b_total", 4, k="v", n="3")
    flat = m.snapshot_flat()
    assert len(flat) == len(m.snapshot())
    assert sum(flat.values()) == sum(m.snapshot().values()) == 5
