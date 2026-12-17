"""An envelope longer than the server accepts is replaced on the wire.

The server bounds the envelope at 48 KiB and the whole body at 64 KiB: an
envelope a browser sent of about 64 KiB or more would get the body refused
(a 413, which check() raises and log() drops as rejected), so the event would
escape both its verdict and its cohort. The client therefore measures the
envelope as the body carries it (the JSON string's content as its encoder
writes it, escapes included and quotes excluded, in UTF-8 bytes) and replaces
one longer than 48 KiB by a fixed envelope one byte over the bound, which the
server answers as an envelope it cannot use: a verdict on check, a stored
event on log. Every case goes through the real transport to a local stub.
"""

from __future__ import annotations

import json
import logging

import pytest

from signalgate_oss import ConfigError
from signalgate_oss._constants import MAX_ENVELOPE_BYTES, OVERSIZED_ENVELOPE
from signalgate_oss._wire import envelope_size

from ._stub import check_or_log
from .conftest import sample_event, wait_for

CASES = {
    "exactly 48 KiB": ("sgo1." + "A" * (MAX_ENVELOPE_BYTES - 5), False),
    "one byte over": ("sgo1." + "A" * (MAX_ENVELOPE_BYTES + 1 - 5), True),
    "70,000 bytes": ("sgo1." + "A" * (70_000 - 5), True),
    "50,000 NUL characters": ("\x00" * 50_000, True),
    "two-byte characters at the bound": ("é" * (MAX_ENVELOPE_BYTES // 2), False),
    "two-byte characters one over": ("é" * (MAX_ENVELOPE_BYTES // 2) + "A", True),
    "escaped quotes over the bound": ('"' * (MAX_ENVELOPE_BYTES // 2 + 1), True),
}


def test_the_bound_and_the_replacement():
    assert MAX_ENVELOPE_BYTES == 49_152
    assert len(OVERSIZED_ENVELOPE.encode("utf-8")) == 49_153
    assert OVERSIZED_ENVELOPE.startswith("sgo1.") and set(OVERSIZED_ENVELOPE[5:]) == {"A"}
    assert envelope_size("\x00" * 50_000) == 300_000
    assert envelope_size('"\\') == 4
    assert envelope_size("é") == 2


def _sent(req_body: bytes) -> str:
    return str(json.loads(req_body)["envelope"])


@pytest.mark.parametrize("call", ["check", "log"])
@pytest.mark.parametrize("name", list(CASES))
def test_an_envelope_over_48_kib_is_replaced(name, call, stub, client):
    """At or under the bound the envelope is sent as it is; over it, the
    body carries the fixed oversized envelope (and stays under the 64 KiB
    body cap), the call goes on (check returns the server's verdict, log is
    delivered), and the replacement is warned once, naming the bound and
    never the envelope."""
    envelope, replaced = CASES[name]
    s = stub(check_or_log)
    c, logs = client(s.url)
    event = sample_event(envelope=envelope)
    if call == "check":
        r = c.check(event)
        assert r.action == "block" and not r.failed_open, r
    else:
        c.log(event)
        assert wait_for(lambda: s.count() == 1), c.metrics().snapshot_flat()
    (req,) = s.requests()
    assert len(req.body) < 64 * 1024 or not replaced
    assert _sent(req.body) == (OVERSIZED_ENVELOPE if replaced else envelope)
    warned = [rec for rec in logs.records if rec.levelno == logging.WARNING]
    assert len(warned) == (1 if replaced else 0)
    if replaced:
        line = warned[0].getMessage()
        assert "replaced" in line and str(MAX_ENVELOPE_BYTES) in line
        assert envelope[:16] not in line


def test_each_replacement_is_sent_and_only_the_first_warned(stub, client):
    """Three oversized envelopes across check() and log(): three replaced on
    the wire, one WARNING; an envelope under the bound in between is sent as
    it is."""
    s = stub(check_or_log)
    c, logs = client(s.url)
    big = "sgo1." + "A" * 60_000
    c.check(sample_event(envelope=big))
    c.check(sample_event(envelope="sgo1.small"))
    c.log(sample_event(envelope=big))
    c.check(sample_event(envelope=big))
    c.close(timeout_s=5.0)
    assert logs.count(logging.WARNING) == 1
    sent = [_sent(r.body) for r in s.requests()]
    assert sorted(sent) == sorted([OVERSIZED_ENVELOPE] * 3 + ["sgo1.small"])


def test_an_envelope_that_is_not_unicode_is_refused_whatever_its_length(stub, client):
    """A lone surrogate is never sent, short or over the bound: check()
    raises ConfigError and log() drops the event as invalid_event; nothing is
    replaced."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    for envelope in ("sgo1.\udc80", "sgo1." + "A" * 60_000 + "\udc80"):
        with pytest.raises(ConfigError):
            c.check(sample_event(envelope=envelope))
        c.log(sample_event(envelope=envelope))
    assert c.metrics().get("log_dropped_total", reason="invalid_event") == 2
    assert s.count() == 0
