from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from signalgate_oss import SDK_NAME, SDK_VERSION
from signalgate_oss._ua import build_user_agent

from ._stub import check_or_log
from .conftest import sample_event


def _sent(stub, client, ev) -> tuple[bytes, dict]:
    s = stub(check_or_log)
    c, _ = client(s.url)
    c.check(ev)
    reqs = s.requests()
    assert len(reqs) == 1
    return reqs[0].body, json.loads(reqs[0].body, parse_float=Decimal)


def test_wire_carries_only_the_event_members(stub, client):
    """The body carries the event's members only (user_id, ip, method,
    timestamp, envelope, custom), the envelope verbatim."""
    _, body = _sent(stub, client, sample_event())
    assert sorted(body) == ["custom", "envelope", "ip", "method", "timestamp", "user_id"]
    assert body["envelope"] == "sgo1.opaque-test-envelope"


def test_custom_is_omitted_when_none(stub, client):
    _, body = _sent(stub, client, sample_event(custom=None))
    assert "custom" not in body


def test_custom_empty_mapping_is_sent(stub, client):
    _, body = _sent(stub, client, sample_event(custom={}))
    assert body["custom"] == {}


def test_custom_large_int_preserved(stub, client):
    """Integers keep every digit: 2^53 + 1, 2^64 - 1 and a 30-digit one are
    sent as written, never through a float."""
    raw, body = _sent(
        stub,
        client,
        sample_event(
            custom={"big": 2**53 + 1, "max": 2**64 - 1, "huge": 123456789012345678901234567890}
        ),
    )
    assert body["custom"] == {
        "big": 9007199254740993,
        "max": 18446744073709551615,
        "huge": 123456789012345678901234567890,
    }
    assert b'"big":9007199254740993' in raw


def test_timestamp_is_utc_with_milliseconds(stub, client):
    """An aware datetime in any zone is sent in UTC with milliseconds and Z."""
    ev = sample_event(
        timestamp=datetime(2026, 4, 1, 16, 8, 50, 123456, tzinfo=timezone(timedelta(hours=3)))
    )
    _, body = _sent(stub, client, ev)
    assert body["timestamp"] == "2026-04-01T13:08:50.123Z"


def test_text_is_sent_as_utf8_without_escapes(stub, client):
    """Non-ASCII text and "<", ">" and "&" are sent as written in UTF-8."""
    raw, body = _sent(stub, client, sample_event(user_id="ü<&>✓", custom={"note": "é"}))
    assert body["user_id"] == "ü<&>✓"
    assert "ü<&>✓".encode() in raw and b"\\u" not in raw


def test_body_is_compact(stub, client):
    raw, _ = _sent(stub, client, sample_event())
    assert b": " not in raw and b", " not in raw


def test_user_agent_format():
    """signalgate-oss-python/<version> (python/<version>; <os>)."""
    ua = build_user_agent()
    assert SDK_NAME == "signalgate-oss-python"
    assert re.match(
        rf"^{re.escape(SDK_NAME)}/{re.escape(SDK_VERSION)} \(python/[^;)]+; [^)]+\)$", ua
    ), ua
