"""The data plane's wire: the request body and the two kinds of answer."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, NamedTuple

from ._constants import BASE_URL_HINT, MAX_ENVELOPE_BYTES, OVERSIZED_ENVELOPE
from ._errors import ConfigError, Detail, ServerError
from ._http import HttpResponse
from ._models import CheckResult, Event

_NOT_UNICODE = "the event holds text that is not valid Unicode (a lone surrogate)"


class Encoded(NamedTuple):
    """The request body of one event, and whether its envelope was replaced
    by :data:`OVERSIZED_ENVELOPE` because it was longer than the bound."""

    body: bytes
    envelope_replaced: bool


def envelope_size(envelope: str) -> int:
    """The bytes ``envelope`` takes inside the request body: the JSON
    string's content as this client's encoder writes it (escapes included,
    quotes excluded), in UTF-8. Raises UnicodeEncodeError for a lone
    surrogate."""
    return len(json.dumps(envelope, ensure_ascii=False).encode("utf-8")) - 2


def format_timestamp(ts: datetime) -> str:
    """UTC RFC 3339 with exactly three fractional digits and ``Z``."""
    u = ts.astimezone(timezone.utc)
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T"
        f"{u.hour:02d}:{u.minute:02d}:{u.second:02d}.{u.microsecond // 1000:03d}Z"
    )


def _require_text(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"event.{name} must be a string, got {type(value).__name__}")
    if value == "":
        raise ConfigError(f"event.{name} is required")
    return value


def _check_keys(value: object, path: str) -> None:
    """Every object key in ``value`` must be a string: ``json.dumps`` would
    turn an int, float, bool or None key into text silently (and two keys
    such as ``1`` and ``"1"`` into a duplicate member)."""
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ConfigError(
                    f"{path} has a {type(k).__name__} key; every key of a JSON object is a string"
                )
            _check_keys(v, path)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check_keys(v, path)


def encode_event(event: object, now: datetime) -> Encoded:
    """Validate ``event`` and encode it once, on the caller's thread, into the
    bytes every attempt sends.

    A missing timestamp is ``now``. An envelope longer than
    :data:`MAX_ENVELOPE_BYTES` as the body carries it is replaced by
    :data:`OVERSIZED_ENVELOPE`, so the server answers it as an envelope it
    cannot use instead of refusing the whole body; text that is not valid
    Unicode is refused whatever its length. ``custom`` is read only here, so a
    later change to it cannot reach the log worker. Any failure is a
    :class:`ConfigError` whose message names the member, never its value.
    """
    if not isinstance(event, Event):
        raise ConfigError(f"the event must be a signalgate_oss.Event, got {type(event).__name__}")
    body: dict[str, Any] = {
        "user_id": _require_text("user_id", event.user_id),
        "ip": _require_text("ip", event.ip),
        "method": _require_text("method", event.method),
    }

    ts = event.timestamp
    if ts is None:
        body["timestamp"] = format_timestamp(now)
    elif isinstance(ts, datetime):
        try:
            aware = ts.tzinfo is not None and ts.utcoffset() is not None
        except Exception:
            aware = False
        if not aware:
            raise ConfigError(
                "event.timestamp is a naive datetime; pass a timezone-aware one "
                "(for example datetime.now(timezone.utc)) or None for now"
            )
        try:
            body["timestamp"] = format_timestamp(ts)
        except (OverflowError, ValueError):
            raise ConfigError("event.timestamp is outside the years 1 to 9999 in UTC") from None
    elif isinstance(ts, str):
        if ts == "":
            raise ConfigError("event.timestamp is empty; pass None for now")
        body["timestamp"] = ts
    else:
        raise ConfigError(
            "event.timestamp must be a timezone-aware datetime, an RFC 3339 string or None, "
            f"got {type(ts).__name__}"
        )

    envelope = event.envelope
    replaced = False
    if envelope is not None:
        if not isinstance(envelope, str):
            raise ConfigError(
                f"event.envelope must be a string or None, got {type(envelope).__name__}"
            )
        if envelope != "":
            try:
                size = envelope_size(envelope)
            except UnicodeEncodeError:
                raise ConfigError(_NOT_UNICODE) from None
            if size > MAX_ENVELOPE_BYTES:
                envelope, replaced = OVERSIZED_ENVELOPE, True
            body["envelope"] = envelope

    custom = event.custom
    if custom is not None and not isinstance(custom, Mapping):
        raise ConfigError(f"event.custom must be a mapping or None, got {type(custom).__name__}")

    if custom is not None:
        try:
            body["custom"] = dict(custom)
        except Exception as exc:  # raised by the caller's own mapping
            raise ConfigError(
                f"event.custom cannot be read as a mapping: it raised {type(exc).__name__}"
            ) from None

    try:
        text = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if custom is not None:
            _check_keys(body["custom"], "event.custom")
        return Encoded(text.encode("utf-8"), replaced)
    except ConfigError:
        raise
    except UnicodeEncodeError:
        raise ConfigError(_NOT_UNICODE) from None
    except RecursionError:
        raise ConfigError("event.custom is nested too deeply to be sent as JSON") from None
    except (TypeError, ValueError) as exc:
        # json's own messages name a type or the rule broken (an unsupported
        # type, a non-finite float, a cycle), never a value.
        raise ConfigError(f"event.custom cannot be encoded as JSON: {exc}") from None
    except Exception as exc:  # raised by the caller's own mapping or value
        raise ConfigError(
            f"event.custom cannot be encoded as JSON: reading it raised {type(exc).__name__}"
        ) from None


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _strict_json(body: bytes) -> Any:
    """Exactly one JSON value in UTF-8: ``NaN`` and ``Infinity`` are refused
    (Python's json accepts them; the server never sends them)."""
    return json.loads(body.decode("utf-8"), parse_constant=_reject_constant)


def header(resp: HttpResponse, name: str) -> str | None:
    """The answer's header ``name`` (case-insensitive); ``None`` when absent
    or empty."""
    want = name.lower()
    for k, v in resp.headers.items():
        if k.lower() == want:
            return v or None
    return None


def parse_verdict(resp: HttpResponse) -> CheckResult | None:
    """Read a 2xx check answer: ``{"data": {"check_id", "action",
    "processing_time_us"?, "envelope_error"?}}`` with unknown members
    ignored. ``None`` (malformed) when it is not one JSON object, has no
    ``data`` object, lacks a string ``action`` or ``check_id``, or was
    longer than the cap."""
    if resp.truncated or resp.body is None:
        return None
    try:
        top = _strict_json(resp.body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(top, dict):
        return None
    data = top.get("data")
    if not isinstance(data, dict):
        return None
    action = data.get("action")
    check_id = data.get("check_id")
    if not isinstance(action, str) or not isinstance(check_id, str):
        return None
    ptu = data.get("processing_time_us")
    env = data.get("envelope_error")
    return CheckResult(
        check_id=check_id,
        action=action,
        envelope_error=env if isinstance(env, str) and env else None,
        processing_time_us=ptu if isinstance(ptu, int) and not isinstance(ptu, bool) else None,
        request_id=header(resp, "X-Request-Id"),
        failed_open=False,
    )


def _error_body(body: bytes) -> tuple[str, str, str, list[Detail]] | None:
    """The ``error`` of a SignalGate error answer, with typed members: a code,
    a message, a request id and details of ``{field, issue, message?}``.
    ``None`` when the body is not such an answer (or any member has the
    wrong type)."""
    try:
        top = _strict_json(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(top, dict):
        return None
    err = top.get("error")
    if not isinstance(err, dict):
        return None

    def text(v: object) -> str | None:
        if v is None:
            return ""
        return v if isinstance(v, str) else None

    code, message, request_id = (
        text(err.get("code")),
        text(err.get("message")),
        text(err.get("request_id")),
    )
    if code is None or message is None or request_id is None:
        return None
    raw_details = err.get("details")
    details: list[Detail] = []
    if raw_details is not None:
        if not isinstance(raw_details, list):
            return None
        for d in raw_details:
            if d is None:  # a null entry decodes as an empty detail
                details.append(Detail(field="", issue=""))
                continue
            if not isinstance(d, dict):
                return None
            f, i, m = text(d.get("field")), text(d.get("issue")), d.get("message")
            if f is None or i is None or (m is not None and not isinstance(m, str)):
                return None
            details.append(Detail(field=f, issue=i, message=m))
    return code, message, request_id, details


def server_error(resp: HttpResponse) -> ServerError:
    """The :class:`ServerError` of a non-2xx answer.

    A 3xx is ``REDIRECT_REFUSED``. A body that is not a SignalGate error
    (another kind of server, an unreadable body or one over the cap) gives an
    empty code. A 401, a 404 and a 3xx carry the base_url hint.
    """
    status = resp.status_code
    code, message, request_id = "", "", header(resp, "X-Request-Id")
    details: list[Detail] = []
    if 300 <= status < 400:
        code = "REDIRECT_REFUSED"
        message = (
            f"the server answered {status}, a redirect, which this client never follows "
            "(the API key is not sent to another URL)"
        )
    elif resp.body_error is None and not resp.truncated and resp.body is not None:
        parsed = _error_body(resp.body)
        if parsed is not None:
            code, message, rid, details = parsed
            if rid:
                request_id = rid
    hint = BASE_URL_HINT if status in (401, 404) or 300 <= status < 400 else None
    return ServerError(status, code, message, request_id, details, hint)
