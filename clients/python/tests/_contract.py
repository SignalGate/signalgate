"""The shared contract fixtures of testdata/contract, read in place.

The repository root is ``Path(__file__).resolve().parents[3]`` (this file is
clients/python/tests/_contract.py), checked by the go.mod that declares the
repository's module. A missing directory or file fails the test; nothing is
skipped. Every loader is strict: an unknown member, a missing one, a
duplicate key or data after the value fails.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from signalgate_oss import CheckResult, Event, Metrics, ServerError

ROOT_MODULE = "github.com/SignalGate/signalgate"
REPO_ROOT = Path(__file__).resolve().parents[3]

CLIENT_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
UUIDV7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DROP_REASONS = ("queue_full", "closed", "retry_exhausted", "rejected", "invalid_event")


def repo_root() -> Path:
    gomod = REPO_ROOT / "go.mod"
    try:
        text = gomod.read_text(encoding="utf-8")
    except OSError:
        pytest.fail(f"no go.mod at {REPO_ROOT}: the contract fixtures cannot be read")
    m = re.search(r"^module\s+(\S+)", text, re.MULTILINE)
    if not m or m.group(1).strip('"') != ROOT_MODULE:
        pytest.fail(f"{gomod} does not declare {ROOT_MODULE}")
    return REPO_ROOT


def contract_dir(sub: str) -> Path:
    d = repo_root() / "testdata" / "contract" / sub
    if not d.is_dir():
        pytest.fail(f"contract fixture directory {d} is missing")
    return d


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate member {k!r}")
        out[k] = v
    return out


def load_strict(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        pytest.fail(f"read fixture {path}: {exc}")
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as exc:
        pytest.fail(f"{path}: {exc}")


def members(
    obj: Any, where: str, required: Iterable[str], optional: Iterable[str] = ()
) -> dict[str, Any]:
    """``obj`` must be an object with every ``required`` member and no member
    outside ``required`` and ``optional``."""
    if not isinstance(obj, dict):
        pytest.fail(f"{where}: want an object, got {type(obj).__name__}")
    req, opt = set(required), set(optional)
    missing = req - obj.keys()
    unknown = obj.keys() - req - opt
    if missing:
        pytest.fail(f"{where}: missing members {sorted(missing)}")
    if unknown:
        pytest.fail(f"{where}: unknown members {sorted(unknown)}")
    return obj


_EXPECT = ("result", "raises", "log", "reason", "attempts", "warn")
_RESULT = (
    "action",
    "is_block",
    "check_id",
    "envelope_error",
    "processing_time_us",
    "request_id",
    "failed_open",
)
_RAISES = ("class", "status", "code", "message_contains", "hint", "details", "request_id")


def _check_expect(x: Any, where: str) -> None:
    members(x, where, (), _EXPECT)
    if "result" in x:
        members(x["result"], f"{where}.result", (), _RESULT)
    if "raises" in x:
        members(x["raises"], f"{where}.raises", ("class",), _RAISES)
        for i, d in enumerate(x["raises"].get("details") or []):
            members(d, f"{where}.raises.details[{i}]", ("field", "issue"), ("message",))


def load_requests() -> dict[str, Any]:
    path = contract_dir("clients") / "requests.v1.json"
    f = members(
        load_strict(path),
        path.name,
        (
            "contract",
            "version",
            "description",
            "directives",
            "paths",
            "headers",
            "forbidden_headers",
            "cases",
        ),
    )
    if f["contract"] != "client-request" or f["version"] != 1 or not f["cases"]:
        pytest.fail(f"{path.name}: contract {f['contract']!r} version {f['version']!r}")
    members(f["paths"], "paths", ("check", "log"))
    for i, c in enumerate(f["cases"]):
        members(
            c,
            f"cases[{i}]",
            ("name", "description", "event", "wire"),
            ("stored_ip", "stored_envelope_error"),
        )
        members(
            c["event"],
            f"cases[{i}].event",
            ("user_id", "ip", "method"),
            ("timestamp", "envelope", "custom"),
        )
    return f


def load_responses() -> dict[str, Any]:
    path = contract_dir("clients") / "responses.v1.json"
    f = members(
        load_strict(path),
        path.name,
        (
            "contract",
            "version",
            "description",
            "directives",
            "expectations",
            "hint",
            "max_answer_bytes",
            "cases",
        ),
    )
    if f["contract"] != "client-response" or f["version"] != 1 or not f["cases"]:
        pytest.fail(f"{path.name}: contract {f['contract']!r} version {f['version']!r}")
    for i, c in enumerate(f["cases"]):
        members(
            c,
            f"cases[{i}]",
            ("name", "description", "route", "status", "headers", "documented", "expect"),
            ("path", "body", "raw_body", "body_bytes"),
        )
        if ("body" in c) == ("raw_body" in c):
            pytest.fail(f"cases[{i}] {c['name']}: exactly one of body and raw_body")
        _check_expect(c["expect"], f"cases[{i}].expect")
    return f


def load_t1() -> dict[str, Any]:
    path = contract_dir("clients") / "t1-scenarios.v1.json"
    f = members(
        load_strict(path),
        path.name,
        ("contract", "version", "description", "directives", "expectations", "setup", "scenarios"),
    )
    if f["contract"] != "client-t1" or f["version"] != 1 or not f["scenarios"]:
        pytest.fail(f"{path.name}: contract {f['contract']!r} version {f['version']!r}")
    for i, s in enumerate(f["scenarios"]):
        members(
            s,
            f"scenarios[{i}]",
            ("name", "description", "base_url", "api_key", "call", "event", "expect", "stored"),
            ("calls",),
        )
        members(
            s["event"],
            f"scenarios[{i}].event",
            ("user_id", "ip", "method"),
            ("timestamp", "envelope", "custom"),
        )
        _check_expect(s["expect"], f"scenarios[{i}].expect")
    return f


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

TS_TEXT = "text"
TS_DATETIME = "datetime"

# A zone other than UTC, so a datetime given in it shows the conversion.
_PLUS_THREE = timezone(timedelta(hours=3))


def client_time(ts: datetime) -> str:
    u = ts.astimezone(timezone.utc)
    return u.strftime("%Y-%m-%dT%H:%M:%S.") + f"{u.microsecond // 1000:03d}Z"


FILL = "$fill:"


def resolve_fill(s: str) -> str:
    """The string a ``"$fill:<length>:<prefix>:<char>"`` directive of
    requests.v1.json stands for (prefix followed by char repeated, length
    characters in all), or ``s`` itself when it is no directive; a malformed
    one fails the test."""
    if not s.startswith(FILL):
        return s
    parts = s[len(FILL) :].split(":", 2)
    if len(parts) != 3 or not parts[0].isdigit() or len(parts[2]) != 1:
        pytest.fail(f"{s[:40]!r} is not $fill:<length>:<prefix>:<char>")
    n, prefix, char = int(parts[0]), parts[1], parts[2]
    if n < len(prefix):
        pytest.fail(f"{s[:40]!r} is shorter than its prefix")
    return prefix + char * (n - len(prefix))


def fixture_event(
    raw: Mapping[str, Any],
    now: datetime,
    resolve: Callable[[str], str] = lambda s: s,
    form: str = TS_TEXT,
) -> Event:
    """An Event from a fixture event (the shared member names). A member that
    is absent or null is None. ``"$now"`` is ``now``, passed as the
    client-form string (``form`` text) or as an aware datetime in a +03:00
    zone (``form`` datetime); ``resolve`` maps the other strings (a
    ``$fill:`` directive)."""

    def text(name: str) -> Any:
        v = raw.get(name)
        return resolve(v) if isinstance(v, str) else v

    ts: Any = raw.get("timestamp")
    if ts == "$now":
        ts = client_time(now) if form == TS_TEXT else now.astimezone(_PLUS_THREE)
    return Event(
        text("user_id"),
        text("ip"),
        text("method"),
        timestamp=ts,
        envelope=text("envelope"),
        custom=raw.get("custom"),
    )


# ---------------------------------------------------------------------------
# JSON comparison: members in any order, strings exactly, numbers as parsed
# ---------------------------------------------------------------------------


def decode_json(data: bytes | str) -> Any:
    """Decode exactly one JSON value; a duplicate member fails."""
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    return json.loads(text, object_pairs_hook=_no_duplicates)


def json_equal(path: str, want: Any, got: Any) -> str | None:
    """The first difference between two decoded values, or None."""
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return f"{path}: want an object, got {got!r}"
        for k in sorted(want.keys() | got.keys()):
            if k not in got:
                return f"{path}.{k}: missing member"
            if k not in want:
                return f"{path}.{k}: unexpected member"
            diff = json_equal(f"{path}.{k}", want[k], got[k])
            if diff:
                return diff
        return None
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return f"{path}: want an array of {len(want)}, got {got!r}"
        for i, (w, g) in enumerate(zip(want, got, strict=True)):
            diff = json_equal(f"{path}[{i}]", w, g)
            if diff:
                return diff
        return None
    if isinstance(want, bool) or isinstance(got, bool) or want is None or got is None:
        return (
            None
            if (type(want) is type(got) and want == got)
            else f"{path}: want {want!r}, got {got!r}"
        )
    return None if want == got else f"{path}: want {want!r}, got {got!r}"


def check_wire(
    wire: Any, body: bytes, now_text: str, before: datetime, after: datetime
) -> list[str]:
    """Compare a request body with the fixture's wire: ``"$now"`` is
    ``now_text``, ``"$client_now"`` the client's own clock between ``before``
    and ``after`` (within 5 s), in the client form."""
    want = decode_json(json.dumps(wire))
    try:
        got = decode_json(body)
    except ValueError as exc:
        return [f"the body is not one JSON value: {exc}: {body!r}"]
    if not isinstance(got, dict):
        return [f"the body is not an object: {body!r}"]
    errs: list[str] = []
    if isinstance(want.get("envelope"), str):
        want["envelope"] = resolve_fill(want["envelope"])
    if want.get("timestamp") == "$now":
        want["timestamp"] = now_text
    elif want.get("timestamp") == "$client_now":
        s = got.get("timestamp")
        if not isinstance(s, str) or not CLIENT_TIME.match(s):
            errs.append(f"timestamp {s!r} is not UTC RFC 3339 with three fractional digits and Z")
        else:
            ts = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
            if not (before - timedelta(seconds=5) <= ts <= after + timedelta(seconds=5)):
                errs.append(f"timestamp {s} is not the client's now ({before} to {after})")
        want["timestamp"] = s
    diff = json_equal("body", want, got)
    if diff:
        errs.append(f"{diff[:600]}; got {body[:600]!r}")
    return errs


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------


def answer_body(case: Mapping[str, Any]) -> bytes:
    """The exact body the stub writes for a responses.v1.json case."""
    if "raw_body" not in case:
        return json.dumps(case["body"], ensure_ascii=False).encode("utf-8")
    s: str = case["raw_body"]
    n = case.get("body_bytes")
    if n:
        if s.count("$pad") != 1:
            pytest.fail(f"{case['name']}: body_bytes needs exactly one $pad")
        fill = n - (len(s.encode("utf-8")) - len("$pad"))
        if fill < 0:
            pytest.fail(f"{case['name']}: body_bytes {n} is shorter than the raw body")
        s = s.replace("$pad", "x" * fill, 1)
    return s.encode("utf-8")


def base_prefix(case: Mapping[str, Any]) -> str:
    """The base path the case's client is built with: its path minus the
    route's own /v1/<route>."""
    route = "/v1/" + case["route"]
    path = case.get("path")
    if not path:
        return ""
    if not path.endswith(route):
        pytest.fail(f"{case['name']}: path {path!r} does not end in {route}")
    return path[: -len(route)]


# ---------------------------------------------------------------------------
# Outcomes
# ---------------------------------------------------------------------------

_MISSING = object()


def _opt_text(errs: list[str], name: str, want: Any, got: str | None) -> None:
    if want is _MISSING:
        return
    if want is None:
        if got not in (None, ""):
            errs.append(f"{name} = {got!r}, want empty")
    elif want == "$uuidv7":
        if not isinstance(got, str) or not UUIDV7.match(got):
            errs.append(f"{name} = {got!r}, want a UUIDv7")
    elif got != want:
        errs.append(f"{name} = {got!r}, want {want!r}")


def check_outcome(
    expect: Mapping[str, Any], hint: str, result: CheckResult | None, error: BaseException | None
) -> list[str]:
    """Compare a check() outcome with the fixture's result or raises."""
    errs: list[str] = []
    if "result" in expect:
        if error is not None:
            return [f"check() raised {error!r}, want a result"]
        assert result is not None
        r = expect["result"]
        _opt_text(errs, "action", r.get("action", _MISSING), result.action)
        if "is_block" in r and result.is_block() is not r["is_block"]:
            errs.append(f"is_block() = {result.is_block()}, want {r['is_block']}")
        _opt_text(errs, "check_id", r.get("check_id", _MISSING), result.check_id)
        _opt_text(errs, "envelope_error", r.get("envelope_error", _MISSING), result.envelope_error)
        if "processing_time_us" in r and result.processing_time_us != r["processing_time_us"]:
            errs.append(
                f"processing_time_us = {result.processing_time_us!r}, "
                f"want {r['processing_time_us']!r}"
            )
        _opt_text(errs, "request_id", r.get("request_id", _MISSING), result.request_id)
        if "failed_open" in r and result.failed_open is not r["failed_open"]:
            errs.append(f"failed_open = {result.failed_open}, want {r['failed_open']}")
        return errs
    if "raises" in expect:
        x = expect["raises"]
        if x["class"] != "ServerError":
            return [f"unknown error class {x['class']!r} in the fixture"]
        if not isinstance(error, ServerError):
            return [f"check() = ({result!r}, {error!r}), want a ServerError"]
        text = str(error)
        if "status" in x and error.status_code != x["status"]:
            errs.append(f"status_code = {error.status_code}, want {x['status']}")
        if "code" in x and error.code != (x["code"] or ""):
            errs.append(f"code = {error.code!r}, want {x['code']!r}")
        for sub in x.get("message_contains") or []:
            if sub not in error.message or sub not in text:
                errs.append(f"message {error.message!r} / str() {text!r} lacks {sub!r}")
        if "hint" in x:
            has = error.hint == hint and text.endswith("; " + hint)
            if x["hint"] != has or (not x["hint"] and error.hint is not None):
                errs.append(f"hint = {error.hint!r} in {text!r}, want the hint {x['hint']}")
        if "details" in x:
            want = x["details"]
            if len(error.details) != len(want):
                errs.append(f"details = {error.details!r}, want {want!r}")
            else:
                for i, d in enumerate(want):
                    g = error.details[i]
                    if (
                        g.field != d["field"]
                        or g.issue != d["issue"]
                        or ("message" in d and g.message != d["message"])
                    ):
                        errs.append(f"details[{i}] = {g!r}, want {d!r}")
        _opt_text(errs, "request_id", x.get("request_id", _MISSING), error.request_id)
        return errs
    return ["the fixture expects neither a result nor an error for a check"]


def dropped(metrics: Metrics) -> int:
    """The number of log events dropped, under every reason."""
    return sum(metrics.get("log_dropped_total", reason=r) for r in DROP_REASONS)


def counter_outcome(
    call: str, expect: Mapping[str, Any], metrics: Metrics, calls: int = 1
) -> list[str]:
    """Compare the two counters with what follows from the fixture's expect
    for ``calls`` calls: check_failed_open_total counts each failed-open
    check result, and after close() log_dropped_total counts each log under
    the reason of a dropped one and none under any other reason. Every
    queued event ends exactly once, so a log with no drop under any reason
    was sent; what the server received shows the send itself."""
    if call == "check":
        want = calls if (expect.get("result") or {}).get("failed_open") is True else 0
        got = metrics.get("check_failed_open_total")
        return [] if got == want else [f"check_failed_open_total = {got}, want {want}"]
    outcome, reason = expect.get("log"), expect.get("reason")
    if outcome not in ("sent", "dropped") or (outcome == "dropped" and reason not in DROP_REASONS):
        return [f"unknown log outcome {outcome!r} (reason {reason!r}) in the fixture"]
    errs = []
    for r in DROP_REASONS:
        want = calls if outcome == "dropped" and r == reason else 0
        got = metrics.get("log_dropped_total", reason=r)
        if got != want:
            errs.append(f"log_dropped_total{{reason={r!r}}} = {got}, want {want}")
    return errs


def warn_outcome(want: str | None, first: int, final: int) -> list[str]:
    """Compare the WARNING count after the first call (``first``) and after
    every call (``final``) with the fixture's warn."""
    if want is None:
        return []
    if want == "none":
        return [] if final == 0 else [f"{final} WARNING lines, want none"]
    if want == "once":
        return (
            []
            if first == 1 and final == 1
            else [
                f"{first} WARNING lines after the first call and {final} after the last, "
                "want exactly one"
            ]
        )
    if want == "yes":
        return [] if final >= 1 else ["no WARNING line, want one"]
    return [f"unknown warn expectation {want!r}"]
