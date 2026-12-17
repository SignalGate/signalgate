"""No log line or error repeats the API key, a body, an event value or any
part of the base URL beyond the server's scheme://host:port."""

from __future__ import annotations

import logging

import pytest

from signalgate_oss import Client, ConfigError

from ._contract import dropped
from ._stub import error_answer, verdict
from .conftest import TEST_API_KEY, new_logger, sample_event, wait_for


def test_api_key_never_in_logs(stub):
    """Driven through the real transport over every kind of line (INFO, the
    envelope and action warnings, a refused log, a failed-open check, a
    retried and an exhausted log, a drop at close), with the base URL's path
    prefix and the event's values looked for in every line."""
    secret = "sgk_super-secret-api-key-value-xyz"

    def handle(h, req, n):
        if req.path.endswith("/check") and n == 1:
            verdict(h, req, "notify", "ENVELOPE_MISSING")
        elif req.path.endswith("/check"):
            error_answer(h, req, 500, "INTERNAL_ERROR", "internal error")
        elif n <= 3:
            error_answer(h, req, 401, "UNAUTHORIZED", "Invalid API key")
        else:
            error_answer(h, req, 503, "INTERNAL_ERROR", "down")

    s = stub(handle)
    logger, logs = new_logger()
    c = Client(s.url + "/secret-prefix", secret, logger=logger, log_retry_base_ms=1)
    ev = sample_event(user_id="user-value-never-logged")
    c.check(ev)
    assert c.check(ev).failed_open
    c.log(ev)
    wait_for(lambda: dropped(c.metrics()) == 1)
    c.log(ev)
    wait_for(lambda: dropped(c.metrics()) == 2, 5.0)
    c.close(timeout_s=1.0)

    assert len(logs.records) >= 5, logs.lines()
    levels = {r.levelno for r in logs.records}
    assert {logging.INFO, logging.WARNING, logging.DEBUG} <= levels
    for r, line in zip(logs.records, logs.lines(), strict=True):
        for banned in (
            secret,
            "secret-prefix",
            "/v1/",
            "user-value-never-logged",
            "sgo1.",
            "Bearer",
        ):
            assert banned not in line, f"log line carries {banned!r}: {line}"
        assert getattr(r, "sg_server", None) == s.url, line


# A base URL with user info is refused, and no error or log line repeats any
# part of it, even when the URL does not split, and even when a password's
# unescaped "/", "?" or "#" ends the authority early: then urlsplit sees no
# user info at all and takes the user name as the host and the head of the
# password as the port ("http://admin:2024/secret@…" is host admin, port
# 2024), so a URL with an "@" anywhere is refused before it is split. A
# scheme-less "user:secret@host" splits with scheme "user", which the error
# must not echo either.
USER_INFO_PROBES = [
    ("http://alice:s3cretpw@localhost:8080", ["alice", "s3cret"]),
    ("http://alice@localhost:8080", ["alice"]),
    ("https://alice:s3cretpw@signalgate.example.com/sg", ["alice", "s3cret", "example"]),
    ("http://alice:s3cret pw@localhost:8080", ["alice", "s3cret"]),
    ("http://alice:s3cretpw%zz@localhost:8080", ["alice", "s3cret", "zz"]),
    ("http://admin:2024/secret@localhost:8080", ["admin", "2024", "secret"]),
    ("http://alice/x@localhost:8080", ["alice"]),
    ("http://alice:12?x@localhost:8080", ["alice", "12"]),
    ("http://alice:12#x@localhost:8080", ["alice", "12"]),
    ("http://alice:12/x?y#z@localhost:8080", ["alice", "12"]),
    ("admin:secret@localhost:8080", ["admin", "secret"]),
    ("alice:s3cretpw@localhost:8080", ["alice", "s3cret"]),
    ("tok3nvalue:x@sg.example.com", ["tok3n"]),
    ("  http://alice:s3cretpw@localhost:8080  ", ["alice", "s3cret"]),
    ("http://alice:s3cretpw@/@localhost:8080", ["alice", "s3cret"]),
]


@pytest.mark.parametrize(
    ("base_url", "banned"), USER_INFO_PROBES, ids=[p[0].strip() for p in USER_INFO_PROBES]
)
def test_user_info_refused_and_never_printed(base_url, banned):
    logger, logs = new_logger()
    with pytest.raises(ConfigError) as exc_info:
        Client(base_url, TEST_API_KEY, logger=logger)
    text = str(exc_info.value)
    for part in [*banned, "localhost", "scheme '", 'scheme "']:
        assert part not in text, f"the error {text!r} repeats a part of the URL ({part!r})"
    assert "%40" in text, f"the error {text!r} does not say how to write an @ of a path"
    assert exc_info.value.__cause__ is None
    assert logs.records == []


@pytest.mark.parametrize(
    ("base_url", "banned"),
    [
        ("localhost:8080", "localhost"),
        ("tok3nvalue:x", "tok3n"),
        ("tok3nvalue:x/y", "tok3n"),
        ("ftp://files.example.com", "ftp"),
        ("http:files.example.com", "files"),
        ("http://files.example.com:p0rt", "p0rt"),
        ("http://[files.example.com", "files"),
    ],
)
def test_refused_scheme_and_url_are_never_echoed(base_url, banned):
    """A base URL without a scheme, with one other than http and https, or
    that does not split, is refused without echoing any part of it (urlsplit
    reads "host:port" and "token:x" with the host or the token as the
    scheme, and quotes a bad port in its own error)."""
    logger, logs = new_logger()
    with pytest.raises(ConfigError) as exc_info:
        Client(base_url, TEST_API_KEY, logger=logger)
    text = str(exc_info.value)
    assert banned not in text and "example" not in text, text
    assert exc_info.value.__cause__ is None
    assert logs.records == []


def test_errors_name_the_server_by_origin_only(stub, client):
    """A transport error names the server as scheme://host:port only, never
    the path prefix."""
    from signalgate_oss import NetworkError

    from ._stub import closed_port_url

    base = closed_port_url()
    c, _ = client(base + "/secret-prefix", fail_open=False)
    with pytest.raises(NetworkError) as exc_info:
        c.check(sample_event())
    text = str(exc_info.value)
    assert base in text and "secret-prefix" not in text and "/v1/" not in text, text
    assert TEST_API_KEY not in text
