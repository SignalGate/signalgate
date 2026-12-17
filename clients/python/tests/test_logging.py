"""The client logs through the standard library's logging."""

from __future__ import annotations

import logging

from signalgate_oss import SDK_VERSION, Client

from ._stub import check_or_log, verdict
from .conftest import TEST_API_KEY, Capture, sample_event


def test_client_logs_the_server_once_at_info(stub, client):
    """The constructor logs the server once at INFO, as scheme://host:port
    (the default port filled in), with the version; check() logs no INFO."""
    s = stub(check_or_log)
    c, logs = client(s.url + "/prefix/")
    c.check(sample_event())
    infos = [r for r in logs.records if r.levelno == logging.INFO]
    assert len(infos) == 1
    assert infos[0].sg_server == s.url and infos[0].sg_version == SDK_VERSION
    assert s.url in infos[0].getMessage() and "/prefix" not in infos[0].getMessage()

    c2, logs2 = client("https://signalgate.example.com/sg")
    assert [r.sg_server for r in logs2.records] == ["https://signalgate.example.com:443"]
    c3, logs3 = client("http://[::1]:9000")
    assert [r.sg_server for r in logs3.records] == ["http://[::1]:9000"]


def test_default_logger_is_the_signalgate_oss_logger(stub, monkeypatch):
    """Without logger= the client writes to logging.getLogger("signalgate_oss"):
    the INFO server line and one WARNING per envelope code reach it."""
    capture = Capture()
    target = logging.getLogger("signalgate_oss")
    monkeypatch.setattr(target, "level", logging.DEBUG)
    target.addHandler(capture)
    try:
        s = stub(lambda h, req, n: verdict(h, req, "allow", "ENVELOPE_MISSING"))
        c = Client(s.url, TEST_API_KEY)
        try:
            c.check(sample_event())
            c.check(sample_event())
        finally:
            c.close(timeout_s=1.0)
    finally:
        target.removeHandler(capture)
    assert capture.count(logging.INFO) == 1
    assert capture.count(logging.WARNING) == 1
    assert all(r.name == "signalgate_oss" for r in capture.records)


def test_a_failing_logger_never_reaches_the_caller(stub):
    """A handler that raises does not break check() or log()."""

    class Broken(logging.Handler):
        def emit(self, record):
            raise RuntimeError("handler down")

        def handleError(self, record):  # noqa: N802 (the stdlib's name)
            raise RuntimeError("still down")

    logger = logging.getLogger("signalgate_oss.test.broken")
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    logger.addHandler(Broken())
    s = stub(lambda h, req, n: verdict(h, req, "notify", "ENVELOPE_MISSING"))
    c = Client(s.url, TEST_API_KEY, logger=logger)
    try:
        assert c.check(sample_event()).action == "notify"
        c.log(sample_event(user_id=""))
    finally:
        c.close(timeout_s=1.0)
