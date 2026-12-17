from __future__ import annotations

import logging
import socket
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import signalgate_oss
from signalgate_oss import Client, Event

from ._stub import Handle, Names, Stub

# The suite must exercise the package in this directory, never another
# distribution that installs the same (or the old) import name into the
# interpreter's site-packages.
_PACKAGE_DIR = Path(__file__).resolve().parent.parent / "signalgate_oss"
if Path(signalgate_oss.__file__).resolve().parent != _PACKAGE_DIR:
    raise RuntimeError(
        f"tests imported signalgate_oss from {signalgate_oss.__file__}, not from {_PACKAGE_DIR}; "
        "run pytest from clients/python"
    )

# The API key of every test client: a short placeholder, never a full-length
# credential.
TEST_API_KEY = "sgk_test-placeholder"

_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "NETRC",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
)


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the host's proxy settings away from the stubs: the stubs are on
    loopback, which requests would otherwise send through a configured
    proxy. A test that exercises a proxy sets its own variables."""
    for name in _PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")


class Capture(logging.Handler):
    """Collects the records of one client's logger."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def count(self, level: int) -> int:
        return sum(1 for r in list(self.records) if r.levelno == level)

    def failed_open(self) -> list[str]:
        """The error_type of each "check failed open" DEBUG line, in order."""
        prefix = "signalgate_oss: check failed open"
        return [
            str(getattr(r, "sg_error_type", None))
            for r in list(self.records)
            if r.levelno == logging.DEBUG and r.getMessage().startswith(prefix)
        ]

    def lines(self) -> list[str]:
        out = []
        for r in list(self.records):
            attrs = " ".join(f"{k}={v}" for k, v in vars(r).items() if k.startswith("sg_"))
            out.append(f"{r.levelname} {r.getMessage()} {attrs}")
        return out


def new_logger() -> tuple[logging.Logger, Capture]:
    """A fresh logger that records every line and passes none on."""
    logger = logging.getLogger(f"signalgate_oss.test.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    capture = Capture()
    logger.addHandler(capture)
    return logger, capture


@pytest.fixture
def stub() -> Iterator[Callable[[Handle], Stub]]:
    """Start stubs answering through a handler; all are closed at the end."""
    started: list[Stub] = []

    def start(handle: Handle) -> Stub:
        s = Stub(handle)
        started.append(s)
        return s

    yield start
    for s in started:
        s.close()


@pytest.fixture
def names(monkeypatch: pytest.MonkeyPatch) -> Iterator[Names]:
    """Made-up ``.test`` host names answered through an injected
    getaddrinfo (the seam urllib3 and the client both call); every other
    name goes to the real resolver. The connects themselves are real."""
    found = Names()
    real = socket.getaddrinfo

    def getaddrinfo(
        host: Any,
        port: Any,
        family: int = 0,
        type: int = 0,  # noqa: A002 (socket.getaddrinfo's name)
        proto: int = 0,
        flags: int = 0,
    ) -> list[Any]:
        if isinstance(host, str) and host in found.table:
            return found.answer(host)
        return real(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield found


@pytest.fixture
def client() -> Iterator[Callable[..., tuple[Client, Capture]]]:
    """Build clients with a capturing logger; all are closed at the end."""
    built: list[Client] = []

    def build(base_url: str, api_key: str = TEST_API_KEY, **options: Any) -> tuple[Client, Capture]:
        logger, capture = new_logger()
        c = Client(base_url, api_key, logger=logger, **options)
        built.append(c)
        return c, capture

    yield build
    for c in built:
        c.close(timeout_s=1.0)


def sample_event(**changes: Any) -> Event:
    """A valid event with an envelope and a custom object."""
    fields: dict[str, Any] = {
        "user_id": "u_123",
        "ip": "203.0.113.42",
        "method": "login",
        "envelope": "sgo1.opaque-test-envelope",
        "custom": {"plan": "pro"},
    }
    fields.update(changes)
    return Event(
        fields.pop("user_id"),
        fields.pop("ip"),
        fields.pop("method"),
        **fields,
    )


def wait_for(predicate: Callable[[], bool], timeout_s: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.002)
    return bool(predicate())
