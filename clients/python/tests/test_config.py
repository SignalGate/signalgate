"""The server URL is a required constructor argument.

There is no default host and no environment variable to fall back to, so a
missing or invalid ``base_url`` is a ``ConfigError``, and a valid one is the
only place the client sends requests.
"""

from __future__ import annotations

import logging
from urllib.parse import unquote

import pytest

from signalgate_oss import Client, ConfigError

from ._stub import check_or_log
from .conftest import TEST_API_KEY, new_logger, sample_event, wait_for


@pytest.mark.parametrize("base_url", ["", "   ", None, 8080])
def test_missing_base_url_is_a_config_error(base_url):
    with pytest.raises(ConfigError):
        Client(base_url, TEST_API_KEY)


def test_base_url_is_a_required_argument():
    with pytest.raises(TypeError):
        Client(api_key=TEST_API_KEY)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "base_url",
    [
        "localhost:8080",
        "ftp://localhost:8080",
        "http://",
        "http://:8080",
        "/v1",
        "http://localhost:8080?x=1",
        "http://localhost:8080?",
        "http://localhost:8080#frag",
        "http://localhost:8080#",
        "http://local host:8080",
        "http://local\thost:8080",
        "http://local\nhost:8080",
        "http://localhost:80x0",
        "http://localhost:99999",
        "http://[::1:8080",
    ],
)
def test_invalid_base_url_is_a_config_error(base_url):
    logger, logs = new_logger()
    with pytest.raises(ConfigError):
        Client(base_url, TEST_API_KEY, logger=logger)
    assert logs.records == []


@pytest.mark.parametrize(
    ("suffix", "prefix"),
    [("", ""), ("/", ""), ("/sg//", "/sg"), ("/a/b", "/a/b"), ("/%40team/sg", "/@team/sg")],
)
def test_check_and_log_go_to_the_base_url_only(suffix, prefix, stub, client):
    """check() and log() go to <base_url>/v1/check and <base_url>/v1/log and
    nowhere else. Trailing slashes are stripped and a path prefix is kept,
    also one whose "@" is written %40."""
    s = stub(check_or_log)
    c, _ = client(s.url + suffix)
    c.check(sample_event())
    c.log(sample_event())
    assert wait_for(lambda: s.count() == 2)
    c.close(timeout_s=1.0)
    assert [unquote(r.path) for r in s.requests()] == [f"{prefix}/v1/check", f"{prefix}/v1/log"]


@pytest.mark.parametrize(
    "key", ["", "   ", "sgk_has space", "sgk_line\nbreak", "sgk_tab\t", "sgk_é", None, 42]
)
def test_bad_api_key_is_a_config_error(key):
    """An empty key, or one with a space, control or non-ASCII character, is a
    ConfigError whose message does not repeat the key."""
    with pytest.raises(ConfigError) as exc_info:
        Client("http://localhost:8080", key)
    if isinstance(key, str) and key.strip():
        assert key.strip() not in str(exc_info.value)


def test_any_visible_ascii_key_is_taken():
    """Any visible ASCII key is sent as it is (the server decides)."""
    logger, _ = new_logger()
    Client("http://localhost:8080", "key_of_another_product_0123456789", logger=logger).close(
        timeout_s=0.5
    )


def test_logger_and_transport_types_are_checked():
    with pytest.raises(ConfigError):
        Client("http://localhost:8080", TEST_API_KEY, logger=print)  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        Client("http://localhost:8080", TEST_API_KEY, http=object())  # type: ignore[arg-type]
    adapter = logging.LoggerAdapter(logging.getLogger("signalgate_oss.test.adapter"), {})
    Client("http://localhost:8080", TEST_API_KEY, logger=adapter).close(timeout_s=0.5)
