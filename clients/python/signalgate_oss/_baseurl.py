from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ._constants import API_VERSION
from ._errors import ConfigError


@dataclass(frozen=True)
class Endpoints:
    """The only two URLs a client calls, plus the server's origin.

    ``origin`` is ``scheme://host:port`` (the scheme's default port filled
    in), the only form of the URL that log lines and error messages carry.
    """

    check: str
    log: str
    origin: str


_REFUSE_AT = (
    'base_url holds an "@", the mark of user info (user:password@), which is not '
    "allowed: the API key passed to Client is the only credential. Write an "
    '"@" of a path as %40. The URL is not printed, since it may hold a password.'
)
_REFUSE_PARSE = "base_url is not a valid URL; the URL is not printed, since it may hold a password"
_REFUSE_SCHEME = (
    "base_url must be an absolute http or https URL: http://<host>[:<port>] or "
    "https://<host>[:<port>], with an optional path"
)


def parse_base_url(base_url: object) -> Endpoints:
    """Validate ``base_url`` and derive the check and log URLs.

    There is no default host and no environment variable: the caller names
    the server explicitly. ``base_url`` must be an absolute ``http`` or
    ``https`` URL with a host and without user info, a query or a fragment.
    A path prefix is kept (a server behind a reverse proxy at a sub-path);
    trailing slashes are stripped.

    No error message repeats the URL or any part of it, the scheme included,
    so a password written into it is never printed:

    - A URL that holds an ``@`` anywhere is refused before it is parsed.
      Either it carries user info, or a password's unescaped ``/``, ``?`` or
      ``#`` ended the authority early: ``http://admin:2024/secret@host:8080``
      splits as host ``admin``, port ``2024`` (the head of the password) and
      path ``/secret@host:8080``, with no user info, so a check after the
      split alone would accept it, log ``http://admin:2024`` and send the API
      key there. An ``@`` of a path is written ``%40``.
    - The parser's error is never passed on: it can quote a part of the URL
      (a port that is not a number, for example).
    - The scheme is never echoed: ``user:secret@host`` and ``host:port``
      split with the user name (which may be a token) or the host as their
      scheme.
    - Spaces and control characters are refused: ``urlsplit`` silently drops
      a tab or a newline, so ``http://local\\nhost`` would name another host.

    Raises :class:`~signalgate_oss.ConfigError`.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise ConfigError("base_url must be a non-empty string")
    raw = base_url.strip()
    if "@" in raw:
        raise ConfigError(_REFUSE_AT)
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ConfigError(
            "base_url must not contain a space or a control character; "
            "the URL is not printed, since it may hold a password"
        )
    try:
        parts = urlsplit(raw)
        scheme = parts.scheme
        host = parts.hostname
        port = parts.port
        has_user = parts.username is not None or parts.password is not None
    except ValueError:
        raise ConfigError(_REFUSE_PARSE) from None
    if has_user:
        # Unreachable after the "@" refusal; kept as a second guard.
        raise ConfigError(
            "base_url must not carry user info (user:password@); "
            "the API key passed to Client is the only credential"
        )
    if scheme not in ("http", "https"):
        # The scheme is not printed: for "host:port" or "user:secret@host"
        # it is the host or the user name.
        raise ConfigError(_REFUSE_SCHEME)
    if not host:
        raise ConfigError("base_url must include a host")
    if parts.query or parts.fragment or "?" in raw or "#" in raw:
        raise ConfigError("base_url must not carry a query or fragment")
    base = raw.rstrip("/")
    if port is None:
        port = 443 if scheme == "https" else 80
    host_part = f"[{host}]" if ":" in host else host
    return Endpoints(
        check=f"{base}/{API_VERSION}/check",
        log=f"{base}/{API_VERSION}/log",
        origin=f"{scheme}://{host_part}:{port}",
    )


def origin_of(url: str) -> str:
    """``scheme://host:port`` of ``url``; a placeholder when it does not split."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "the server"
    if not host or parts.scheme not in ("http", "https"):
        return "the server"
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    host_part = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host_part}:{port}"
