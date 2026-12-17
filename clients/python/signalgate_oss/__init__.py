"""Python client for a SignalGate Open Source server.

It forwards the browser collector's envelope from your backend to the server
you run, on the data plane's two calls: ``POST /v1/check`` (a synchronous
verdict, before the action you gate) and ``POST /v1/log`` (fire-and-forget
telemetry, after the action completes)::

    from signalgate_oss import Client, Event

    client = Client("http://localhost:8080", api_key)
    verdict = client.check(Event(user_id, client_ip, "signup", envelope=envelope))
    if verdict.is_block():
        ...

``base_url`` is required: the client has no default host and reads no
SignalGate environment variable. It follows no redirect, so the API key never
reaches another host. By default it fails open: a timeout, no connection, a
5xx or a malformed answer returns an allow marked ``failed_open``.
"""

from ._constants import (
    ACTION_ALLOW,
    ACTION_BLOCK,
    ACTION_DRY_RUN_BLOCK,
    API_VERSION,
    BASE_URL_HINT,
    MAX_ANSWER_BYTES,
    SDK_NAME,
    SDK_VERSION,
)
from ._errors import (
    ConfigError,
    Detail,
    NetworkError,
    ServerError,
    SignalGateError,
    TimeoutError,
)
from ._http import Halt, HttpResponse, HttpTransport, Transport
from ._metrics import Metrics
from ._models import CheckResult, Event
from .client import Client

__all__ = [
    "ACTION_ALLOW",
    "ACTION_BLOCK",
    "ACTION_DRY_RUN_BLOCK",
    "API_VERSION",
    "BASE_URL_HINT",
    "MAX_ANSWER_BYTES",
    "SDK_NAME",
    "SDK_VERSION",
    "CheckResult",
    "Client",
    "ConfigError",
    "Detail",
    "Event",
    "Halt",
    "HttpResponse",
    "HttpTransport",
    "Metrics",
    "NetworkError",
    "ServerError",
    "SignalGateError",
    "TimeoutError",
    "Transport",
]
