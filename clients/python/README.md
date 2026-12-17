# SignalGate Open Source — Python client

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Thin HTTP client for a SignalGate Open Source server. Embed it in your backend
to call the data plane of the server you run: `POST /v1/check` (a synchronous
verdict) and `POST /v1/log` (asynchronous telemetry). The client does **no
crypto**: the envelope is the opaque `sgo1.…` string the browser collector
(`collector/browser` in this repository, `@signalgate/oss-browser`) produces,
and the client forwards it verbatim.

The client calls only the `base_url` you pass to `Client`. There is no default
host, the library reads no SignalGate environment variable, and it follows no
redirect, so the API key is never sent anywhere else.

The [integration guide](../../docs/integration.md) covers the two calls,
verdicts and fail-open, the browser collector and all six clients;
[troubleshooting](../../docs/troubleshooting.md) maps each error to its fix.

## Install

The distribution is `signalgate-oss` and the import name is `signalgate_oss`.
Its version is the SignalGate Open Source release version
(`signalgate_oss.SDK_VERSION`); until the first release it is `0.0.0` and the
package is not on a package index, so install it from a checkout of this
repository, into a virtual environment of its own:

```bash
pip install /path/to/signalgate/clients/python
```

It needs Python 3.10 or later. Its only runtime dependency is `requests`.

## Quickstart

`check()` and `log()` are **two calls at two points in your funnel**, not two
ways to send one event:

- **`check()` — before the action you are gating.** Synchronous; returns a
  verdict you act on. The server records the check.
- **`log()` — after the action completes.** Fire-and-forget telemetry; no
  verdict. These are the events the worker mines rules from.

```python
import os

from signalgate_oss import Client, Event

client = Client(
    os.environ["SIGNALGATE_OSS_URL"],  # e.g. http://localhost:8080
    os.environ["SIGNALGATE_OSS_API_KEY"],  # an sgk_ key issued by your server
)


def signup(form, client_ip):
    event = Event(
        form["email"],
        client_ip,  # from your framework's trusted-proxy setting
        "signup",
        envelope=form.get("sg_envelope"),  # the collector's sgo1 string; None if it could not run
        custom={"plan": "free"},
    )

    # 1. Before the gated action: get a verdict and act on it. A ServerError
    #    is a broken integration (a bad API key, a base URL that is not your
    #    server, a bad event): let it surface, do not treat it as an allow.
    verdict = client.check(event)
    if verdict.is_block():
        raise PermissionError("signup refused")

    create_the_account(form)  # your protected action

    # 2. After the action completes: log it, with its own envelope. The
    #    success event, signup_verified, is logged by the later step that
    #    confirms the account.
    client.log(
        Event(form["email"], client_ip, "signup", envelope=form.get("sg_envelope_done"))
    )
```

The example reads the server URL and API key from environment variables in
application code; the library itself never does. You can call `log()` on its
own for actions you are not gating.

At process shutdown, `client.close()` drains the log queue (by default within
five times `log_timeout_ms`). The client is also a context manager:

```python
with Client("http://localhost:8080", api_key) as client:
    client.check(event)
```

A long-running process registers `close` with `atexit`. Here for a
one-time-code step:

```python
import atexit, os
from signalgate_oss import Client, Event

sg = Client(os.environ["SIGNALGATE_OSS_URL"], os.environ["SIGNALGATE_OSS_API_KEY"])
atexit.register(sg.close)                # delivers the queued log events at exit
# under a service manager, also exit on SIGTERM so atexit runs

def send_code(phone, client_ip, envelope, envelope_done):
    if sg.check(Event(phone, client_ip, "otp_send", envelope=envelope)).is_block():
        return False                     # no SMS for this request
    deliver_sms(phone)                   # the message you pay for
    sg.log(Event(phone, client_ip, "otp_send", envelope=envelope_done))
    return True
```

> **One envelope per call.** The server's replay guard accepts an envelope
> once: a second check with the same envelope gets `envelope_error`
> `REQUEST_REJECTED`, and a second log is answered 202 but not stored. Give
> each call an envelope the collector made for it.

## The event

The rules every client shares are in the integration guide's
[The event](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#the-event) and, for the envelope's size,
[Passing the envelope through](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#passing-the-envelope-through).

`Event(user_id, ip, method, *, timestamp=None, envelope=None, custom=None)`:

| Field | Type | Rule |
|---|---|---|
| `user_id` | `str` | required |
| `ip` | `str` | required |
| `method` | `str` | required |
| `timestamp` | `datetime`, `str` or `None` | optional; `None` is now |
| `envelope` | `str` or `None` | optional; `None` or `""` is left out |
| `custom` | mapping or `None` | optional; `None` is left out, `{}` is sent |

An event that cannot be sent (an empty or non-string `user_id`, `ip` or
`method`, a naive `datetime`, text that is not valid Unicode, or a `custom`
value that is not JSON: a set, bytes, `NaN`, a non-string key, a cycle) makes
`check()` raise `ConfigError` without a request, and `log()` drop the event.

## The verdict

The rules every client shares are in the integration guide's
[Verdicts](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#verdicts).

```python
@dataclass(frozen=True)
class CheckResult:
    # the server's UUIDv7 id of the check (for the admin plane's explain route)
    check_id: str | None
    # allow, dry_run_block or block
    action: str
    # the server's code for an envelope it could not use, else None
    envelope_error: str | None
    processing_time_us: int | None
    # the answer's X-Request-Id
    request_id: str | None
    # the client made this allow up because the server gave no verdict
    failed_open: bool

    def is_block(self) -> bool: ...
```

Only `block` blocks: use `verdict.is_block()`. The constants are
`signalgate_oss.ACTION_ALLOW`, `ACTION_DRY_RUN_BLOCK` and `ACTION_BLOCK`.

## Fail-open and errors

The rules every client shares are in the integration guide's
[Errors and fail-open](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#errors-and-fail-open) and, for the check's one attempt,
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour).

`check()` makes one attempt, never retried, within 3000 ms: one deadline that
covers resolving the host name, connecting (a TLS handshake and a proxy tunnel
included), waiting for the answer and reading its body, however the answer is
framed (kept alive, `Connection: close`, HTTP/1.0 or ended by the close).

A client of an `https` server loads the CA bundle requests verifies with
(certifi's) when it is made, once per process, so a new connection's TLS
set-up does not load it within the deadline (requests 2.32.0 to 2.32.4 load it
themselves, at import). A bundle named by `REQUESTS_CA_BUNDLE` or
`CURL_CA_BUNDLE`, and any bundle used through an `https://` or SOCKS proxy,
is still loaded by urllib3 for each new connection, within the deadline.
Nothing can interrupt that load, and with the OpenSSL 3.0 of
some python.org builds for Windows it can take much of a short timeout: a
call whose deadline passes during it returns when the load ends.

The addresses a name resolves to are raced by family, as Go's dialer races
them: the addresses of the first address's family (IPv6 or IPv4) are tried in
turn, each with an equal share of the time left (at least 2 s of it, or all of
it when less is left); the other family's addresses start 300 ms after the
first connect began, or at once when the first family has failed; the first
connection wins and the others are closed. So a dual-stack name whose IPv6
path drops packets is reached over IPv4 about 300 ms in, at every timeout of
more than 300 ms, and a name with several unreachable addresses still ends
within the one deadline. When no address connects, the error of the first
family's first address is the one reported.

On Windows a refused connect fails only after the system has retried the SYN,
about 2 s later, loopback included. A refused address therefore holds up to
about 2 s of its share there (all of a timeout under 2 s, which then fails
open, or raises TimeoutError with `fail_open=False`; above that the refusal
is reported about 2 s in), and the other family starts at 300 ms, not at
once: `http://localhost:<port>` to a server that listens on 127.0.0.1 alone
takes 300 ms more for each new connection than `http://127.0.0.1:<port>`
(at a timeout of 300 ms or less, each new connection times out instead).

A resolver that does not answer holds a call no longer than the deadline
either. The lookup goes on in the background, shared by the calls that wait
for it meanwhile; once no call waits for it any more, the next call starts a
fresh lookup, so one lost query does not hold every call for that name until
the system resolver gives up. At most 4 lookups of one name are in flight; past
that a call waits for the newest of them.

With `fail_open=True` (the default), an outage returns
`CheckResult(action="allow", failed_open=True)`. `fail_open=False` raises the
error instead.

```python
from signalgate_oss import ServerError

try:
    verdict = client.check(event)
except ServerError as e:
    # e.status_code, e.code, e.message, e.request_id, e.details, e.hint
    raise RuntimeError(f"signalgate refused the check: {e}") from e
```

A 401, a 404 and a refused redirect carry the hint
*"is base_url your SignalGate Open Source server?"* in `e.hint`, and `str(e)`
ends with it. `e.details` lists the fields a 400 names
(`[Detail(field="ip", issue="invalid", message=...)]`).

The errors are `ConfigError` (bad configuration, an event that cannot be sent,
or a closed client), `TimeoutError`, `NetworkError` and `ServerError`, all
subclasses of `signalgate_oss.SignalGateError`.

## The log queue

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under `log` and `close`.

`log()` never blocks and never raises. One daemon thread, started by the first
`log()`, delivers the queue.

At its deadline, `close(timeout_s=None)` interrupts the attempt in flight
also while it is still resolving the name or connecting. After `close()`,
`check()` raises `ConfigError`.

## Forking servers

Pre-forking servers build the application, and a module-level client with it,
in one process and then fork their workers from it: gunicorn with `--preload`,
uWSGI without `lazy-apps` (its default) and Celery's prefork pool. A client
built before the fork works in each child, as a client of that child's own:

- the child opens its own connections and never sends on one the parent
  opened (it closes its copies of the parent's connections without ending
  them for the parent), so neither process can read the other's answer;
- it has its own deadline thread, so every attempt keeps its one deadline, and
  its own log thread, started by its first `log()`;
- its log queue starts empty and its counters at zero: the events the parent
  had queued at the fork are the parent's, delivered or dropped by the parent
  alone, and each process counts only its own failed-open checks and drops;
- whatever the parent's threads were doing at the fork (a check or a log
  delivery in flight), the fork returns in the child and the child exits
  normally: the client never waits there on a lock one of them held.

Call `close()` in every process that logs, at that process's shutdown (for
example from gunicorn's `worker_exit` hook or an `atexit` handler in the
worker); the parent's `close()` drains only the parent's queue. A client
closed before the fork stays closed in the child. This covers the transport
the client builds, and any `HttpTransport`; an injected transport of your own
must handle a fork itself. Building the client after the fork (gunicorn's
`post_fork` hook, uWSGI's `lazy-apps`) works as well.

## Configuration

`Client(base_url, api_key, *, ...)`. `base_url` must be an absolute `http` or
`https` URL with a host and without user info, query or fragment; a path
prefix is kept (for a server behind a reverse proxy at a sub-path) and
trailing slashes are stripped. A `base_url` that holds an `@` anywhere is
refused, since a password whose `/`, `?` or `#` is not escaped ends the host
early and would leave the user name as the host; write an `@` of a path as
`%40`. `api_key` must be non-empty visible ASCII. No error message repeats the
URL, any part of it (the scheme included) or the key.

```python
Client(
    "http://localhost:8080",
    api_key,
    check_timeout_ms=3000,
    log_timeout_ms=1000,
    log_queue_capacity=10000,
    log_max_retries=3,
    log_retry_base_ms=200,
    fail_open=True,
)
```

| Option | Default | Meaning |
|---|---|---|
| `check_timeout_ms` | `3000` | the deadline of one check, the answer's body included (an int, at least 1) |
| `log_timeout_ms` | `1000` | the deadline of each log attempt, the answer's body included (at least 1) |
| `log_queue_capacity` | `10000` | the bounded log queue (at least 1) |
| `log_max_retries` | `3` | retries after the first attempt (so 4 attempts) |
| `log_retry_base_ms` | `200` | the backoff base (200, 400, 800 ms) |
| `fail_open` | `True` | on an outage `check()` returns an allow marked `failed_open` |
| `http` | real HTTP | inject a `Transport` (tests) |
| `logger` | `logging.getLogger("signalgate_oss")` | a `logging.Logger` or `LoggerAdapter` the client writes to |

The client reads at most 64 KiB of any answer, whatever its status (a
redirect's included), and never inflates a compressed one
(`signalgate_oss.MAX_ANSWER_BYTES`): a longer 2xx is malformed and fails open,
a longer 5xx fails open on `check()` and is retried on `log()` like any 5xx, a
longer 4xx gives a `ServerError` with an empty code, and a longer redirect
still gives `REDIRECT_REFUSED`. It honours the proxy settings `requests`
reads (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), never reads `~/.netrc`
(whose entry for the host would replace the API key) and keeps no cookie.

## Logging

The rules every client shares are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Logging.

The client writes to the standard library's `logging`: the logger given as
`logger=`, else `logging.getLogger("signalgate_oss")`. Each line's attributes
are also on the record as `sg_<name>` (for example `record.sg_server`). To
silence the client, raise the level of its logger:
`logging.getLogger("signalgate_oss").setLevel(logging.CRITICAL + 1)`.

## Metrics

The counters, with their labels and when each is counted, are in the
integration guide's [Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Counters.

```python
m = client.metrics()
m.get("check_failed_open_total")
m.get("log_dropped_total", reason="queue_full")
m.snapshot_flat()  # every counter, e.g. 'log_dropped_total{reason="closed"}'
```

## User-Agent

The headers every client sends are in the integration guide's
[Shared behaviour](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/docs/integration.md#shared-behaviour), under Headers.
Every request carries `User-Agent: signalgate-oss-python/<version> (python/<python_version>; <os>)`.

## Tests

The Python client's row of CONTRIBUTING's [Build and test](https://github.com/SignalGate/signalgate/blob/v0.1.0-rc.1/CONTRIBUTING.md#build-and-test) says what to install and how to run its tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
