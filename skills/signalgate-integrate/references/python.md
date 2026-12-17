# Python

The Python client of SignalGate Open Source, for Step 4 of
[SKILL.md](../SKILL.md), whose rules this sketch follows. The reference is
the client's
[README](https://github.com/SignalGate/signalgate/blob/main/clients/python/README.md).

## Install

The distribution is `signalgate-oss` and the import name is
`signalgate_oss`. It needs Python 3.10 or later, and its one runtime
dependency is `requests`.

- After the first release: `pip install signalgate-oss`.
- Before it, from a checkout of the repository, into the app's virtual
  environment: `pip install /path/to/signalgate/clients/python`.

Declare it in the app's manifest, pinned to the server's release:
`signalgate-oss==X.Y.Z` in `requirements.txt`, or in the `dependencies` of
`pyproject.toml`. Before the first release the name is on no package index:
never add the bare name. Add the checkout as a direct reference
(`signalgate-oss @ file:///path/to/signalgate/clients/python`) and tell the
user.

## The gate

```python
import atexit
import logging
import os

from signalgate_oss import Client, Event

log = logging.getLogger(__name__)

# One client per process, built at startup and shared.
sg = Client(os.environ["SIGNALGATE_OSS_URL"], os.environ["SIGNALGATE_OSS_API_KEY"])
atexit.register(sg.close)  # delivers the queued log events at exit


def signup(form, client_ip):  # client_ip from the framework's trusted-proxy setting
    user_id = form["email"]  # already validated by the app: present, at most 128 characters
    # A ServerError (a bad API key, base URL or event) propagates: never an allow.
    verdict = sg.check(Event(user_id, client_ip, "signup", envelope=form.get("sg_envelope")))
    log.info("signup check %s: %s (failed open: %s)", verdict.check_id, verdict.action, verdict.failed_open)
    if verdict.is_block():
        return refuse()  # the app's own refusal: no account, no trial
    create_account(form)
    sg.log(Event(user_id, client_ip, "signup", envelope=form.get("sg_envelope_done")))
```

`Event(user_id, ip, method, *, timestamp=None, envelope=None, custom=None)`:
an `envelope` of `None` or `""` is left out. `verdict` is a `CheckResult`
with `check_id`, `action`, `envelope_error`, `failed_open` and `is_block()`.

## The target

```python
sg.log(Event(phone, client_ip, "otp_verified", envelope=form.get("sg_envelope")))
```

## Notes

- Flask: `request.remote_addr`, with Flask's `ProxyFix` configured behind a
  proxy.
- A process the app runs itself under a service manager (`python app.py`, a
  worker script): also exit on SIGTERM so `atexit` runs, with
  `signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))` in its startup.
  Never add that line to an app that gunicorn, uWSGI or mod_wsgi imports.
  The server owns its workers' signals, the line can end a request between
  the step and its log, and a gunicorn worker already exits normally, so
  `atexit` runs. There, rely on `atexit` or the server's own hook.
- Python drops INFO records when the app configures no logging (the root
  level is WARNING, and Flask's `app.logger` passes INFO only in debug).
  Write the verdict line with the app's own logger at a level its
  configuration emits, or configure INFO; the repository's Flask example
  prints the line.
- Pre-forking servers (gunicorn with `--preload`, uWSGI without
  `lazy-apps`, Celery's prefork pool): call `close()` in every process that
  logs, at that process's shutdown, for example from gunicorn's
  `worker_exit` hook.
- `check()` is synchronous. In an `async` handler, call it through
  `await asyncio.to_thread(sg.check, event)`; `log()` never blocks.
- The client is also a context manager: `with Client(url, key) as sg:`.
