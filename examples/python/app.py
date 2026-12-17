"""SignalGate Open Source in a Flask backend: a signup handler and a
one-time-code (OTP) sender, each gated by check() before the action and
recorded by log() after it, and the code check, which logs the step's
success. Run it after the steps in ../README.md:

    pip install -r requirements.txt
    SIGNALGATE_OSS_URL=http://localhost:8080 SIGNALGATE_OSS_API_KEY=sgk_... flask --app app run --port 3000
"""

import atexit
import os
import signal
import sys

from flask import Flask, request
from signalgate_oss import Client, Event

client = Client(os.environ["SIGNALGATE_OSS_URL"], os.environ["SIGNALGATE_OSS_API_KEY"])
atexit.register(client.close)  # delivers the queued log events at exit
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # so a service manager's stop runs the close
app = Flask(__name__)


def event(user_id, method, envelope):
    # The browser's envelope is passed through unparsed; None (the collector
    # could not run) is sent without one. Behind a proxy, configure Flask's
    # ProxyFix so that remote_addr is the client's address.
    return Event(user_id, request.remote_addr, method, envelope=envelope or None)


def gated(method, user_field, action):
    user_id = request.form.get(user_field)
    # A ServerError (a bad API key, base URL or event) propagates: never an allow.
    verdict = client.check(event(user_id, method, request.form.get("sg_envelope")))
    # Keep the check's id in your logs: explain reads the check back by it.
    print(f"{method} check {verdict.check_id}: {verdict.action}", flush=True)
    if verdict.is_block():
        return "refused", 403
    action(request.form)
    # After the action, with a second envelope: each one is single-use.
    client.log(event(user_id, method, request.form.get("sg_envelope_done")))
    return "", 202


@app.post("/signup")
def signup():
    return gated("signup", "email", create_account)


@app.post("/otp/send")
def otp_send():
    return gated("otp_send", "phone", send_code)  # the SMS you pay for


@app.post("/otp/verify")
def otp_verify():
    if not code_matches(request.form.get("phone"), request.form.get("code")):
        return "wrong code", 422
    # The step succeeded: the event the flows' target_method names.
    client.log(event(request.form.get("phone"), "otp_verified", request.form.get("sg_envelope")))
    return "", 204


# Your application's own steps.
def create_account(form):
    pass


def send_code(form):
    pass


def code_matches(phone, code):
    return bool(code)
