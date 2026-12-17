"""A client built before ``os.fork``, used in the child.

Pre-forking servers (gunicorn with ``--preload``, uWSGI without lazy-apps,
Celery's prefork pool) build the application, and a module-level client with
it, in a parent process and then fork workers. The child runs only the thread
that called fork. Its client must be a client of its own: it delivers its
own log events and counts its own drops, keeps the one deadline of every
attempt, and never sends on a connection the parent opened; the events the
parent had queued at the fork are the parent's alone. And whatever the
parent's threads were doing at the fork, nothing in the child waits on a lock
one of them held: the fork returns, and the child exits.

Each test forks; the child reports through a pipe and leaves with
``os._exit`` (or, from an interpreter of its own, through its normal exit).
The stub serves both processes from the parent.
"""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import urllib3.poolmanager

from signalgate_oss import _http

from ._stub import TEST_CHECK_ID, StubRequest, accepted, check_or_log, dribble, verdict
from .conftest import TEST_API_KEY, sample_event, wait_for

CLIENT_DIR = Path(__file__).resolve().parent.parent

pytestmark = [
    pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork"),
    # A fork of a process with threads (the stub's) is the case under test.
    pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning"),
]


class Child:
    """A forked child running ``fn``; :meth:`result` is what it returned."""

    def __init__(self, fn: Callable[[], Any]) -> None:
        read, write = os.pipe()
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                os.close(read)
                try:
                    out: dict[str, Any] = {"ok": fn()}
                except BaseException as exc:  # handed to the parent
                    out = {"error": f"{type(exc).__name__}: {exc}"}
                data = json.dumps(out).encode("utf-8")
                while data:
                    data = data[os.write(write, data) :]
                code = 0
            finally:
                os._exit(code)
        os.close(write)
        self._pid, self._read = pid, read

    def result(self, timeout_s: float = 20.0) -> Any:
        chunks: list[bytes] = []
        deadline = time.monotonic() + timeout_s
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    os.kill(self._pid, signal.SIGKILL)
                    pytest.fail(f"the child did not finish within {timeout_s} s")
                ready, _, _ = select.select([self._read], [], [], left)
                if ready:
                    chunk = os.read(self._read, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
        finally:
            os.close(self._read)
            _, status = os.waitpid(self._pid, 0)
        out = json.loads(b"".join(chunks) or b"{}")
        if "error" in out:
            pytest.fail(f"in the child: {out['error']}")
        assert os.waitstatus_to_exitcode(status) == 0, out
        return out["ok"]


def _user(req: StubRequest) -> str:
    return str(json.loads(req.body)["user_id"])


@pytest.mark.parametrize("before", ["unused", "used"])
def test_a_client_built_before_the_fork_delivers_the_childs_logs(before, stub, client):
    """A client built before the fork (unused, as a preloaded application's;
    or after a check, a delivered log and a log dropped as invalid_event): in
    the child, three log() calls and close(1.0) deliver 3 requests and the
    child's counters stay at zero; the parent's are unchanged."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    if before == "used":
        c.check(sample_event(user_id="parent-0"))
        c.log(sample_event(user_id="parent-0"))
        c.log(sample_event(user_id="parent-1", envelope="sgo1.\udc80"))
        assert wait_for(lambda: s.count() == 2)
        assert c.metrics().get("log_dropped_total", reason="invalid_event") == 1
    parent = c.metrics().snapshot_flat()

    def child() -> Any:
        for i in range(3):
            c.log(sample_event(user_id=f"child-{i}"))
        c.close(timeout_s=1.0)
        return c.metrics().snapshot_flat()

    assert Child(child).result() == {}
    assert c.metrics().snapshot_flat() == parent
    assert sorted(_user(r) for r in s.requests() if _user(r).startswith("child-")) == [
        "child-0",
        "child-1",
        "child-2",
    ]


_VERDICT = ('{"ok":true,"data":{"check_id":"' + TEST_CHECK_ID + '","action":"block"}}').encode()


def test_a_check_in_the_child_keeps_its_deadline(stub, client):
    """After the parent made a check (its deadline thread runs, its
    connection is kept alive), a child's 200 ms check against a server that
    dribbles the body a byte every 50 ms fails open within 300 ms."""

    def handle(h: Any, req: StubRequest, n: int) -> None:
        if _user(req).startswith("parent-"):
            verdict(h, req, "block")
            return
        h.send_response_only(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(_VERDICT)))
        h.end_headers()
        h.wfile.flush()
        dribble(h, _VERDICT, 0.05)

    s = stub(handle)
    c, logs = client(s.url, check_timeout_ms=200)
    assert c.check(sample_event(user_id="parent-0")).action == "block"

    def child() -> Any:
        start = time.monotonic()
        r = c.check(sample_event(user_id="child-0"))
        return {
            "failed_open": r.failed_open,
            "took": time.monotonic() - start,
            "error_types": logs.failed_open(),
        }

    out = Child(child).result()
    assert out["failed_open"] and out["error_types"] == ["TimeoutError"], out
    assert out["took"] <= 0.3, out


def test_parent_and_child_never_share_a_connection(stub, client):
    """Parent and child each make 30 checks after the fork, the parent over
    the connection it kept alive before it: in 5 runs no verdict crosses
    (the stub blocks the child's users and allows the parent's), and the
    stub sees the child on a connection of its own."""

    def handle(h: Any, req: StubRequest, n: int) -> None:
        verdict(h, req, "block" if _user(req).startswith("child-") else "allow")

    s = stub(handle)
    for run in range(5):
        c, _ = client(s.url)
        assert c.check(sample_event(user_id=f"parent-{run}-warm")).action == "allow"
        kept = s.requests()[-1].client_port

        def child(c: Any = c, run: int = run) -> Any:
            out = []
            for i in range(30):
                r = c.check(sample_event(user_id=f"child-{run}-{i}"))
                out.append([r.action, r.failed_open])
            return out

        forked = Child(child)
        mine = []
        for i in range(30):
            r = c.check(sample_event(user_id=f"parent-{run}-{i}"))
            mine.append([r.action, r.failed_open])
        theirs = forked.result()
        assert theirs == [["block", False]] * 30, (run, theirs)
        assert mine == [["allow", False]] * 30, (run, mine)
        reqs = [r for r in s.requests() if f"-{run}-" in _user(r)]
        child_ports = {r.client_port for r in reqs if _user(r).startswith("child-")}
        parent_ports = {r.client_port for r in reqs if _user(r).startswith("parent-")}
        assert kept in parent_ports
        assert child_ports and not (child_ports & parent_ports), (run, child_ports, parent_ports)


def test_events_queued_at_the_fork_stay_the_parents(stub, client):
    """Three events logged by the parent, one in flight and two queued at
    the fork: the child starts with no event and no count (its own event is
    delivered by its own thread), and the parent delivers its three once,
    over the connection that was in flight at the fork (the child closed its
    copy of it without ending it)."""
    gate = threading.Event()

    def handle(h: Any, req: StubRequest, n: int) -> None:
        if _user(req).startswith("parent-"):
            gate.wait(10.0)
        accepted(h, req)

    s = stub(handle)
    c, _ = client(s.url, log_timeout_ms=5000, log_max_retries=0)
    for i in range(3):
        c.log(sample_event(user_id=f"parent-{i}"))
    assert wait_for(lambda: s.count() == 1)

    def child() -> Any:
        before = c.metrics().snapshot_flat()
        c.log(sample_event(user_id="child-0"))
        c.close(timeout_s=1.0)
        return {"before": before, "after": c.metrics().snapshot_flat()}

    out = Child(child).result()
    assert out["before"] == {}, out
    assert out["after"] == {}, out
    gate.set()
    c.close(timeout_s=5.0)
    assert c.metrics().snapshot_flat() == {}
    users = sorted(_user(r) for r in s.requests())
    assert users == ["child-0", "parent-0", "parent-1", "parent-2"]


def _the_pool_queue(c: Any) -> Any:
    """The queue of idle connections of the one pool of the client's own
    transport. Only the queue is kept: a pool the test held would outlive
    the child's drop of the parent's session."""
    queues = _http._pool_queues(c._transport._session)
    assert len(queues) == 1, queues
    return queues[0]


@contextmanager
def _held_by_a_thread(lock: Any) -> Iterator[None]:
    """A thread of this process holds ``lock`` throughout, as a thread
    lending a connection or returning one to its pool holds the pool's."""
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with lock:
            held.set()
            release.wait(10.0)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert held.wait(5.0)
    try:
        yield
    finally:
        release.set()
        holder.join(5.0)


@pytest.mark.parametrize("pool", ["tracked", "untracked"])
def test_a_pool_lock_a_parent_thread_holds_at_the_fork_does_not_stop_the_child(pool, stub, client):
    """A thread of the parent holds the lock of the client's pool queue
    across the fork (the pool the client builds, or one it does not, as a
    SOCKS proxy's): the child's fork returns, its three logs are delivered
    and close() returns. The child drops the parent's pool, which urllib3
    2.x then drains under that lock. The parent's client still works."""
    s = stub(check_or_log)
    c, _ = client(s.url)
    if pool == "untracked":
        manager = c._transport._session.adapters["http://"].poolmanager
        manager.pool_classes_by_scheme = urllib3.poolmanager.pool_classes_by_scheme
        del manager
    assert c.check(sample_event(user_id="parent-0")).action == "block"
    q = _the_pool_queue(c)
    assert isinstance(q, _http._PoolQueue) == (pool == "tracked")

    def child() -> Any:
        for i in range(3):
            c.log(sample_event(user_id=f"child-{i}"))
        c.close(timeout_s=1.0)
        return c.metrics().snapshot_flat()

    with _held_by_a_thread(q.mutex):
        forked = Child(child)
    assert forked.result(timeout_s=10.0) == {}
    assert sorted(_user(r) for r in s.requests() if _user(r).startswith("child-")) == [
        "child-0",
        "child-1",
        "child-2",
    ]
    assert c.check(sample_event(user_id="parent-1")).action == "block"


@pytest.mark.parametrize("pool", ["in the session", "closed"])
def test_a_child_exits_normally_after_a_parent_thread_held_a_pool_lock(pool, stub):
    """From an interpreter of its own (tests/_fork_exit.py): a thread of the
    parent holds the lock of the client's pool queue across the fork while
    that pool stays alive (in the client's session, or already closed and
    dropped by its manager). The child delivers its three logs and leaves
    through the interpreter's normal exit, where urllib3 2.x drains the
    queue of every pool still alive under its lock: it exits 0 at once."""
    s = stub(check_or_log)
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(CLIENT_DIR / "tests" / "_fork_exit.py"),
            str(CLIENT_DIR),
            s.url,
            TEST_API_KEY,
            "closed" if pool == "closed" else "open",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out == {"child": {}, "exit": 0}, out
    assert sorted(_user(r) for r in s.requests() if _user(r).startswith("child-")) == [
        "child-0",
        "child-1",
        "child-2",
    ]
