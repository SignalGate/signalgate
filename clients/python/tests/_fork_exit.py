"""Run by the tests of ``test_fork`` in an interpreter of its own:
``python -I _fork_exit.py <client dir> <base url> <api key> <pool>``.

The parent makes one check (its pool keeps the connection), then a thread of
it holds the lock of that pool's queue of idle connections across
``os.fork``, as a thread lending or returning a connection does. The pool
stays referred to, so it is still alive when the child exits (as a pool a
thread of the parent was using is). With ``<pool>`` ``closed``, the pool's
manager closed and dropped the pool first, so it is no longer in the
client's session either. The child logs three events, closes the client and
leaves through the interpreter's normal exit, which runs urllib3's pool
finalizers. The parent prints one JSON line: what the child reported
(``null`` if nothing) and its exit code (``null`` if it had not ended within
10 s, when it is killed).
"""

from __future__ import annotations

import json
import os
import select
import signal
import sys
import threading
import time
import warnings
from pathlib import Path
from typing import Any

# The pool, alive until the interpreter's exit.
_KEPT: list[Any] = []


def main(client_dir: str, base_url: str, api_key: str, pool_state: str) -> int:
    sys.path.insert(0, client_dir)
    import signalgate_oss
    from signalgate_oss import Client, Event

    if Path(signalgate_oss.__file__).resolve().parent != Path(client_dir) / "signalgate_oss":
        raise RuntimeError(f"imported signalgate_oss from {signalgate_oss.__file__}")
    # A fork of a process with threads is the case under test.
    warnings.filterwarnings("ignore", category=DeprecationWarning)

    def event(user_id: str) -> Event:
        return Event(user_id, "203.0.113.42", "login", envelope="sgo1.opaque-test-envelope")

    c = Client(base_url, api_key)
    c.check(event("parent-0"))
    manager = c._transport._session.adapters["http://"].poolmanager
    pools = list(manager.pools._container.values())
    if len(pools) != 1:
        raise RuntimeError(f"expected one pool, found {len(pools)}")
    queue = pools[0].pool
    _KEPT.append(pools[0])
    del pools
    if pool_state == "closed":
        manager.clear()  # closes the pool, as the manager does when it drops one
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with queue.mutex:
            held.set()
            release.wait(10.0)

    threading.Thread(target=hold, daemon=True).start()
    if not held.wait(5.0):
        raise RuntimeError("the lock was not taken")
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        for i in range(3):
            c.log(event(f"child-{i}"))
        c.close(timeout_s=1.0)
        os.write(write, json.dumps(c.metrics().snapshot_flat()).encode("utf-8"))
        os.close(write)
        sys.exit(0)  # the interpreter's normal exit: atexit, then the finalizers
    os.close(write)
    release.set()
    reported, code = b"", None
    deadline = time.monotonic() + 10.0
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        ready, _, _ = select.select([read], [], [], 0.02)
        if ready:
            reported += os.read(read, 65536)
        if done:
            code = os.waitstatus_to_exitcode(status)
            break
        if time.monotonic() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            break
    os.close(read)
    c.close(timeout_s=1.0)
    child = json.loads(reported) if reported else None
    print(json.dumps({"child": child, "exit": code}))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:5]))
