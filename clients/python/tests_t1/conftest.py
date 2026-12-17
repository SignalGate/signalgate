"""The T1 runner shares the default suite's guards: importing tests.conftest
checks that ``signalgate_oss`` is this directory's package, and its autouse
``_no_proxy`` fixture, registered here by the import, keeps a configured
proxy away from the loopback server."""

from tests.conftest import _no_proxy  # noqa: F401
