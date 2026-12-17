"""The package is signalgate-oss, imported as signalgate_oss."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import signalgate_oss

CLIENT_DIR = Path(__file__).resolve().parent.parent


def test_the_package_imports_without_site_packages_but_requests():
    """The package itself resolves from this directory (no install)."""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import signalgate_oss, pathlib; "
            "print(pathlib.Path(signalgate_oss.__file__).resolve().parent)",
        ],
        cwd=CLIENT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert Path(proc.stdout.strip()) == CLIENT_DIR / "signalgate_oss"


def _table(text: str, name: str) -> str:
    m = re.search(rf"^\[{re.escape(name)}\]\s*$(.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
    assert m, f"pyproject.toml has no [{name}] table"
    return m.group(1)


def test_pyproject_names_the_package():
    text = (CLIENT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    project = _table(text, "project")
    assert re.search(r'^name = "signalgate-oss"$', project, re.MULTILINE)
    assert re.search(
        rf'^version = "{re.escape(signalgate_oss.SDK_VERSION)}"  # set by make set-version$',
        project,
        re.MULTILINE,
    )
    assert '"Private :: Do Not Upload"' in project
    assert re.search(r'^dependencies = \[\s*"requests>=2.28",\s*\]', project, re.MULTILINE)
    assert re.search(
        r'^packages = \["signalgate_oss"\]$',
        _table(text, "tool.hatch.build.targets.wheel"),
        re.MULTILINE,
    )
    force = _table(text, "tool.hatch.build.targets.wheel.force-include")
    assert '"signalgate_oss/py.typed" = "signalgate_oss/py.typed"' in force
    sdist = re.findall(r'"([^"]+)"', _table(text, "tool.hatch.build.targets.sdist"))
    assert sdist == ["signalgate_oss", "README.md", "LICENSE", "NOTICE", "pyproject.toml"]
    assert re.search(r'^license-files = \["LICENSE", "NOTICE"\]$', project, re.MULTILINE)
    assert re.search(r'^files = \["signalgate_oss"\]$', _table(text, "tool.mypy"), re.MULTILINE)
    assert re.search(
        r'^testpaths = \["tests"\]$', _table(text, "tool.pytest.ini_options"), re.MULTILINE
    )


def test_the_classifiers_name_every_supported_python():
    """requires-python is >=3.10, and the version classifiers name 3.10 up
    to 3.13, the versions the client is tested on."""
    project = _table((CLIENT_DIR / "pyproject.toml").read_text(encoding="utf-8"), "project")
    assert re.search(r'^requires-python = ">=3\.10"$', project, re.MULTILINE)
    versions = re.findall(r'"Programming Language :: Python :: (3\.\d+)"', project)
    assert versions == ["3.10", "3.11", "3.12", "3.13"]


def test_public_surface():
    assert set(signalgate_oss.__all__) == {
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
    }
    assert signalgate_oss.API_VERSION == "v1"
    for cls in (
        signalgate_oss.ConfigError,
        signalgate_oss.TimeoutError,
        signalgate_oss.NetworkError,
        signalgate_oss.ServerError,
    ):
        assert issubclass(cls, signalgate_oss.SignalGateError)
    assert callable(signalgate_oss.Client.metrics)
