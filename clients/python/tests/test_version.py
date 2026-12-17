"""Version single-sourcing.

The version a user sees in package metadata (``pyproject.toml``) and the
version in the User-Agent (``signalgate_oss/_constants.py:SDK_VERSION``) must
never drift; every component of a release carries the same release value,
``0.0.0`` until the first release commit, whose ``make set-version`` writes
the release into every declaration.

The test reads ``pyproject.toml`` next to the package rather than the
metadata of an installed distribution, so it checks this source tree even
when the package is not installed.
"""

from __future__ import annotations

import re
from pathlib import Path

from signalgate_oss import SDK_NAME, SDK_VERSION
from signalgate_oss._ua import build_user_agent

_PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def _project_version() -> str:
    text = _PYPROJECT.read_text(encoding="utf-8")
    section = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
    assert section, "pyproject.toml has no [project] table"
    match = re.search(r'^version\s*=\s*"([^"]+)"\s*(?:#.*)?$', section.group(1), re.MULTILINE)
    assert match, "pyproject.toml [project] has no version"
    return match.group(1)


def test_sdk_version_matches_package_metadata():
    assert SDK_VERSION == _project_version()


def test_version_is_a_release_version():
    """MAJOR.MINOR.PATCH with an optional pre-release."""
    assert re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", SDK_VERSION)


def test_user_agent_advertises_the_metadata_version():
    """The User-Agent's version fragment is the same single-sourced value."""
    assert build_user_agent().startswith(f"{SDK_NAME}/{_project_version()} ")
