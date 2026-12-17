from __future__ import annotations

import platform

from ._constants import SDK_NAME, SDK_VERSION


def build_user_agent() -> str:
    return (
        f"{SDK_NAME}/{SDK_VERSION} "
        f"(python/{platform.python_version()}; {platform.system().lower()})"
    )
