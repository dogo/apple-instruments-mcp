"""Runtime selection of the xctrace export-format adapter.

To support a new Xcode: capture real export fixtures under
`tests/fixtures/xctrace-<version>/`, add `vNN.py` with an `XcodeAdapter`
subclass, and append it to `ADAPTERS`.
"""

from __future__ import annotations

import functools
import re
import subprocess
from dataclasses import dataclass

from apple_instruments_mcp.analysis.xcode.base import XcodeAdapter
from apple_instruments_mcp.analysis.xcode.v26 import Xcode26Adapter
from apple_instruments_mcp.analysis.xcode.v27 import Xcode27Adapter

ADAPTERS: tuple[XcodeAdapter, ...] = (Xcode26Adapter(), Xcode27Adapter())  # ascending min_version


@dataclass(frozen=True)
class XctraceToolchain:
    version_text: str  # e.g. "xctrace version 27.2 (27B52)", or "" when unavailable
    version: tuple[int, int] | None
    adapter: XcodeAdapter
    tested: bool  # an adapter exists for this major version


def parse_xctrace_version(text: str) -> tuple[int, int] | None:
    match = re.search(r"xctrace version (\d+)\.(\d+)", text)
    return (int(match.group(1)), int(match.group(2))) if match else None


def select_adapter(version: tuple[int, int] | None) -> tuple[XcodeAdapter, bool]:
    if version is None:
        return ADAPTERS[-1], False
    eligible = [adapter for adapter in ADAPTERS if adapter.min_version <= version]
    adapter = eligible[-1] if eligible else ADAPTERS[0]
    return adapter, any(a.min_version[0] == version[0] for a in ADAPTERS)


def toolchain_for(version_text: str) -> XctraceToolchain:
    version = parse_xctrace_version(version_text)
    adapter, tested = select_adapter(version)
    return XctraceToolchain(version_text.strip(), version, adapter, tested)


@functools.cache
def detected_toolchain() -> XctraceToolchain:
    """Detect the active xctrace once per process (same `xcrun` that exports)."""
    try:
        result = subprocess.run(
            ["xcrun", "xctrace", "version"], capture_output=True, text=True, timeout=10, check=False
        )
        text = result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    return toolchain_for(text)
