"""Runtime selection of the xctrace export-format adapter.

To support a new Xcode: capture real export fixtures under
`tests/fixtures/xcode-<version>/` (scripts/capture_xctrace_fixtures.py), add `vNN.py` with an `XcodeAdapter`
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
    version_text: str  # e.g. "Xcode 27.2 (27B52)", or "" when unavailable
    version: tuple[int, int] | None  # the Xcode version; xctrace's own number differs (Xcode 26.6 ships "16.0")
    adapter: XcodeAdapter
    tested: bool  # an adapter exists for this major version


def parse_xcode_version(xcodebuild_output: str) -> tuple[int, int] | None:
    match = re.search(r"Xcode (\d+)\.(\d+)", xcodebuild_output)
    return (int(match.group(1)), int(match.group(2))) if match else None


def select_adapter(version: tuple[int, int] | None) -> tuple[XcodeAdapter, bool]:
    if version is None:
        return ADAPTERS[-1], False
    eligible = [adapter for adapter in ADAPTERS if adapter.min_version <= version]
    adapter = eligible[-1] if eligible else ADAPTERS[0]
    return adapter, any(a.min_version[0] == version[0] for a in ADAPTERS)


def toolchain_for(xcodebuild_output: str) -> XctraceToolchain:
    """Build the toolchain from `xcodebuild -version` output."""
    version = parse_xcode_version(xcodebuild_output)
    adapter, tested = select_adapter(version)
    build = re.search(r"Build version (\S+)", xcodebuild_output)
    text = f"Xcode {version[0]}.{version[1]}" + (f" ({build.group(1)})" if build else "") if version else ""
    return XctraceToolchain(text, version, adapter, tested)


@functools.cache
def detected_toolchain() -> XctraceToolchain:
    """Detect the active Xcode once per process, via the same `xcrun` that exports."""
    try:
        result = subprocess.run(
            ["xcrun", "xcodebuild", "-version"], capture_output=True, text=True, timeout=10, check=False
        )
        text = result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        text = ""
    return toolchain_for(text)
