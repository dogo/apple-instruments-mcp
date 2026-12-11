from __future__ import annotations

import xml.etree.ElementTree as ET

from apple_instruments_mcp.analysis.xcode.base import Resolve, XcodeAdapter


class Xcode26Adapter(XcodeAdapter):
    """xctrace 26.x: frames are wrapped in `<tagged-backtrace><backtrace>`."""

    name = "xcode26"
    min_version = (26, 0)

    def frame_container(self, tagged_backtrace: ET.Element, resolve: Resolve) -> ET.Element | None:
        inner = tagged_backtrace.find("backtrace")
        return resolve(inner) if inner is not None else None
