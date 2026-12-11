from __future__ import annotations

import xml.etree.ElementTree as ET

from apple_instruments_mcp.analysis.xcode.base import Resolve, XcodeAdapter


class Xcode27Adapter(XcodeAdapter):
    """xctrace 27.x: `<frame>`s sit directly under `<tagged-backtrace>`."""

    name = "xcode27"
    min_version = (27, 0)

    def frame_container(self, tagged_backtrace: ET.Element, resolve: Resolve) -> ET.Element | None:  # noqa: ARG002
        return tagged_backtrace
