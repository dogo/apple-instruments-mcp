from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable

Resolve = Callable[[ET.Element], ET.Element]


class XcodeAdapter:
    """Everything that differs between xctrace export formats.

    The format depends on the xctrace that *exports* the trace, not the one that
    recorded it. Add a subclass only for a difference proven by a real export
    fixture under `tests/fixtures/xctrace-<version>/`.
    """

    name: str
    min_version: tuple[int, int]

    def frame_container(self, tagged_backtrace: ET.Element, resolve: Resolve) -> ET.Element | None:
        """Return the element whose `<frame>` children are the sample's stack."""
        raise NotImplementedError
