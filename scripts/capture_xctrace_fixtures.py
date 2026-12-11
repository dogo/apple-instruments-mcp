"""Capture real xctrace export fixtures for the active Xcode.

Usage (pick the Xcode with DEVELOPER_DIR; xcode-select is left alone):

    DEVELOPER_DIR=/Applications/Xcode-26.5.app/Contents/Developer \
        python scripts/capture_xctrace_fixtures.py [--traces-dir .] [--rows 200]

Writes tests/fixtures/xcode-<major>.<minor>/<family>.xml plus manifest.json. The
directory is named after the Xcode version (xctrace's own number differs: Xcode
26.6 ships "xctrace version 16.0").
Only the first --rows rows are kept: xctrace defines each id before any ref to
it, so a prefix of rows stays self-consistent.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

from apple_instruments_mcp.analysis import (
    XPATH_ALLOCATIONS_STATISTICS,
    XPATH_APP_LAUNCH,
    XPATH_LEAKS_DETAILS,
    XPATH_NETWORK_CONNECTIONS,
    XPATH_TIME_PROFILE,
)
from apple_instruments_mcp.analysis.xcode import parse_xcode_version

FAMILIES = {  # family -> (trace bundle, xpath)
    "time_profile": ("time.trace", XPATH_TIME_PROFILE),
    "app_launch": ("app-launch.trace", XPATH_APP_LAUNCH),
    "allocations": ("allocations.trace", XPATH_ALLOCATIONS_STATISTICS),
    "leaks": ("leaks.trace", XPATH_LEAKS_DETAILS),
    "network": ("network.trace", XPATH_NETWORK_CONNECTIONS),
}


def xctrace(*args: str) -> str:
    return subprocess.run(["xcrun", "xctrace", *args], capture_output=True, text=True, check=True).stdout


def keep_first_rows(xml: str, limit: int) -> tuple[str, int]:
    rows = list(re.finditer(r"<row[ >].*?</row>|<row[^>]*/>", xml, re.S))
    if len(rows) <= limit:
        return xml, len(rows)
    cut_from, cut_to = rows[limit].start(), rows[-1].end()
    return xml[:cut_from] + xml[cut_to:], limit


def anonymize(xml: str) -> str:
    """Fixtures are public: keep the export's shape, drop the recording machine's identity.

    Socket addresses become RFC 5737/3849 documentation addresses (same address,
    same replacement); their raw-bytes text is zeroed. Home paths lose the user name.
    """
    mapping: dict[str, str] = {}

    def doc_address(address: str) -> str:
        if address in ("::", "0.0.0.0", "*"):  # wildcards identify nothing
            return address
        if address not in mapping:
            n = len(mapping) + 1
            mapping[address] = f"192.0.2.{n}" if "." in address else f"2001:db8::{n:x}"
        return mapping[address]

    def sockaddr(match: re.Match[str]) -> str:
        fmt = match.group(2)
        v4 = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+|\*):(\d+|\*)", fmt)
        v6 = re.fullmatch(r"([0-9a-fA-F:]+)\.(\d+|\*)", fmt)
        if v4:
            fmt = f"{doc_address(v4.group(1))}:{v4.group(2)}"
        elif v6:
            fmt = f"{doc_address(v6.group(1))}.{v6.group(2)}"
        else:
            raise SystemExit(f"Unrecognized sockaddr format, refusing to write it: {fmt!r}")
        return f'{match.group(1)}fmt="{fmt}">0 0 0 0</sockaddr>'

    xml = re.sub(r'(<sockaddr [^>]*?)fmt="([^"]*)"[^>]*>[^<]*</sockaddr>', sockaddr, xml)
    return re.sub(r"/Users/[^/\"<]+", "/Users/user", xml)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--traces-dir", type=Path, default=Path("."))
    parser.add_argument("--rows", type=int, default=200)
    args = parser.parse_args()

    xcodebuild_version = subprocess.run(
        ["xcrun", "xcodebuild", "-version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    version = parse_xcode_version(xcodebuild_version)
    if version is None:
        raise SystemExit(f"Unrecognized xcodebuild -version output: {xcodebuild_version!r}")
    out_dir = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / f"xcode-{version[0]}.{version[1]}"
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, object] = {
        "xcodebuild_version": xcodebuild_version,
        "xctrace_version": xctrace("version").strip(),
        "families": {},
    }
    with tempfile.TemporaryDirectory() as tmp:
        for family, (trace_name, xpath) in FAMILIES.items():
            trace = args.traces_dir / trace_name
            exported = Path(tmp) / f"{family}.xml"
            xctrace("export", "--input", str(trace), "--output", str(exported), "--xpath", xpath)
            xml, kept = keep_first_rows(exported.read_text(encoding="utf-8", errors="replace"), args.rows)
            (out_dir / f"{family}.xml").write_text(anonymize(xml), encoding="utf-8")
            recorded = re.search(r"<instruments-version>([^<]+)", xctrace("export", "--input", str(trace), "--toc"))
            manifest["families"][family] = {  # type: ignore[index]
                "source_trace": trace_name,
                "recorded_with": recorded.group(1) if recorded else None,
                "rows": kept,
            }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_dir}")


if __name__ == "__main__":
    main()
