from __future__ import annotations

from apple_instruments_mcp.analysis import xcode
from apple_instruments_mcp.analysis.models import AnalysisQuality


def assess_xml_quality(xml_content: str, evidence_found: bool, parser_name: str) -> AnalysisQuality:
    warnings: list[str] = []
    toolchain = xcode.detected_toolchain()
    rows = xml_content.count("<row")
    if not xml_content.strip():
        warnings.append("xctrace export produced no XML content for this parser.")
    elif not evidence_found and rows:
        warnings.append(
            f"The export has {rows} rows but none matched the {toolchain.adapter.name} format "
            f"({toolchain.version_text or 'xctrace version unknown'}); this Xcode may export a different shape."
        )
    elif not evidence_found:
        warnings.append(f"No recognizable {parser_name} data was found in the exported XML.")
    if toolchain.version is not None and not toolchain.tested:
        warnings.append(
            f"{toolchain.version_text} has no tested adapter; parsed with {toolchain.adapter.name}. "
            "Verify results in Instruments.app."
        )

    return AnalysisQuality(confidence="low" if warnings else "high", warnings=warnings)


def format_quality(quality: AnalysisQuality) -> str:
    if quality.confidence == "high":
        return ""

    lines = ["\n## Analysis Quality", f"- Confidence: **{quality.confidence}**"]
    lines.extend(f"- {warning}" for warning in quality.warnings)
    return "\n".join(lines)
