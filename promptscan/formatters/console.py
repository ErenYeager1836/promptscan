"""
Human-readable console formatter for promptscan.

Colour is emitted only when stdout is a TTY and `NO_COLOR` is unset, so piped
and CI output stays plain text.
"""

from __future__ import annotations

import os
import sys
from typing import Dict

from promptscan.models import Finding, ScanResult, Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

SEVERITY_COLORS: Dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[1;36m",
    Severity.INFO: "\033[1;37m",
}


def color_enabled(stream=None) -> bool:
    """Whether ANSI colour should be used for the given stream."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream or sys.stdout
    return bool(getattr(target, "isatty", lambda: False)())


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def format_finding(finding: Finding, index: int, enabled: bool) -> str:
    """Renders a single finding with its snippet, taint path, and fix."""
    severity = _paint(f"[{finding.severity.value}]", SEVERITY_COLORS[finding.severity], enabled)
    header = _paint(finding.rule_name, BOLD, enabled)
    meta = " | ".join(
        part for part in (
            finding.rule_id,
            finding.cwe_id,
            finding.owasp_llm or None,
            f"confidence: {finding.confidence.value}",
        ) if part
    )

    lines = [
        f"{index}. {severity} {header} ({meta})",
        f"   Location: {finding.location.file_path}:"
        f"{finding.location.line_number}:{finding.location.col_offset}",
        f"   Issue:    {finding.message}",
    ]

    if finding.flow:
        lines.append("   Flow:")
        for step in finding.flow:
            lines.append(f"     line {step.line_number}: {step.description}")

    if finding.location.code_snippet:
        lines.append("   Snippet:")
        for snippet_line in finding.location.code_snippet.splitlines():
            lines.append(f"   {snippet_line}")

    lines.append(f"   Remediation: {finding.remediation}")
    return "\n".join(lines)


def format_console(result: ScanResult, stream=None) -> str:
    """Renders a full scan report."""
    enabled = color_enabled(stream)
    out = [
        _paint("=== promptscan LLM Security Scan ===", BOLD, enabled),
        f"Target: {result.target_path}",
        "",
    ]

    if not result.findings:
        out.append("No findings.")
    else:
        for index, finding in enumerate(result.findings, start=1):
            out.append(format_finding(finding, index, enabled))
            out.append("")

    if result.errors:
        out.append(_paint("Parse / read errors:", BOLD, enabled))
        for error in result.errors:
            out.append(f"  {error.file_path}: {error.error_message}")
        out.append("")

    out.append("-" * 60)
    out.append(
        f"Files scanned: {result.files_scanned}  |  "
        f"Skipped: {result.files_skipped}  |  "
        f"Lines: {result.lines_scanned}  |  "
        f"Model call sites: {result.llm_call_sites}  |  "
        f"Duration: {result.duration_seconds:.2f}s"
    )
    out.append(
        f"Findings: {len(result.findings)} "
        f"(Critical: {result.critical_count}, High: {result.high_count}, "
        f"Medium: {result.medium_count}, Low: {result.low_count}, "
        f"Info: {result.info_count})  |  Suppressed: {result.suppressed_count}"
    )
    out.append("-" * 60)

    if result.findings:
        out.append(_paint(
            "Model output findings (PS-102) are the highest-impact class: they turn "
            "prompt injection into code, command, query, path, request, or markup "
            "execution.",
            DIM,
            enabled,
        ))

    return "\n".join(out)
