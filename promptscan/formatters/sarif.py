"""
SARIF 2.1.0 exporter for promptscan.

Follows the OASIS SARIF v2.1.0 specification so output can be ingested
directly by `github/codeql-action/upload-sarif`, GitLab SAST, and the VS Code
SARIF Viewer. Taint paths are emitted as `codeFlows`, which is what makes
GitHub Code Scanning render the source-to-sink hops rather than just the sink.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from promptscan import __version__
from promptscan.models import Confidence, Finding, ScanResult, Severity
from promptscan.rules import RuleRegistry, get_default_registry

#: The OASIS errata01 schema URL. Deliberately not the commonly copy-pasted
#: `oasis-tcs/sarif-spec/master/Schemata/...` GitHub path, which now 404s: CI
#: validates this tool's output against the exact URL it declares here.
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)

INFORMATION_URI = "https://github.com/ErenYeager1836/promptscan"


def severity_to_sarif_level(severity: Severity) -> str:
    """CRITICAL/HIGH -> error, MEDIUM -> warning, LOW/INFO -> note."""
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity is Severity.MEDIUM:
        return "warning"
    return "note"


def confidence_to_precision(confidence: Confidence) -> str:
    """Maps rule confidence to the SARIF `precision` property."""
    return {
        Confidence.HIGH: "high",
        Confidence.MEDIUM: "medium",
        Confidence.LOW: "low",
    }[confidence]


def severity_to_security_severity(severity: Severity) -> str:
    """
    GitHub Code Scanning reads `security-severity` (a CVSS-like 0-10 score) to
    decide which alerts gate a pull request.
    """
    return {
        Severity.CRITICAL: "9.3",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[severity]


def generate_sarif_rules(registry: RuleRegistry) -> List[Dict[str, Any]]:
    """Builds the `tool.driver.rules` array from rule metadata."""
    rules: List[Dict[str, Any]] = []
    for rule in registry.get_all_rules():
        tags = ["security", "llm", rule.cwe_id.lower()]
        if rule.owasp_llm:
            tags.append(rule.owasp_llm.split(":")[0].lower())
        if rule.heuristic:
            tags.append("heuristic")

        rules.append({
            "id": rule.rule_id,
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "help": {
                "text": f"{rule.description}\n\nRemediation:\n{rule.remediation}",
                "markdown": (
                    f"### {rule.name}\n\n{rule.description}\n\n"
                    f"**OWASP:** {rule.owasp_llm or 'n/a'}  \n"
                    f"**CWE:** {rule.cwe_id}\n\n"
                    f"**Remediation:**\n{rule.remediation}"
                ),
            },
            "defaultConfiguration": {
                "level": severity_to_sarif_level(rule.default_severity),
            },
            "properties": {
                "tags": tags,
                "precision": confidence_to_precision(rule.default_confidence),
                "problem.severity": (
                    "error"
                    if rule.default_severity in {Severity.CRITICAL, Severity.HIGH}
                    else "warning"
                ),
                "security-severity": severity_to_security_severity(rule.default_severity),
            },
        })
    return rules


def _relative_uri(file_path: str, base_path: Path) -> str:
    try:
        return Path(file_path).relative_to(base_path).as_posix()
    except ValueError:
        return Path(file_path).as_posix()


def _physical_location(
    file_path: str,
    base_path: Path,
    start_line: int,
    start_col: int = 1,
    end_line: Optional[int] = None,
    end_col: Optional[int] = None,
    snippet: str = "",
) -> Dict[str, Any]:
    region: Dict[str, Any] = {
        "startLine": max(1, start_line),
        "startColumn": max(1, start_col),
    }
    if end_line:
        region["endLine"] = max(region["startLine"], end_line)
    if end_col:
        region["endColumn"] = max(1, end_col)
    if snippet:
        region["snippet"] = {"text": snippet}

    return {
        "artifactLocation": {
            "uri": _relative_uri(file_path, base_path),
            "uriBaseId": "%SRCROOT%",
        },
        "region": region,
    }


def finding_to_sarif_result(finding: Finding, base_path: Path) -> Dict[str, Any]:
    """Converts a Finding into a SARIF result, including its codeFlow."""
    location = finding.location
    result: Dict[str, Any] = {
        "ruleId": finding.rule_id,
        "level": severity_to_sarif_level(finding.severity),
        "message": {"text": finding.message},
        "locations": [{
            "physicalLocation": _physical_location(
                location.file_path,
                base_path,
                location.line_number,
                location.col_offset + 1,
                location.end_line_number,
                (location.end_col_offset + 1) if location.end_col_offset is not None else None,
                location.code_snippet,
            ),
        }],
        "properties": {
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "owaspLlm": finding.owasp_llm,
            "cwe": finding.cwe_id,
            "remediation": finding.remediation,
            "security-severity": severity_to_security_severity(finding.severity),
        },
    }

    if finding.flow:
        result["codeFlows"] = [{
            "threadFlows": [{
                "locations": [
                    {
                        "location": {
                            "physicalLocation": _physical_location(
                                location.file_path,
                                base_path,
                                step.line_number,
                                step.col_offset + 1,
                            ),
                            "message": {"text": step.description},
                        },
                        "nestingLevel": 0,
                        "executionOrder": index + 1,
                    }
                    for index, step in enumerate(finding.flow)
                ],
            }],
        }]

    # Stable fingerprint so GitHub does not re-open an alert when line numbers
    # shift for unrelated reasons.
    result["partialFingerprints"] = {
        "promptscanRuleLocation/v1": (
            f"{finding.rule_id}:"
            f"{_relative_uri(location.file_path, base_path)}:"
            f"{location.line_number}"
        ),
    }
    return result


def _resolve_base_path(result: ScanResult) -> Path:
    candidate = Path(result.target_path)
    try:
        if candidate.is_dir():
            return candidate
        if candidate.exists():
            return candidate.parent
    except OSError:  # pragma: no cover - defensive
        pass
    return Path.cwd()


def format_sarif(
    result: ScanResult,
    registry: Optional[RuleRegistry] = None,
    indent: int = 2,
) -> str:
    """Produces a complete SARIF 2.1.0 document for a scan result."""
    reg = registry or get_default_registry()
    base_path = _resolve_base_path(result)

    document: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "promptscan",
                    "version": __version__,
                    "semanticVersion": __version__,
                    "informationUri": INFORMATION_URI,
                    "rules": generate_sarif_rules(reg),
                },
            },
            "originalUriBaseIds": {
                "%SRCROOT%": {"uri": base_path.as_uri() + "/"},
            },
            "results": [finding_to_sarif_result(f, base_path) for f in result.findings],
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {
                        "level": "warning",
                        "message": {"text": error.error_message},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": _relative_uri(error.file_path, base_path),
                                },
                            },
                        }],
                    }
                    for error in result.errors
                ],
            }],
            "properties": {
                "filesScanned": result.files_scanned,
                "filesSkipped": result.files_skipped,
                "linesScanned": result.lines_scanned,
                "llmCallSites": result.llm_call_sites,
                "durationSeconds": round(result.duration_seconds, 4),
                "suppressed": result.suppressed_count,
            },
        }],
    }

    return json.dumps(document, indent=indent)
