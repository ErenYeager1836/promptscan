"""
Data models for promptscan.

Defines security findings, severity/confidence bands, source locations,
taint-flow steps, and scan summary statistics.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """
    Finding severity levels aligned with standard CVSS scoring bands.
    Ordering allows severity-based filtering in CI/CD quality gates.
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Numeric rank for sorting and threshold comparison."""
        ranks = {
            "CRITICAL": 5,
            "HIGH": 4,
            "MEDIUM": 3,
            "LOW": 2,
            "INFO": 1,
        }
        return ranks.get(self.value, 0)

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


class Confidence(str, Enum):
    """
    Confidence of the static match.

    HIGH   - an unambiguous vendor call site plus a resolved taint path.
    MEDIUM - resolved taint path, but the call site or sink is inferred.
    LOW    - heuristic / lexical match; expect manual triage.
    """
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class Location:
    """
    Source coordinate for a finding. Maps onto SARIF physicalLocation.
    """
    file_path: str
    line_number: int
    col_offset: int = 0
    end_line_number: Optional[int] = None
    end_col_offset: Optional[int] = None
    code_snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "col_offset": self.col_offset,
            "end_line_number": self.end_line_number,
            "end_col_offset": self.end_col_offset,
            "code_snippet": self.code_snippet,
        }


@dataclass(frozen=True)
class FlowStep:
    """
    One hop in a taint path (source -> propagation -> sink).
    Rendered as a SARIF codeFlow so GitHub Code Scanning can draw the path.
    """
    line_number: int
    description: str
    col_offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "line_number": self.line_number,
            "col_offset": self.col_offset,
            "description": self.description,
        }


@dataclass
class Finding:
    """
    An individual defect identified by a promptscan rule.
    """
    rule_id: str
    rule_name: str
    cwe_id: str
    owasp_llm: str
    severity: Severity
    confidence: Confidence
    message: str
    remediation: str
    location: Location
    flow: List[FlowStep] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "cwe_id": self.cwe_id,
            "owasp_llm": self.owasp_llm,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "message": self.message,
            "remediation": self.remediation,
            "location": self.location.to_dict(),
            "flow": [s.to_dict() for s in self.flow],
        }

    @property
    def dedup_key(self) -> tuple:
        return (
            self.rule_id,
            self.location.file_path,
            self.location.line_number,
            self.location.col_offset,
            self.message,
        )


@dataclass
class ScanError:
    """Records syntax errors or read failures encountered while loading a file."""
    file_path: str
    error_message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "error_message": self.error_message,
        }


@dataclass
class ScanResult:
    """
    Aggregated outcome of a promptscan run over a repository or file list.
    """
    target_path: str
    files_scanned: int = 0
    files_skipped: int = 0
    lines_scanned: int = 0
    llm_call_sites: int = 0
    duration_seconds: float = 0.0
    findings: List[Finding] = field(default_factory=list)
    errors: List[ScanError] = field(default_factory=list)
    suppressed_count: int = 0

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    @property
    def critical_count(self) -> int:
        return self.count(Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return self.count(Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return self.count(Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return self.count(Severity.LOW)

    @property
    def info_count(self) -> int:
        return self.count(Severity.INFO)

    @property
    def max_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_path": self.target_path,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "lines_scanned": self.lines_scanned,
            "llm_call_sites": self.llm_call_sites,
            "duration_seconds": round(self.duration_seconds, 4),
            "summary": {
                "total_findings": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
                "suppressed": self.suppressed_count,
                "errors": len(self.errors),
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": [e.to_dict() for e in self.errors],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
