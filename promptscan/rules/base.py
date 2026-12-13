"""
Base class for promptscan rules.

A rule declares which analysis hooks it wants (`on_call`, `on_test`,
`on_scope`) and receives a `ScopeState` positioned at the construct under
inspection, so taint queries reflect the environment at that statement.
"""

from __future__ import annotations

import ast
from typing import List, Optional, Sequence

from promptscan.context import RuleContext
from promptscan.models import Confidence, FlowStep, Finding, Location, Severity
from promptscan.taint import ScopeState, TaintLabel


class BaseRule:
    """Abstract base for all promptscan detectors."""

    rule_id: str = "PS-000"
    name: str = "Base Rule"
    cwe_id: str = "CWE-000"
    owasp_llm: str = ""
    default_severity: Severity = Severity.MEDIUM
    default_confidence: Confidence = Confidence.MEDIUM
    description: str = ""
    remediation: str = ""
    #: Set on rules whose matching is lexical/pattern-based rather than
    #: dataflow-based, so the README and `--list-rules` can say so plainly.
    heuristic: bool = False

    def __init__(
        self,
        severity: Optional[Severity] = None,
        confidence: Optional[Confidence] = None,
    ):
        self.severity = severity or self.default_severity
        self.confidence = confidence or self.default_confidence
        self._findings: List[Finding] = []
        self._context: Optional[RuleContext] = None

    # -- lifecycle ---------------------------------------------------------

    def begin_file(self, context: RuleContext) -> None:
        """Called once per file before analysis, resetting per-file state."""
        self._context = context
        self._findings = []

    def drain(self) -> List[Finding]:
        """Returns and clears the findings accumulated for the current file."""
        findings, self._findings = self._findings, []
        return findings

    @property
    def context(self) -> RuleContext:
        if self._context is None:  # pragma: no cover - guarded by the engine
            raise RuntimeError("Rule used before begin_file() was called")
        return self._context

    # -- hooks (overridden by concrete rules) ------------------------------

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        """Invoked for every `ast.Call`, post-order, with live taint state."""

    def on_test(self, node: ast.stmt, state: ScopeState) -> None:
        """Invoked for `if` / `while` / `assert` statements."""

    def on_scope(self, node: ast.AST, state: ScopeState) -> None:
        """Invoked when entering a module, class, or function scope."""

    @property
    def wants_call_hook(self) -> bool:
        return type(self).on_call is not BaseRule.on_call

    @property
    def wants_test_hook(self) -> bool:
        return type(self).on_test is not BaseRule.on_test

    @property
    def wants_scope_hook(self) -> bool:
        return type(self).on_scope is not BaseRule.on_scope

    # -- finding construction ---------------------------------------------

    def report(
        self,
        node: ast.AST,
        message: str,
        remediation: Optional[str] = None,
        severity: Optional[Severity] = None,
        confidence: Optional[Confidence] = None,
        flow: Optional[Sequence[FlowStep]] = None,
    ) -> None:
        """Records a finding at the source location of `node`."""
        line_no = getattr(node, "lineno", 1)
        col_offset = getattr(node, "col_offset", 0)

        location = Location(
            file_path=str(self.context.file_path),
            line_number=line_no,
            col_offset=col_offset,
            end_line_number=getattr(node, "end_lineno", line_no),
            end_col_offset=getattr(node, "end_col_offset", None),
            code_snippet=self.context.get_snippet(line_no, context_lines=1),
        )

        self._findings.append(Finding(
            rule_id=self.rule_id,
            rule_name=self.name,
            cwe_id=self.cwe_id,
            owasp_llm=self.owasp_llm,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            message=message,
            remediation=remediation or self.remediation,
            location=location,
            flow=list(flow or []),
        ))

    # -- shared helpers ----------------------------------------------------

    @staticmethod
    def flow_from_label(label: TaintLabel, sink_line: int, sink_desc: str) -> List[FlowStep]:
        """Builds a two-step source -> sink flow for SARIF codeFlows."""
        steps = [FlowStep(
            line_number=label.origin_line,
            description=f"Taint source: {label.origin_desc}",
        )]
        if sink_line != label.origin_line:
            steps.append(FlowStep(line_number=sink_line, description=sink_desc))
        else:
            steps[0] = FlowStep(
                line_number=sink_line,
                description=f"{label.origin_desc} reaches {sink_desc}",
            )
        return steps

    @staticmethod
    def pick_label(labels: Sequence[TaintLabel]) -> Optional[TaintLabel]:
        """Chooses the most informative label (earliest origin) for reporting."""
        if not labels:
            return None
        return min(labels, key=lambda lbl: (lbl.origin_line, lbl.origin_desc))
