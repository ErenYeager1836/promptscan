"""
Rule PS-102: model output reaching a dangerous sink (OWASP LLM05:2025).

This is the detector that justifies the tool. Prompt injection on its own is a
content problem; prompt injection whose output lands in `eval`, a shell, a SQL
statement, a filesystem path, an outbound HTTP request, or unescaped HTML is
remote code execution, SQL injection, path traversal, SSRF, or stored XSS with
the model as the delivery mechanism.

The rule tracks the *return value* of a model call forward through assignments,
attribute reads (`resp.choices[0].message.content`), string methods, and
same-file function returns, and reports when it reaches any sink in
`registry.DANGEROUS_SINKS` without passing through a validator.
"""

from __future__ import annotations

import ast
from typing import Dict, List, Tuple

from promptscan import registry as sig
from promptscan.models import Confidence, Severity
from promptscan.registry import SinkSpec
from promptscan.rules.base import BaseRule
from promptscan.taint import (
    ScopeState,
    TaintKind,
    TaintLabel,
    call_name,
    dotted_name,
    last_segment,
)

#: Human-readable description and fix per sink category.
CATEGORY_DETAIL: Dict[str, Tuple[str, str]] = {
    "code_execution": (
        "is executed as Python code",
        "Never execute model output. If the model must choose an operation, have it "
        "return a short identifier and dispatch through a hard-coded mapping of "
        "allowed operations.",
    ),
    "deserialization": (
        "is deserialized with a format that can execute code",
        "Deserialize model output with `json.loads` into a validated schema "
        "(e.g. a Pydantic model). Never unpickle or `yaml.load` model output.",
    ),
    "command_execution": (
        "is executed as an operating-system command",
        "Do not build shell commands from model output. Call the binary directly "
        "with `shell=False` and an argument list, and validate every element "
        "against an allowlist.",
    ),
    "sql_execution": (
        "is executed as part of a SQL statement",
        "Use parameterized queries and bind model output as a parameter, never as "
        "SQL text. For model-authored queries, run them through a read-only role "
        "with a statement allowlist.",
    ),
    "path_traversal": (
        "is used as a filesystem path",
        "Resolve the path and confirm it stays inside an intended base directory "
        "(`Path(base).resolve()` as a prefix check), or map model output to a "
        "fixed set of permitted filenames.",
    ),
    "ssrf": (
        "is used as the target of an outbound HTTP request",
        "Validate the URL against an allowlist of hosts and schemes before "
        "requesting it, and block link-local/loopback/private ranges.",
    ),
    "xss": (
        "is rendered as HTML without escaping",
        "Render model output as text, or escape it (`html.escape`, Jinja "
        "autoescaping) before interpolating it into markup. Avoid `Markup`, "
        "`mark_safe`, `render_template_string`, and `unsafe_allow_html`.",
    ),
}

#: Sink categories where an unvalidated flow is unambiguously exploitable, so
#: the match is reported at HIGH confidence.
HIGH_CONFIDENCE_CATEGORIES = frozenset({
    "code_execution", "deserialization", "command_execution",
})


class LLMOutputToSinkRule(BaseRule):
    """Model output flowing into a code, command, SQL, path, URL, or HTML sink."""

    rule_id = "PS-102"
    name = "Model Output Reaches Dangerous Sink"
    cwe_id = "CWE-74"
    owasp_llm = "LLM05:2025 Improper Output Handling"
    default_severity = Severity.HIGH
    default_confidence = Confidence.MEDIUM
    description = (
        "A value derived from a language model response reaches a sink that "
        "interprets it as code, a command, a query, a path, a URL, or markup. "
        "Anyone able to influence the model's input can therefore reach that sink."
    )
    remediation = (
        "Treat model output as untrusted input from an anonymous user. Parse it into "
        "a validated structure, constrain it to an allowlist of permitted values, and "
        "never pass it to an interpreter, shell, query, path, URL, or HTML sink "
        "unmodified."
    )

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        name = call_name(node)
        if not name:
            return

        spec = sig.find_sink(name)
        if spec is None:
            return
        if not self._sink_is_credible(node, spec, name):
            return
        if not self._gate_keyword_satisfied(node, spec):
            return

        for arg_expr, slot in self._candidate_args(node, spec):
            labels = state.taint_of(arg_expr)
            tainted = [lbl for lbl in labels if lbl.kind is TaintKind.LLM_OUTPUT]
            if not tainted:
                continue
            label = self.pick_label(tainted)
            if label is None:  # pragma: no cover - defensive
                continue
            self._report(node, spec, name, slot, label)
            return

    # -- credibility gates -------------------------------------------------

    @staticmethod
    def _sink_is_credible(node: ast.Call, spec: SinkSpec, name: str) -> bool:
        """
        Generic sink names (`execute`, `raw`, ...) only count when called as a
        method on a receiver that names a database handle. Without this gate,
        `anything.execute()` would be reported as SQL injection.
        """
        if spec.name not in sig.GENERIC_SINK_NAMES:
            return True
        if not isinstance(node.func, ast.Attribute):
            return False
        receiver = (dotted_name(node.func.value) or "").lower()
        if not receiver:
            return False
        return any(hint in receiver for hint in sig.SQL_RECEIVER_HINTS)

    @staticmethod
    def _gate_keyword_satisfied(node: ast.Call, spec: SinkSpec) -> bool:
        """Honours `requires_keyword_true` (e.g. `unsafe_allow_html=True`)."""
        if spec.requires_keyword_true is None:
            return True
        for kw in node.keywords:
            if kw.arg == spec.requires_keyword_true:
                return isinstance(kw.value, ast.Constant) and bool(kw.value.value)
        return False

    @staticmethod
    def _candidate_args(node: ast.Call, spec: SinkSpec) -> List[Tuple[ast.expr, str]]:
        """Argument expressions of the sink that matter for this spec."""
        candidates: List[Tuple[ast.expr, str]] = []

        if spec.any_arg:
            candidates.extend((a, f"argument {i}") for i, a in enumerate(node.args))
            candidates.extend(
                (kw.value, f"`{kw.arg}`") for kw in node.keywords if kw.arg
            )
            return candidates

        for position in spec.arg_positions:
            if position < len(node.args):
                candidates.append((node.args[position], f"argument {position}"))
        for keyword in spec.arg_keywords:
            for kw in node.keywords:
                if kw.arg == keyword:
                    candidates.append((kw.value, f"`{keyword}`"))
        return candidates

    # -- reporting ---------------------------------------------------------

    def _report(
        self,
        node: ast.Call,
        spec: SinkSpec,
        name: str,
        slot: str,
        label: TaintLabel,
    ) -> None:
        action, fix = CATEGORY_DETAIL.get(
            spec.category, ("reaches a security-sensitive sink", self.remediation)
        )
        severity = Severity(spec.severity)
        shell_note = ""

        if spec.escalate_on_keyword and self._keyword_is_true(node, spec.escalate_on_keyword):
            severity = Severity.CRITICAL
            shell_note = f" with `{spec.escalate_on_keyword}=True`"

        confidence = (
            Confidence.HIGH
            if spec.category in HIGH_CONFIDENCE_CATEGORIES
            else Confidence.MEDIUM
        )

        self.report(
            node,
            message=(
                f"{label.origin_desc} flows into {slot} of `{name}()`{shell_note}, where it "
                f"{action}. Any prompt injection against that model call becomes "
                f"{self._impact(spec.category)} here."
            ),
            remediation=fix,
            severity=severity,
            confidence=confidence,
            flow=self.flow_from_label(
                label, getattr(node, "lineno", 1), f"{slot} of {name}()"
            ),
        )

    @staticmethod
    def _keyword_is_true(node: ast.Call, keyword: str) -> bool:
        for kw in node.keywords:
            if kw.arg == keyword:
                return isinstance(kw.value, ast.Constant) and bool(kw.value.value)
        return False

    @staticmethod
    def _impact(category: str) -> str:
        return {
            "code_execution": "remote code execution",
            "deserialization": "remote code execution",
            "command_execution": "command execution",
            "sql_execution": "SQL injection",
            "path_traversal": "arbitrary file access",
            "ssrf": "server-side request forgery",
            "xss": "cross-site scripting",
        }.get(category, "a direct security impact")


class LLMOutputToDangerousToolRule(BaseRule):
    """
    Rule PS-107: an agent is configured with a shell or Python-execution tool,
    or has its framework-level safety guard disabled.

    This is a configuration check rather than a dataflow result: once such a
    tool is in the toolset, every prompt the agent reads is a path to code
    execution, regardless of how the application handles the response.
    """

    rule_id = "PS-107"
    name = "Agent Granted Code Or Shell Execution Tool"
    cwe_id = "CWE-250"
    owasp_llm = "LLM06:2025 Excessive Agency"
    default_severity = Severity.HIGH
    default_confidence = Confidence.HIGH
    description = (
        "An agent or chain is constructed with a tool that executes arbitrary code or "
        "shell commands, or with a framework safety guard explicitly disabled."
    )
    remediation = (
        "Replace the general-purpose execution tool with narrowly scoped tools that "
        "accept validated parameters. If arbitrary execution is genuinely required, "
        "run it in an isolated sandbox with no credentials, no network, and a "
        "human-in-the-loop approval step. Never set `allow_dangerous_*=True` in "
        "production."
    )

    #: Tool classes that hand an agent arbitrary execution.
    DANGEROUS_TOOLS = frozenset({
        "ShellTool", "PythonREPLTool", "PythonAstREPLTool", "PythonREPL",
        "BashProcess", "TerminalTool", "ComputerTool", "ExecPythonTool",
        "CodeInterpreterTool", "E2BDataAnalysisTool", "LocalCommandLineCodeExecutor",
    })

    #: Keyword flags that disable a framework's own safety gate.
    DANGEROUS_FLAGS = (
        "allow_dangerous_requests",
        "allow_dangerous_tools",
        "allow_dangerous_code",
        "allow_dangerous_deserialization",
    )

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        name = call_name(node)
        short = last_segment(name)

        if short in self.DANGEROUS_TOOLS:
            self.report(
                node,
                message=(
                    f"`{short}` grants arbitrary code or shell execution to the agent. "
                    f"Any attacker-controlled text the agent reads - a prompt, a "
                    f"retrieved document, a tool result - becomes a path to execution."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
            )
            return

        for kw in node.keywords:
            if (
                kw.arg in self.DANGEROUS_FLAGS
                and isinstance(kw.value, ast.Constant)
                and bool(kw.value.value)
            ):
                self.report(
                    node,
                    message=(
                        f"`{kw.arg}=True` on `{name or 'this call'}` disables the "
                        f"framework's own guard against executing model-directed "
                        f"actions."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                )
                return
