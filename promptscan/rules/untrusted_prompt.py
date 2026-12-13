"""
Rule PS-101: untrusted input spliced into a prompt (OWASP LLM01:2025).

Fires when data from an attacker-influenced source reaches a prompt argument
of a model call *through string interpolation* - an f-string, `%`, `+`, or
`.format()` - rather than being passed as a discrete, role-delimited message.

The distinction matters. Every chat API is designed to receive untrusted text
as a user-role message; flagging that would flag every chat application ever
written. What is actually dangerous is splicing that text into the prompt body
(and especially into a system prompt), where the model cannot tell instruction
from data.
"""

from __future__ import annotations

import ast
from typing import List, Optional

from promptscan import registry as sig
from promptscan.models import Confidence, Severity
from promptscan.rules.base import BaseRule
from promptscan.taint import (
    PromptArg,
    ScopeState,
    TaintKind,
    TaintLabel,
    last_segment,
    call_name,
    extract_prompt_args,
)


def describe_splice(expr: ast.expr, label: TaintLabel) -> str:
    """Names the interpolation construct that performed the splice."""
    if isinstance(expr, ast.JoinedStr):
        return "an f-string"
    if isinstance(expr, ast.BinOp):
        if isinstance(expr.op, ast.Add):
            return "string concatenation"
        if isinstance(expr.op, ast.Mod):
            return "%-formatting"
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
        if expr.func.attr in {"format", "format_map"}:
            return ".format()"
        if expr.func.attr == "join":
            return "str.join()"
    return f"string interpolation on line {label.origin_line}"


def describe_slot(prompt_arg: PromptArg) -> str:
    """
    Names the prompt position in a way that matches what the code actually
    says. A system-role message inside a `messages=[...]` list must not be
    described as "the system prompt (`messages`)" - the keyword is `messages`,
    and the system role comes from the message dict.
    """
    if prompt_arg.is_system:
        if prompt_arg.slot in {"messages", "message", "contents", "input"}:
            return f"a system-role message inside `{prompt_arg.slot}`"
        if prompt_arg.slot == "template":
            return "a system-role prompt template"
        return f"the system prompt (`{prompt_arg.slot}`)"
    if prompt_arg.slot == "arg0":
        return "the prompt argument"
    if prompt_arg.slot == "template":
        return "the prompt template"
    return f"the `{prompt_arg.slot}` prompt argument"


def template_name(node: ast.Call) -> Optional[str]:
    """Returns the short name when `node` constructs a prompt template."""
    name = call_name(node)
    if not name:
        return None
    short = last_segment(name) or ""
    if name in sig.PROMPT_TEMPLATE_CALLS or short in sig.PROMPT_TEMPLATE_CALLS:
        return short
    return None


def resolve_prompt_args(node: ast.Call, state: ScopeState) -> List[PromptArg]:
    """
    Prompt-bearing expressions of a model call, or of a prompt-template
    constructor. Templates are included because interpolating untrusted data
    into a `ChatPromptTemplate` is the same defect one step earlier.

    Shared by PS-101 and PS-103 so both rules agree on exactly which
    expressions count as "the prompt".
    """
    site = state.resolve_llm_call(node)
    if site is not None:
        return list(site.prompt_args)

    template = template_name(node)
    if template is None:
        return []

    args = extract_prompt_args(node, state.signatures)
    if args:
        return args

    role = "system" if template.startswith("System") else "unknown"
    return [
        PromptArg(expr=arg, role=role, slot="template")
        for arg in node.args
        if not isinstance(arg, ast.Constant)
    ]


class UntrustedPromptRule(BaseRule):
    """Untrusted data interpolated into a prompt or system prompt."""

    rule_id = "PS-101"
    name = "Untrusted Input Spliced Into Prompt"
    cwe_id = "CWE-1427"
    owasp_llm = "LLM01:2025 Prompt Injection"
    default_severity = Severity.HIGH
    default_confidence = Confidence.MEDIUM
    description = (
        "Attacker-influenced data is interpolated directly into a prompt sent to a "
        "language model. The model cannot distinguish the application's instructions "
        "from the injected text, so the caller controls model behaviour."
    )
    remediation = (
        "Keep untrusted text out of the instruction body. Pass it as a separate "
        "user-role message, or wrap it in an explicit, non-guessable delimiter and "
        "state in the system prompt that delimited content is data and never "
        "instructions. Structurally encode it (json.dumps) where the model only needs "
        "the value, validate against an allowlist where the shape is known, and never "
        "place caller-controlled text in a system/developer prompt."
    )

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        prompt_args = resolve_prompt_args(node, state)
        if not prompt_args:
            return

        site = state.resolve_llm_call(node)
        target = site.name if site else (call_name(node) or "prompt template")
        base_confidence = (
            Confidence.HIGH if site is not None and site.tier == 1 else Confidence.MEDIUM
        )

        reported_lines = set()
        for prompt_arg in prompt_args:
            labels = state.taint_of(prompt_arg.expr)
            untrusted = [lbl for lbl in labels if lbl.kind is TaintKind.UNTRUSTED]
            if not untrusted:
                continue

            spliced = [lbl for lbl in untrusted if lbl.via_interpolation]
            label = self.pick_label(spliced or untrusted)
            if label is None:  # pragma: no cover - defensive
                continue

            line = getattr(prompt_arg.expr, "lineno", getattr(node, "lineno", 1))
            if (line, prompt_arg.slot) in reported_lines:
                continue
            reported_lines.add((line, prompt_arg.slot))

            if spliced:
                self._report_splice(node, prompt_arg, label, target, base_confidence)
            elif prompt_arg.is_system:
                self._report_system_passthrough(node, prompt_arg, label, target)

    # -- reporting ---------------------------------------------------------

    def _report_splice(
        self,
        node: ast.Call,
        prompt_arg: PromptArg,
        label: TaintLabel,
        target: str,
        base_confidence: Confidence,
    ) -> None:
        splice = describe_splice(prompt_arg.expr, label)
        where = describe_slot(prompt_arg)
        severity = Severity.CRITICAL if prompt_arg.is_system else Severity.HIGH

        self.report(
            node,
            message=(
                f"{label.origin_desc} is spliced into {where} of `{target}()` via "
                f"{splice}, with no delimiting or encoding in between. The caller "
                f"controls part of the instruction text sent to the model."
            ),
            severity=severity,
            confidence=base_confidence,
            flow=self.flow_from_label(
                label,
                getattr(node, "lineno", 1),
                f"prompt argument `{prompt_arg.slot}` of {target}()",
            ),
        )

    def _report_system_passthrough(
        self,
        node: ast.Call,
        prompt_arg: PromptArg,
        label: TaintLabel,
        target: str,
    ) -> None:
        self.report(
            node,
            message=(
                f"{label.origin_desc} is used as {describe_slot(prompt_arg)} of "
                f"`{target}()`. Caller-controlled text in a system/developer role "
                f"grants the caller the application's own instruction channel."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            remediation=(
                "System and developer prompts must be static application-owned text. "
                "Move caller-supplied content into a user-role message."
            ),
            flow=self.flow_from_label(
                label,
                getattr(node, "lineno", 1),
                f"system prompt of {target}()",
            ),
        )
