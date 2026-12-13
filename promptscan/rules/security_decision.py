"""
Rule PS-105: a security decision taken on unvalidated model output
(OWASP LLM05:2025 / LLM06:2025).

The pattern is `if "yes" in llm_response:` guarding a privileged action. It is
a weaker signal than PS-101/PS-102 because static analysis cannot tell an
authorization gate from a benign branch, so the rule is reported at MEDIUM
severity and LOW confidence and is gated tightly: the branch test must compare
model output against a short literal (or a small literal collection). Bare
truthiness and `is None` checks are excluded, because those are error handling
rather than decision making.
"""

from __future__ import annotations

import ast
from typing import List, Optional, Tuple

from promptscan.models import Confidence, Severity
from promptscan.rules.base import BaseRule
from promptscan.taint import ScopeState, TaintKind, TaintLabel

#: Literals longer than this are treated as content comparison, not a verdict.
MAX_VERDICT_LENGTH = 24

#: String methods whose result is still a verdict-shaped comparison.
NORMALISING_METHODS = frozenset({
    "strip", "lower", "upper", "casefold", "lstrip", "rstrip", "title",
})

#: Direct boolean-returning string predicates on model output.
PREDICATE_METHODS = frozenset({"startswith", "endswith", "__contains__"})


def _short_literals(node: ast.expr) -> List[str]:
    """Returns the short string literals contained in `node`, if any."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if len(node.value) <= MAX_VERDICT_LENGTH else []
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        found: List[str] = []
        for elt in node.elts:
            found.extend(_short_literals(elt))
        return found
    return []


class LLMSecurityDecisionRule(BaseRule):
    """Model output compared against a literal to drive a branch."""

    rule_id = "PS-105"
    name = "Security Decision On Unvalidated Model Output"
    cwe_id = "CWE-807"
    owasp_llm = "LLM05:2025 Improper Output Handling"
    default_severity = Severity.MEDIUM
    default_confidence = Confidence.LOW
    description = (
        "A branch is taken by string-matching a model response against a literal "
        "verdict. If that branch controls access, an action, or a safety check, the "
        "control decision is only as reliable as the model's phrasing - and anyone "
        "who can influence the prompt can influence the phrasing."
    )
    remediation = (
        "Do not derive control-flow decisions from free-text model output. Constrain "
        "the response with structured output (a JSON schema or tool call), parse and "
        "validate it, and treat any unparseable or unexpected value as a denial. "
        "Enforce the actual authorization check in code against your own data, using "
        "the model only as a non-authoritative signal."
    )

    def on_test(self, node: ast.stmt, state: ScopeState) -> None:
        test = getattr(node, "test", None)
        if test is None:  # pragma: no cover - guarded by the walker
            return

        match = self._find_verdict_comparison(test, state)
        if match is None:
            return
        label, literals, construct = match

        keyword = {
            ast.If: "if",
            ast.While: "while",
            ast.Assert: "assert",
        }.get(type(node), "branch")

        sample = ", ".join(f'"{lit}"' for lit in literals[:3])
        self.report(
            node,
            message=(
                f"`{keyword}` branches on {label.origin_desc} by matching it against "
                f"{sample} ({construct}). Model phrasing is not a trustworthy basis "
                f"for a security decision, and a prompt injection can produce the "
                f"matching token."
            ),
            flow=self.flow_from_label(
                label, getattr(node, "lineno", 1), f"`{keyword}` branch test"
            ),
        )

    # -- matching ----------------------------------------------------------

    def _find_verdict_comparison(
        self, test: ast.expr, state: ScopeState
    ) -> Optional[Tuple[TaintLabel, List[str], str]]:
        """
        Searches the test expression for a comparison between model output and
        a short literal verdict, or a `startswith`/`endswith` predicate on it.
        """
        for sub in ast.walk(test):
            if isinstance(sub, ast.Compare):
                found = self._match_compare(sub, state)
                if found is not None:
                    return found
            elif isinstance(sub, ast.Call):
                found = self._match_predicate(sub, state)
                if found is not None:
                    return found
        return None

    def _match_compare(
        self, node: ast.Compare, state: ScopeState
    ) -> Optional[Tuple[TaintLabel, List[str], str]]:
        operands = [node.left] + list(node.comparators)
        ops = node.ops

        for index, op in enumerate(ops):
            left, right = operands[index], operands[index + 1]

            if isinstance(op, (ast.Is, ast.IsNot)):
                continue
            if isinstance(op, (ast.Eq, ast.NotEq)):
                pairs = ((left, right), (right, left))
                construct = "equality comparison"
            elif isinstance(op, (ast.In, ast.NotIn)):
                # `"yes" in resp` and `resp in {"yes", "no"}` both qualify.
                pairs = ((right, left), (left, right))
                construct = "substring / membership test"
            else:
                continue

            for tainted_side, literal_side in pairs:
                label = self._llm_label(tainted_side, state)
                if label is None:
                    continue
                literals = _short_literals(literal_side)
                if literals:
                    return label, literals, construct
        return None

    def _match_predicate(
        self, node: ast.Call, state: ScopeState
    ) -> Optional[Tuple[TaintLabel, List[str], str]]:
        if not isinstance(node.func, ast.Attribute):
            return None
        if node.func.attr not in PREDICATE_METHODS or not node.args:
            return None
        label = self._llm_label(node.func.value, state)
        if label is None:
            return None
        literals = _short_literals(node.args[0])
        if not literals:
            return None
        return label, literals, f"`.{node.func.attr}()` predicate"

    @staticmethod
    def _llm_label(node: ast.expr, state: ScopeState) -> Optional[TaintLabel]:
        """
        Model-output label for an expression, allowing normalising string
        methods (`resp.strip().lower()`) in between.
        """
        current = node
        for _ in range(4):
            if (
                isinstance(current, ast.Call)
                and isinstance(current.func, ast.Attribute)
                and current.func.attr in NORMALISING_METHODS
            ):
                current = current.func.value
                continue
            break

        labels = [
            lbl for lbl in state.taint_of(current)
            if lbl.kind is TaintKind.LLM_OUTPUT
        ]
        if not labels:
            return None
        return min(labels, key=lambda lbl: (lbl.origin_line, lbl.origin_desc))
