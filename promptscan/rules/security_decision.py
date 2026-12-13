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

#: Response fields that carry wire-protocol metadata rather than model-authored
#: text. Streaming and tool-call dispatch compares these constantly
#: (`if event.type == "response.created"`), and none of it is a security
#: decision: the API protocol chooses these values, not the model. On the
#: measured repositories this exclusion removed nearly every PS-105 false
#: positive, because provider adapters are built almost entirely out of this
#: one pattern.
PROTOCOL_FIELDS = frozenset({
    "type", "event", "event_type", "object", "role", "status", "state",
    "finish_reason", "stop_reason", "stopreason", "done_reason",
    "index", "id", "model", "created", "usage", "name", "kind",
    "delta", "chunk", "block_type", "content_block_type", "mime_type",
    "code", "error", "error_type", "reason", "phase", "stage",
    "schema", "version", "format", "encoding", "mode", "method",
    # Agent-framework tool-dispatch fields. `tool_call.tool == "search"` is
    # the framework routing to a tool it registered, not a decision on prose.
    "tool", "tool_name", "tool_input", "tool_use_id", "function",
    "function_name", "arguments", "action", "action_input", "observation",
})

#: Variable-name fragments that mark a local as holding protocol metadata.
PROTOCOL_NAME_FRAGMENTS = (
    "_type", "type_", "event", "status", "finish_reason", "stop_reason",
    "chunk", "delta", "block", "_kind", "state", "phase", "mime",
)


def _is_protocol_metadata(node: ast.expr) -> bool:
    """
    Whether an expression reads wire-protocol metadata rather than
    model-authored text.
    """
    if isinstance(node, ast.Attribute):
        return node.attr.lower() in PROTOCOL_FIELDS
    if isinstance(node, ast.Subscript):
        slice_node = node.slice
        if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
            return slice_node.value.lower() in PROTOCOL_FIELDS
        return False
    if isinstance(node, ast.Name):
        lowered = node.id.lower()
        if lowered in PROTOCOL_FIELDS:
            return True
        return any(fragment in lowered for fragment in PROTOCOL_NAME_FRAGMENTS)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in {"get", "pop"} and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return first.value.lower() in PROTOCOL_FIELDS
        return _is_protocol_metadata(node.func.value)
    return False


#: Keys of a provider response envelope. `"content" in message` is a
#: field-presence check on a decoded API payload, not a verdict read out of
#: model prose - so these are excluded from the `"literal" in x` form only.
#: They are deliberately *not* in `PROTOCOL_FIELDS`, because `resp.content ==
#: "ALLOW"` is the exact pattern PS-105 exists to catch.
ENVELOPE_KEYS = frozenset({
    "message", "messages", "content", "contents", "choices", "choice",
    "text", "delta", "chunk", "candidates", "parts", "generations",
    "tooluse", "tool_use", "toolresult", "tool_result", "tool_calls",
    "toolcalls", "function_call", "functioncall", "arguments",
    "metadata", "trace", "usage", "logprobs", "stop", "stop_reason",
    "stopreason", "finish_reason", "role", "type", "index", "id", "name",
    "error", "status", "event", "output", "output_text", "result",
    "reasoning", "thinking", "citations", "annotations", "refusal",
})


def _looks_like_key_existence_check(node: ast.Compare) -> bool:
    """
    Whether `"content" in message` is a dict key-presence test rather than a
    substring test on model text. Two signals, either sufficient:

    * the literal names a provider response-envelope key, or
    * the surrounding expression guards the container with `isinstance(x, dict)`.
    """
    if not node.ops or not isinstance(node.ops[0], (ast.In, ast.NotIn)):
        return False
    left = node.left
    if not (isinstance(left, ast.Constant) and isinstance(left.value, str)):
        return False
    return left.value.lower() in ENVELOPE_KEYS


def _has_dict_isinstance_guard(test: ast.expr) -> bool:
    """
    Whether the test contains `isinstance(x, dict)`, which marks the whole
    expression as payload destructuring rather than a decision on text.
    """
    for sub in ast.walk(test):
        if not isinstance(sub, ast.Call):
            continue
        func = sub.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name != "isinstance" or len(sub.args) < 2:
            continue
        expected = sub.args[1]
        candidates = expected.elts if isinstance(expected, ast.Tuple) else [expected]
        for candidate in candidates:
            if isinstance(candidate, ast.Name) and candidate.id in {"dict", "list"}:
                return True
    return False


def _is_verdict_literal(value: str) -> bool:
    """
    Whether a literal reads as a verdict the model was asked to emit, rather
    than as markup or a delimiter the code is parsing.

    `answer.startswith("<think")` and `arguments != ""` are text parsing, not
    decisions. Both appeared as false positives on the evaluation repositories.
    """
    if not value or len(value) > MAX_VERDICT_LENGTH:
        return False
    if value[0] in "<>{}[]`|/\\#*-=\n\t ":
        return False
    return any(ch.isalnum() for ch in value)


def _short_literals(node: ast.expr) -> List[str]:
    """Returns the short verdict-shaped string literals contained in `node`."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value] if _is_verdict_literal(node.value) else []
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

        if _has_dict_isinstance_guard(test):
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

        if _looks_like_key_existence_check(node):
            return None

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
        if _is_protocol_metadata(node):
            return None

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
