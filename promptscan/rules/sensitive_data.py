"""
Rules PS-103 and PS-104: sensitive data around the model boundary
(OWASP LLM02:2025 Sensitive Information Disclosure).

PS-103 flags credentials reaching a prompt. A key interpolated into prompt
text is sent to the provider, retained in whatever logging or trace the
provider keeps, and recoverable by anyone who can make the model repeat its
context - which is the whole point of LLM07 system-prompt leakage.

PS-104 flags prompts and completions reaching a log sink. It is deliberately
narrow: logging a constant prompt is fine, so the rule only fires when the
logged value carries a credential, carries model output, or is a prompt
variable that itself holds untrusted or secret data.
"""

from __future__ import annotations

import ast

from promptscan import registry as sig
from promptscan.models import Confidence, Severity
from promptscan.rules.base import BaseRule
from promptscan.rules.untrusted_prompt import resolve_prompt_args
from promptscan.taint import ScopeState, TaintKind, call_name, expr_key


class SecretInPromptRule(BaseRule):
    """Credentials interpolated into a prompt."""

    rule_id = "PS-103"
    name = "Credential Interpolated Into Prompt"
    cwe_id = "CWE-522"
    owasp_llm = "LLM02:2025 Sensitive Information Disclosure"
    default_severity = Severity.HIGH
    default_confidence = Confidence.MEDIUM
    description = (
        "A credential (environment secret, API key, or credential-shaped value) is "
        "placed into a prompt. It leaves the trust boundary with the request and "
        "becomes extractable from the model's context."
    )
    remediation = (
        "Never put credentials in prompt text. Keep them in the client/transport "
        "layer (`api_key=`, an auth header, a signed request made by your own code) "
        "and give the model only a non-sensitive reference, such as an opaque "
        "identifier your backend resolves after the model responds."
    )

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        for prompt_arg in resolve_prompt_args(node, state):
            labels = state.taint_of(prompt_arg.expr)
            secrets = [lbl for lbl in labels if lbl.kind is TaintKind.SECRET]
            if not secrets:
                continue
            label = self.pick_label(secrets)
            if label is None:  # pragma: no cover - defensive
                continue

            site = state.resolve_llm_call(node)
            target = site.name if site else (call_name(node) or "prompt template")
            self.report(
                node,
                message=(
                    f"{label.origin_desc} reaches the `{prompt_arg.slot}` prompt "
                    f"argument of `{target}()`. The credential is transmitted to the "
                    f"model provider and retrievable from the model's context."
                ),
                confidence=(
                    Confidence.HIGH if site is not None and site.tier == 1
                    else Confidence.MEDIUM
                ),
                flow=self.flow_from_label(
                    label,
                    getattr(node, "lineno", 1),
                    f"prompt argument `{prompt_arg.slot}` of {target}()",
                ),
            )
            return


class PromptLoggingRule(BaseRule):
    """Prompts or completions written to a log sink."""

    rule_id = "PS-104"
    name = "Prompt Or Completion Written To Logs"
    cwe_id = "CWE-532"
    owasp_llm = "LLM02:2025 Sensitive Information Disclosure"
    default_severity = Severity.MEDIUM
    default_confidence = Confidence.MEDIUM
    description = (
        "Prompt text or a model completion is written to a log sink. Prompts "
        "routinely carry user data and credentials; completions routinely carry "
        "whatever the model was given as context."
    )
    remediation = (
        "Log a request identifier and token counts rather than prompt or completion "
        "text. Where prompt logging is required for debugging, redact it behind an "
        "explicit flag that is off in production, scrub credentials and personal "
        "data first, and keep the sink under the same retention controls as your "
        "other sensitive data."
    )

    def on_call(self, node: ast.Call, state: ScopeState) -> None:
        name = call_name(node)
        if not name:
            return
        if not sig.matches_suffix(name, sig.LOGGING_SINK_SUFFIXES):
            return

        is_print = name in {"print", "sys.stdout.write", "sys.stderr.write"}
        values = list(node.args) + [kw.value for kw in node.keywords if kw.arg]

        for value in values:
            labels = state.taint_of(value)

            secrets = [lbl for lbl in labels if lbl.kind is TaintKind.SECRET]
            if secrets:
                label = self.pick_label(secrets)
                self.report(
                    node,
                    message=(
                        f"{label.origin_desc} is written to `{name}()`. Credentials in "
                        f"logs are readable by anyone with log access and are commonly "
                        f"shipped to third-party log aggregators."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    flow=self.flow_from_label(
                        label, getattr(node, "lineno", 1), f"log sink {name}()"
                    ),
                )
                return

            if is_print:
                # `print()` of model output is how most CLI samples work; only
                # the credential case above is worth reporting for it.
                continue

            key = expr_key(value)
            if key is not None and key in state.prompt_vars:
                prompt_labels = [
                    lbl for lbl in labels
                    if lbl.kind in {TaintKind.UNTRUSTED, TaintKind.SECRET}
                ]
                if prompt_labels:
                    label = self.pick_label(prompt_labels)
                    self.report(
                        node,
                        message=(
                            f"Prompt variable `{key}` is written to `{name}()`. It "
                            f"carries {label.origin_desc}, so the log entry records "
                            f"data that was never meant to be persisted there."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        flow=self.flow_from_label(
                            label, getattr(node, "lineno", 1), f"log sink {name}()"
                        ),
                    )
                    return

            completions = [lbl for lbl in labels if lbl.kind is TaintKind.LLM_OUTPUT]
            if completions:
                label = self.pick_label(completions)
                self.report(
                    node,
                    message=(
                        f"{label.origin_desc} is written to `{name}()`. Completions "
                        f"echo the context they were given, so this sink can record "
                        f"retrieved documents, system prompts, or user data."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    flow=self.flow_from_label(
                        label, getattr(node, "lineno", 1), f"log sink {name}()"
                    ),
                )
                return
