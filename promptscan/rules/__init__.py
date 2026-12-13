"""
Rule registry for promptscan.

Centralizes instantiation, lookup, and enable/disable handling of detectors.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Type

from promptscan.rules.base import BaseRule
from promptscan.rules.mcp_tool_poisoning import MCPToolPoisoningRule
from promptscan.rules.output_handling import (
    LLMOutputToDangerousToolRule,
    LLMOutputToSinkRule,
)
from promptscan.rules.security_decision import LLMSecurityDecisionRule
from promptscan.rules.sensitive_data import PromptLoggingRule, SecretInPromptRule
from promptscan.rules.untrusted_prompt import UntrustedPromptRule

ALL_RULE_CLASSES: List[Type[BaseRule]] = [
    UntrustedPromptRule,            # PS-101
    LLMOutputToSinkRule,            # PS-102
    SecretInPromptRule,             # PS-103
    PromptLoggingRule,              # PS-104
    LLMSecurityDecisionRule,        # PS-105
    MCPToolPoisoningRule,           # PS-106
    LLMOutputToDangerousToolRule,   # PS-107
]


class RuleRegistry:
    """Instantiates and indexes the active detectors."""

    def __init__(self, rule_classes: Optional[List[Type[BaseRule]]] = None):
        self._rules: Dict[str, BaseRule] = {}
        for cls in rule_classes or ALL_RULE_CLASSES:
            instance = cls()
            self._rules[instance.rule_id] = instance

    def get_rule(self, rule_id: str) -> Optional[BaseRule]:
        return self._rules.get(rule_id)

    def get_all_rules(self) -> List[BaseRule]:
        return sorted(self._rules.values(), key=lambda r: r.rule_id)

    def get_active_rules(self, disabled_rules: Optional[List[str]] = None) -> List[BaseRule]:
        disabled = {r.strip().upper() for r in (disabled_rules or [])}
        return [r for r in self.get_all_rules() if r.rule_id.upper() not in disabled]


def get_default_registry() -> RuleRegistry:
    return RuleRegistry()


__all__ = [
    "ALL_RULE_CLASSES",
    "BaseRule",
    "RuleRegistry",
    "get_default_registry",
    "LLMOutputToDangerousToolRule",
    "LLMOutputToSinkRule",
    "LLMSecurityDecisionRule",
    "MCPToolPoisoningRule",
    "PromptLoggingRule",
    "SecretInPromptRule",
    "UntrustedPromptRule",
]
