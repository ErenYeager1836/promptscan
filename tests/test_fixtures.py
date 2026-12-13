"""
Fixture-pair tests: the most important quality signal in a SAST tool.

For every detector there is a vulnerable fixture that must trigger it and a
near-identical safe fixture that must not. The safe half pins false-positive
behaviour, so these tests fail loudly when a rule change trades precision for
recall without anyone deciding to.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from promptscan.engine import ScannerEngine
from promptscan.models import Severity

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

#: (vulnerable fixture, safe fixture, rule id, minimum expected findings)
PAIRS = [
    ("ps101_untrusted_prompt_vulnerable.py", "ps101_untrusted_prompt_safe.py", "PS-101", 10),
    ("ps102_output_sink_vulnerable.py", "ps102_output_sink_safe.py", "PS-102", 19),
    ("ps103_ps104_sensitive_vulnerable.py", "ps103_ps104_sensitive_safe.py", "PS-103", 4),
    ("ps103_ps104_sensitive_vulnerable.py", "ps103_ps104_sensitive_safe.py", "PS-104", 4),
    ("ps105_security_decision_vulnerable.py", "ps105_security_decision_safe.py", "PS-105", 8),
    ("ps106_mcp_tool_vulnerable.py", "ps106_mcp_tool_safe.py", "PS-106", 5),
    ("ps107_agent_tools_vulnerable.py", "ps107_agent_tools_safe.py", "PS-107", 5),
]


def scan(name: str):
    engine = ScannerEngine(min_severity=Severity.INFO, include_tests=True)
    return engine.scan_path(FIXTURES / name)


class TestFixturePairs(unittest.TestCase):
    def test_vulnerable_fixtures_trigger_their_rule(self):
        for vulnerable, _, rule_id, expected in PAIRS:
            with self.subTest(fixture=vulnerable, rule=rule_id):
                result = scan(vulnerable)
                hits = [f for f in result.findings if f.rule_id == rule_id]
                self.assertGreaterEqual(
                    len(hits), expected,
                    f"{vulnerable}: expected at least {expected} {rule_id} findings, "
                    f"got {len(hits)}",
                )

    def test_safe_fixtures_produce_no_findings(self):
        for _, safe, rule_id, _ in PAIRS:
            with self.subTest(fixture=safe, rule=rule_id):
                result = scan(safe)
                hits = [f for f in result.findings if f.rule_id == rule_id]
                self.assertEqual(
                    [], [f"{f.location.line_number}: {f.message}" for f in hits],
                    f"{safe}: {rule_id} must not fire on the safe counterpart",
                )

    def test_safe_fixtures_are_completely_clean(self):
        """No rule at all may fire on a safe fixture, not just the paired one."""
        for _, safe, _, _ in PAIRS:
            with self.subTest(fixture=safe):
                result = scan(safe)
                self.assertEqual(
                    [], [
                        f"{f.rule_id} line {f.location.line_number}"
                        for f in result.findings
                    ],
                )

    def test_fixtures_parse_without_errors(self):
        for vulnerable, safe, _, _ in PAIRS:
            for name in (vulnerable, safe):
                with self.subTest(fixture=name):
                    result = scan(name)
                    self.assertEqual([], [e.error_message for e in result.errors])
                    self.assertEqual(1, result.files_scanned)


class TestJSONToolDefinitions(unittest.TestCase):
    def test_poisoned_json_is_reported(self):
        result = scan("mcp_tools_poisoned.json")
        hits = [f for f in result.findings if f.rule_id == "PS-106"]
        self.assertGreaterEqual(len(hits), 2)
        names = " ".join(f.message for f in hits)
        self.assertIn("add_note", names)
        self.assertIn("search_notes", names)

    def test_clean_json_is_not_reported(self):
        result = scan("mcp_tools_clean.json")
        self.assertEqual([], [f.message for f in result.findings])

    def test_json_findings_have_real_line_numbers(self):
        result = scan("mcp_tools_poisoned.json")
        source = (FIXTURES / "mcp_tools_poisoned.json").read_text(encoding="utf-8")
        total_lines = len(source.splitlines())
        for finding in result.findings:
            self.assertGreater(finding.location.line_number, 1)
            self.assertLessEqual(finding.location.line_number, total_lines)
            self.assertIn("description", finding.location.code_snippet)


class TestSeverityDistribution(unittest.TestCase):
    def test_system_prompt_injection_is_critical(self):
        result = scan("ps101_untrusted_prompt_vulnerable.py")
        criticals = [
            f for f in result.findings
            if f.rule_id == "PS-101" and f.severity is Severity.CRITICAL
        ]
        self.assertTrue(criticals, "untrusted data in a system prompt must be CRITICAL")
        self.assertIn("system prompt", criticals[0].message)

    def test_shell_true_escalates_to_critical(self):
        result = scan("ps102_output_sink_vulnerable.py")
        shell = [
            f for f in result.findings
            if "shell=True" in f.message and f.severity is Severity.CRITICAL
        ]
        self.assertTrue(shell)

    def test_mcp_rule_is_marked_heuristic(self):
        from promptscan.rules import MCPToolPoisoningRule
        self.assertTrue(MCPToolPoisoningRule.heuristic)

    def test_decision_rule_is_low_confidence(self):
        from promptscan.models import Confidence
        from promptscan.rules import LLMSecurityDecisionRule
        self.assertIs(LLMSecurityDecisionRule.default_confidence, Confidence.LOW)


class TestTaintFlowMetadata(unittest.TestCase):
    def test_findings_carry_a_taint_path(self):
        result = scan("ps102_output_sink_vulnerable.py")
        dataflow = [f for f in result.findings if f.rule_id == "PS-102"]
        self.assertTrue(dataflow)
        for finding in dataflow:
            self.assertTrue(finding.flow, f"no flow on {finding.message}")
            for step in finding.flow:
                self.assertGreater(step.line_number, 0)
                self.assertTrue(step.description)

    def test_owasp_mappings_are_present(self):
        result = scan("ps101_untrusted_prompt_vulnerable.py")
        for finding in result.findings:
            self.assertTrue(finding.owasp_llm.startswith("LLM"))
            self.assertTrue(finding.cwe_id.startswith("CWE-"))
            self.assertTrue(finding.remediation)


if __name__ == "__main__":
    unittest.main()
