"""
Scan orchestration for promptscan.

Walks the target paths, parses each Python file, runs the taint analysis with
the active rules' hooks attached, applies inline suppressions and the severity
floor, and aggregates everything into a `ScanResult`. JSON files are routed to
the MCP tool-definition scanner instead of the AST pipeline.
"""

from __future__ import annotations

import ast
import os
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

from promptscan.context import RuleContext
from promptscan.models import Finding, ScanError, ScanResult, Severity
from promptscan.registry import SignatureRegistry, get_default_signatures
from promptscan.rules import RuleRegistry, get_default_registry
from promptscan.rules.mcp_tool_poisoning import scan_json_tool_definitions
from promptscan.taint import FileAnalyzer, Hooks


class ScannerEngine:
    """Main orchestration engine."""

    DEFAULT_IGNORED_DIRS: Set[str] = {
        ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
        "build", "dist", ".eggs", ".pytest_cache", ".mypy_cache",
        ".ruff_cache", ".tox", "node_modules", "site-packages",
        ".next", ".nuxt", "htmlcov",
    }

    #: Directories excluded by default and re-included with `--include-tests`.
    #: Example, evaluation, and benchmark trees are deliberately insecure or
    #: throwaway by nature, so findings there are noise a reviewer has to wade
    #: through before reaching anything that ships. Measured, these accounted
    #: for three of the remaining findings across the evaluation repositories,
    #: none of which was in production code.
    DEFAULT_TEST_DIRS: Set[str] = {
        "tests", "test", "testing", "testdata", "test_data",
        "examples", "example", "samples", "sample", "demo", "demos",
        "evals", "eval", "evaluation", "benchmarks", "benchmark",
        "fixtures", "cookbook", "notebooks",
    }

    #: JSON filenames worth inspecting for MCP tool definitions. Scanning every
    #: JSON file in a repository is slow and noisy, so the default is a name
    #: filter that `--all-json` overrides.
    MCP_JSON_HINTS = (
        "mcp", "tool", "tools", "server", "manifest", "claude_desktop_config",
        "agent", "skills", "functions",
    )

    def __init__(
        self,
        registry: Optional[RuleRegistry] = None,
        signatures: Optional[SignatureRegistry] = None,
        disabled_rules: Optional[List[str]] = None,
        min_severity: Severity = Severity.LOW,
        custom_ignored_dirs: Optional[Set[str]] = None,
        include_tests: bool = False,
        assume_params_untrusted: bool = False,
        scan_json: bool = True,
        all_json: bool = False,
    ):
        self.registry = registry or get_default_registry()
        self.signatures = signatures or get_default_signatures()
        self.min_severity = min_severity
        self.include_tests = include_tests
        self.assume_params_untrusted = assume_params_untrusted
        self.scan_json = scan_json
        self.all_json = all_json

        self.custom_ignored_dirs = set(custom_ignored_dirs or ())
        self.ignored_dirs = set(self.DEFAULT_IGNORED_DIRS) | self.custom_ignored_dirs

        self.active_rules = self.registry.get_active_rules(disabled_rules)
        self._mcp_enabled = any(r.rule_id == "PS-106" for r in self.active_rules)

    # -- entry points ------------------------------------------------------

    def scan_path(self, target_path: str | Path) -> ScanResult:
        """Scans a single file or directory tree."""
        return self.scan_paths([target_path])

    def scan_paths(self, target_paths: Sequence[str | Path]) -> ScanResult:
        """Scans several files or directory trees and aggregates the results."""
        start = time.perf_counter()
        paths = [Path(p).resolve() for p in target_paths]

        display = str(paths[0]) if len(paths) == 1 else f"{len(paths)} targets"
        result = ScanResult(target_path=display)

        collected: List[Path] = []
        for path in paths:
            if not path.exists():
                result.errors.append(ScanError(
                    file_path=str(path),
                    error_message=f"Target path does not exist: {path}",
                ))
                result.files_skipped += 1
                continue
            collected.extend(self._collect_files(path, result))

        seen: Set[Path] = set()
        for file_path in collected:
            if file_path in seen:
                continue
            seen.add(file_path)
            if file_path.suffix == ".json":
                self._scan_json_file(file_path, result)
            else:
                self._scan_python_file(file_path, result)

        self._deduplicate(result)
        result.findings.sort(key=lambda f: (
            f.location.file_path,
            f.location.line_number,
            f.rule_id,
        ))
        result.duration_seconds = time.perf_counter() - start
        return result

    # -- file discovery ----------------------------------------------------

    def _wants_json(self, path: Path) -> bool:
        if not (self.scan_json and self._mcp_enabled):
            return False
        if self.all_json:
            return True
        stem = path.name.lower()
        return any(hint in stem for hint in self.MCP_JSON_HINTS)

    def _collect_files(self, path: Path, result: ScanResult) -> List[Path]:
        if path.is_file():
            if path.suffix == ".py":
                return [path]
            if path.suffix == ".json" and (self.all_json or self._wants_json(path)):
                return [path]
            result.files_skipped += 1
            return []

        collected: List[Path] = []
        for root, dirs, files in os.walk(path):
            pruned: List[str] = []
            kept: List[str] = []
            for directory in dirs:
                if not self.include_tests and directory in self.DEFAULT_TEST_DIRS:
                    pruned.append(directory)
                elif directory in self.custom_ignored_dirs:
                    pruned.append(directory)
                elif directory in self.ignored_dirs or directory.endswith(".egg-info"):
                    pass  # build/vcs/venv noise, not worth counting
                else:
                    kept.append(directory)
            dirs[:] = kept

            for name in pruned:
                result.files_skipped += self._count_python_files(Path(root) / name)

            for file in files:
                candidate = Path(root) / file
                if file.endswith(".py"):
                    collected.append(candidate)
                elif file.endswith(".json") and self._wants_json(candidate):
                    collected.append(candidate)

        return collected

    def _count_python_files(self, path: Path) -> int:
        count = 0
        for _, subdirs, files in os.walk(path):
            subdirs[:] = [
                d for d in subdirs
                if d not in self.DEFAULT_IGNORED_DIRS and not d.endswith(".egg-info")
            ]
            count += sum(1 for f in files if f.endswith(".py"))
        return count

    # -- per-file analysis -------------------------------------------------

    def _scan_python_file(self, file_path: Path, result: ScanResult) -> None:
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.errors.append(ScanError(
                file_path=str(file_path),
                error_message=f"Failed to read file: {exc}",
            ))
            result.files_skipped += 1
            return

        result.files_scanned += 1
        result.lines_scanned += len(source.splitlines())

        try:
            tree = ast.parse(source, filename=str(file_path))
        except SyntaxError as exc:
            result.errors.append(ScanError(
                file_path=str(file_path),
                error_message=f"SyntaxError on line {exc.lineno}: {exc.msg}",
            ))
            return
        except (ValueError, RecursionError) as exc:
            result.errors.append(ScanError(
                file_path=str(file_path),
                error_message=f"Parse failure: {exc}",
            ))
            return

        context = RuleContext(file_path=file_path, source_code=source, tree=tree)

        hooks = Hooks()
        for rule in self.active_rules:
            rule.begin_file(context)
            if rule.wants_call_hook:
                hooks.on_call.append(rule.on_call)
            if rule.wants_test_hook:
                hooks.on_test.append(rule.on_test)
            if rule.wants_scope_hook:
                hooks.on_scope.append(rule.on_scope)

        analyzer = FileAnalyzer(
            tree=tree,
            signatures=self.signatures,
            hooks=hooks,
            assume_params_untrusted=self.assume_params_untrusted,
        )
        try:
            analyzer.run()
        except RecursionError:
            result.errors.append(ScanError(
                file_path=str(file_path),
                error_message="Analysis aborted: expression nesting exceeded recursion limit",
            ))
            for rule in self.active_rules:
                rule.drain()
            return

        result.llm_call_sites += analyzer.llm_call_count

        raw: List[Finding] = []
        for rule in self.active_rules:
            raw.extend(rule.drain())

        self._accept(raw, context, result)

    def _scan_json_file(self, file_path: Path, result: ScanResult) -> None:
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.errors.append(ScanError(
                file_path=str(file_path),
                error_message=f"Failed to read file: {exc}",
            ))
            result.files_skipped += 1
            return

        result.files_scanned += 1
        result.lines_scanned += len(source.splitlines())

        context = RuleContext(file_path=file_path, source_code=source)
        self._accept(scan_json_tool_definitions(file_path, source), context, result)

    def _accept(
        self,
        findings: Sequence[Finding],
        context: RuleContext,
        result: ScanResult,
    ) -> None:
        """Applies inline suppressions and the severity floor."""
        for finding in findings:
            if context.is_suppressed(finding.location.line_number, finding.rule_id):
                result.suppressed_count += 1
                continue
            if finding.severity >= self.min_severity:
                result.findings.append(finding)

    @staticmethod
    def _deduplicate(result: ScanResult) -> None:
        """
        Collapses identical findings. The may-analysis union across branches
        can surface the same sink twice when a value is tainted on more than
        one path.
        """
        unique: Dict[tuple, Finding] = {}
        for finding in result.findings:
            unique.setdefault(finding.dedup_key, finding)
        result.findings = list(unique.values())
