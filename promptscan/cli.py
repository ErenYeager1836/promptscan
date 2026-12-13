"""
Command-line interface for promptscan.

Exit codes:
  0  scan completed and no finding reached the `--fail-on` threshold
  1  a finding at or above the `--fail-on` threshold was reported
  2  usage error, or the target could not be read at all
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from promptscan import __version__
from promptscan.engine import ScannerEngine
from promptscan.formatters import format_console, format_json, format_sarif
from promptscan.models import ScanResult, Severity
from promptscan.registry import get_default_signatures, load_registry
from promptscan.rules import get_default_registry

SEVERITY_CHOICES = [s.value for s in Severity]
FAIL_ON_CHOICES = SEVERITY_CHOICES + ["NEVER"]

EPILOG = """\
examples:
  promptscan app/                           scan a package, human-readable output
  promptscan app/ --format sarif -o ps.sarif
  promptscan app/ --severity MEDIUM --fail-on HIGH
  promptscan app/ --disable-rule PS-104 --disable-rule PS-106
  promptscan app/ --registry my_providers.yml
  promptscan --list-rules

promptscan analyses source code. It cannot see prompts assembled at runtime,
flow through dynamic dispatch, or anything outside the Python files given to
it. See the "What this cannot do" section of the README.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptscan",
        description=(
            "Static analysis for LLM-integrated Python applications: finds "
            "untrusted input reaching prompts, model output reaching dangerous "
            "sinks, and related defects. Emits SARIF 2.1.0."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "targets",
        nargs="*",
        help="Python files or directories to scan.",
    )
    parser.add_argument(
        "--format",
        choices=["console", "json", "sarif"],
        default="console",
        help="Output format (default: console).",
    )
    parser.add_argument(
        "--json",
        dest="json_shorthand",
        action="store_true",
        help="Shorthand for --format json.",
    )
    parser.add_argument(
        "--sarif",
        metavar="PATH",
        help="Shorthand for --format sarif --output PATH.",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="PATH",
        help="Write the report to PATH instead of stdout.",
    )
    parser.add_argument(
        "--severity",
        choices=SEVERITY_CHOICES,
        default="LOW",
        help="Minimum severity to report (default: LOW).",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="HIGH",
        help="Exit 1 when a finding reaches this severity (default: HIGH).",
    )
    parser.add_argument(
        "--disable-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Disable a rule by ID; repeatable (e.g. --disable-rule PS-104).",
    )
    parser.add_argument(
        "--ignore-dir",
        action="append",
        default=[],
        metavar="NAME",
        help="Additional directory name to skip; repeatable.",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help=(
            "Scan test, example, evaluation, and benchmark directories, which "
            "are excluded by default."
        ),
    )
    parser.add_argument(
        "--assume-untrusted-params",
        action="store_true",
        help=(
            "Treat every function parameter as untrusted. Raises recall on "
            "library-style code at a significant cost in false positives."
        ),
    )
    parser.add_argument(
        "--no-json-scan",
        action="store_true",
        help="Skip JSON MCP tool-definition files.",
    )
    parser.add_argument(
        "--all-json",
        action="store_true",
        help=(
            "Inspect every .json file for tool definitions, not just files whose "
            "name suggests MCP/tool configuration."
        ),
    )
    parser.add_argument(
        "--registry",
        metavar="PATH",
        help=(
            "JSON/YAML file of additional provider signatures, merged over the "
            "built-in registry."
        ),
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print the detector table and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"promptscan {__version__}",
    )
    return parser


def list_rules() -> str:
    """Renders the detector table for `--list-rules`."""
    registry = get_default_registry()
    lines = [f"promptscan {__version__} - detectors", ""]
    for rule in registry.get_all_rules():
        marker = "  [heuristic]" if rule.heuristic else ""
        lines.append(f"{rule.rule_id}  {rule.name}{marker}")
        lines.append(f"    severity:   {rule.default_severity.value}")
        lines.append(f"    confidence: {rule.default_confidence.value}")
        lines.append(f"    owasp:      {rule.owasp_llm or 'n/a'}")
        lines.append(f"    cwe:        {rule.cwe_id}")
        lines.append(f"    {rule.description}")
        lines.append("")
    return "\n".join(lines).rstrip()


def render(result: ScanResult, output_format: str) -> str:
    if output_format == "sarif":
        return format_sarif(result, registry=get_default_registry())
    if output_format == "json":
        return format_json(result)
    return format_console(result)


def should_fail(result: ScanResult, fail_on: str) -> bool:
    if fail_on == "NEVER":
        return False
    threshold = Severity(fail_on)
    return any(f.severity >= threshold for f in result.findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules())
        return 0

    if not args.targets:
        parser.error("no targets given; pass one or more files or directories")

    output_format = args.format
    output_path = args.output
    if args.json_shorthand:
        output_format = "json"
    if args.sarif:
        output_format = "sarif"
        output_path = args.sarif

    signatures = get_default_signatures()
    if args.registry:
        try:
            signatures = load_registry(args.registry)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"promptscan: could not load registry {args.registry}: {exc}",
                  file=sys.stderr)
            return 2

    engine = ScannerEngine(
        registry=get_default_registry(),
        signatures=signatures,
        disabled_rules=args.disable_rule,
        min_severity=Severity(args.severity),
        custom_ignored_dirs=set(args.ignore_dir),
        include_tests=args.include_tests,
        assume_params_untrusted=args.assume_untrusted_params,
        scan_json=not args.no_json_scan,
        all_json=args.all_json,
    )

    result = engine.scan_paths(args.targets)
    report = render(result, output_format)

    if output_path:
        try:
            Path(output_path).write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"promptscan: could not write {output_path}: {exc}", file=sys.stderr)
            return 2
        summary_targets: List[str] = [str(t) for t in args.targets]
        print(
            f"promptscan: wrote {output_format} report to {output_path} "
            f"({len(result.findings)} findings across "
            f"{result.files_scanned} files in {', '.join(summary_targets)})"
        )
    else:
        print(report)

    if result.files_scanned == 0 and result.errors:
        print("promptscan: nothing could be scanned", file=sys.stderr)
        return 2

    return 1 if should_fail(result, args.fail_on) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
