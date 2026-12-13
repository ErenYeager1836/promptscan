"""
RuleContext manages per-file context during analysis.

Holds the source lines, parsed tree, and inline suppression comments
(`# nosec`, `# promptscan: ignore[PS-101]`) extracted lexically via `tokenize`
so that suppressions in comments never influence AST matching itself.
"""

from __future__ import annotations

import io
import tokenize
from pathlib import Path
from typing import Any, Dict, Optional, Set


class RuleContext:
    """
    Context object handed to rules during scope inspection.
    """

    def __init__(self, file_path: Path, source_code: str, tree: Optional[Any] = None):
        self.file_path = file_path
        self.source_code = source_code
        self.source_lines = source_code.splitlines()
        self.tree = tree
        self.suppressions: Dict[int, Set[str]] = self._parse_suppressions(source_code)

    def _parse_suppressions(self, source: str) -> Dict[int, Set[str]]:
        """
        Tokenizes source to find suppression comments:
        - `# nosec`                        suppress every rule on this line
        - `# nosec: PS-101, PS-102`        suppress listed rules
        - `# promptscan: ignore[PS-101]`   suppress listed rules
        - `# promptscan: ignore-all`       suppress every rule on this line
        """
        suppressions: Dict[int, Set[str]] = {}
        try:
            tokens = tokenize.tokenize(io.BytesIO(source.encode("utf-8")).readline)
            for tok in tokens:
                if tok.type != tokenize.COMMENT:
                    continue
                text = tok.string.strip()
                line = tok.start[0]

                if "# nosec" in text:
                    bucket = suppressions.setdefault(line, set())
                    after = text.split("# nosec", 1)[1].strip()
                    if after.startswith(":"):
                        bucket.update(r.strip() for r in after[1:].split(",") if r.strip())
                    else:
                        bucket.add("*")

                elif "# promptscan:" in text:
                    bucket = suppressions.setdefault(line, set())
                    cmd = text.split("# promptscan:", 1)[1].strip()
                    if "ignore-all" in cmd:
                        bucket.add("*")
                    elif "ignore[" in cmd and "]" in cmd:
                        rules_part = cmd.split("ignore[", 1)[1].split("]", 1)[0]
                        bucket.update(r.strip() for r in rules_part.split(",") if r.strip())
        except Exception:
            # Tokenization failure must never abort a scan; proceed with no suppressions.
            pass

        return suppressions

    def is_suppressed(self, line: int, rule_id: str) -> bool:
        """Whether a finding reported at `line` is suppressed by a developer comment."""
        rules = self.suppressions.get(line)
        if not rules:
            return False
        return "*" in rules or rule_id in rules

    def get_snippet(self, line: int, context_lines: int = 1) -> str:
        """Extracts the code lines surrounding `line` for human-readable output."""
        if not self.source_lines or line < 1 or line > len(self.source_lines):
            return ""

        start = max(1, line - context_lines)
        end = min(len(self.source_lines), line + context_lines)

        parts = []
        for lineno in range(start, end + 1):
            prefix = " > " if lineno == line else "   "
            parts.append(f"{prefix}{lineno:4d} | {self.source_lines[lineno - 1]}")

        return "\n".join(parts)

    def get_line(self, line: int) -> str:
        """Returns a single stripped source line, or empty string if out of range."""
        if 1 <= line <= len(self.source_lines):
            return self.source_lines[line - 1].strip()
        return ""
