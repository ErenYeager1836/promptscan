"""Machine-readable JSON exporter for promptscan."""

from __future__ import annotations

from promptscan.models import ScanResult


def format_json(result: ScanResult, indent: int = 2) -> str:
    """Serializes a scan result as JSON."""
    return result.to_json(indent=indent)
