"""SARIF 2.1.0 output formatter for SkillScan."""

from __future__ import annotations

import json
from typing import Any

from skillscan.models import Finding, ScanResult, Severity
from skillscan.retired import NOTICE

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

_SEVERITY_TO_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _get_version() -> str:
    """Return the SkillScan package version, falling back to '0.4.1'."""
    try:
        from skillscan import __version__

        return __version__
    except ImportError:
        return "0.4.1"


def _finding_to_sarif_result(finding: Finding, skill_path: str) -> dict[str, Any]:
    """Convert a single Finding into a SARIF result object."""
    result: dict[str, Any] = {
        "ruleId": finding.analyzer,
        "level": _SEVERITY_TO_LEVEL.get(finding.severity, "note"),
        "message": {
            "text": finding.message,
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": skill_path,
                    },
                },
            },
        ],
    }

    # Add line number if available.
    if finding.line is not None:
        region = {"startLine": finding.line}
        result["locations"][0]["physicalLocation"]["region"] = region

    return result


def _retired_result(results: list[ScanResult]) -> dict[str, Any]:
    """The finding that says this tool no longer gives a verdict."""
    path = results[0].skill_path if results else "SKILL.md"
    return {
        "ruleId": "SKILLSCAN_RETIRED",
        "level": "error",
        "message": {"text": NOTICE},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}],
    }


def format_sarif(results: list[ScanResult]) -> str:
    """Format scan results as a SARIF 2.1.0 JSON string.

    Args:
        results: List of ScanResult objects from scanning SKILL.md files.

    Returns:
        A JSON string conforming to the SARIF 2.1.0 specification.
    """
    sarif_results: list[dict[str, Any]] = []

    for scan_result in results:
        for finding in scan_result.findings:
            sarif_results.append(
                _finding_to_sarif_result(finding, scan_result.skill_path)
            )

    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skillscan",
                        "semanticVersion": _get_version(),
                        "informationUri": "https://github.com/NMitchem/SkillScan",
                    },
                },
                # Retired: an upload must never read as a clean scan.
                "invocations": [{"executionSuccessful": False}],
                "results": sarif_results + [_retired_result(results)],
            },
        ],
    }

    return json.dumps(sarif, indent=2)
