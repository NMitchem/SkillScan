"""Tests for the SkillScan CLI interface."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CLEAN_SKILL = FIXTURES / "clean-skill"
CLAWHAVOC = FIXTURES / "clawhavoc-sample"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the CLI as a subprocess and capture output."""
    return subprocess.run(
        [sys.executable, "-m", "skillscan.cli", *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestCleanSkill:
    """A clean skill should pass the audit."""

    def test_exit_code_zero(self):
        result = _run_cli("audit", str(CLEAN_SKILL), "--no-color")
        assert result.returncode == 0

    def test_output_contains_pass(self):
        result = _run_cli("audit", str(CLEAN_SKILL), "--no-color")
        assert "PASS" in result.stdout


class TestClawhavocSkill:
    """The clawhavoc sample should fail the audit."""

    def test_exit_code_one(self):
        result = _run_cli("audit", str(CLAWHAVOC), "--no-color")
        assert result.returncode == 1

    def test_output_contains_critical(self):
        result = _run_cli("audit", str(CLAWHAVOC), "--no-color")
        assert "CRITICAL" in result.stdout

    def test_output_contains_fail(self):
        result = _run_cli("audit", str(CLAWHAVOC), "--no-color")
        assert "FAIL" in result.stdout


class TestJSONFormat:
    """JSON output should be valid and contain the expected keys."""

    def test_valid_json(self):
        result = _run_cli("audit", str(CLEAN_SKILL), "--format", "json")
        data = json.loads(result.stdout)
        assert isinstance(data, dict)

    def test_contains_risk_score(self):
        result = _run_cli("audit", str(CLEAN_SKILL), "--format", "json")
        data = json.loads(result.stdout)
        assert "risk_score" in data
        assert isinstance(data["risk_score"], (int, float))

    def test_contains_findings(self):
        result = _run_cli("audit", str(CLEAN_SKILL), "--format", "json")
        data = json.loads(result.stdout)
        assert "findings" in data
        assert isinstance(data["findings"], list)

    def test_contains_expected_keys(self):
        result = _run_cli("audit", str(CLAWHAVOC), "--format", "json")
        data = json.loads(result.stdout)
        expected_keys = {
            "skill_name",
            "skill_path",
            "risk_score",
            "threshold",
            "passed",
            "finding_count",
            "findings",
        }
        assert expected_keys.issubset(data.keys())

    def test_clawhavoc_not_passed(self):
        result = _run_cli("audit", str(CLAWHAVOC), "--format", "json")
        data = json.loads(result.stdout)
        assert data["passed"] is False


class TestNoArgs:
    """Running with no arguments should show usage/help."""

    def test_shows_help(self):
        result = _run_cli()
        assert "usage" in result.stdout.lower() or "skillscan" in result.stdout.lower()

    def test_exit_code_zero(self):
        result = _run_cli()
        assert result.returncode == 0


class TestThreshold:
    """The --threshold flag should change pass/fail behavior."""

    def test_high_threshold_passes(self):
        # clawhavoc scores 10.0, but with threshold 11.0 it should pass
        result = _run_cli("audit", str(CLAWHAVOC), "--threshold", "11.0", "--no-color")
        assert result.returncode == 0
        assert "PASS" in result.stdout


class TestDirMode:
    """The --dir flag should scan all skills in a directory."""

    def test_scans_multiple_skills(self):
        result = _run_cli("audit", str(FIXTURES), "--dir", "--no-color")
        # Should contain output for multiple skills
        assert "FAIL" in result.stdout or "PASS" in result.stdout

    def test_exit_code_one_when_any_fail(self):
        result = _run_cli("audit", str(FIXTURES), "--dir", "--no-color")
        # clawhavoc is in fixtures, so at least one fails
        assert result.returncode == 1
