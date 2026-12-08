"""SkillScan is retired: no command may give a passing verdict."""

import json
import subprocess
import sys

import skillscan

CLEAN, BAD = "tests/fixtures/clean-skill", "tests/fixtures/amos-sample"


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "skillscan.cli", *args], capture_output=True, text=True
    )


def test_clean_skill_never_says_pass():
    r = run("audit", CLEAN, "--no-color")
    assert r.returncode == 2
    assert "PASS" not in r.stdout and "NO VERDICT" in r.stdout
    assert "SkillScan is retired" in r.stderr


def test_bad_skill_still_reports_fail():
    r = run("audit", BAD, "--no-color")
    assert r.returncode == 2 and "FAIL" in r.stdout


def test_json_parses_and_is_never_passed():
    data = json.loads(run("audit", CLEAN, "--format", "json").stdout)
    assert data["passed"] is False and data["retired"] is True


def test_sarif_is_never_clean():
    sarif_run = json.loads(run("audit", CLEAN, "--format", "sarif").stdout)["runs"][0]
    [retired] = [r for r in sarif_run["results"] if r["ruleId"] == "SKILLSCAN_RETIRED"]
    assert retired["level"] == "error" and retired["locations"]
    assert sarif_run["invocations"][0]["executionSuccessful"] is False


def test_install_refuses_without_force(tmp_path):
    assert run("install", CLEAN, "--target", str(tmp_path)).returncode == 2
    assert list(tmp_path.iterdir()) == []


def test_install_with_force_copies_and_still_exits_2(tmp_path):
    assert run("install", CLEAN, "--target", str(tmp_path), "--force").returncode == 2
    assert (tmp_path / "clean-skill" / "SKILL.md").exists()


def test_version():
    assert skillscan.__version__ == "0.4.1"
