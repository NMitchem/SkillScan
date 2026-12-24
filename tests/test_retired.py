"""SkillScan is retired: no command may give a passing verdict."""

import json
import subprocess
import sys

import pytest

import skillscan

CLEAN, BAD = "tests/fixtures/clean-skill", "tests/fixtures/amos-sample"


def run(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "skillscan.cli", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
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


@pytest.mark.parametrize("force", [[], ["--force"]])
def test_install_never_touches_the_skills_folder(tmp_path, force):
    """`install .` used to delete every skill already installed."""
    skills, new = tmp_path / "skills", tmp_path / "new"
    (skills / "mine").mkdir(parents=True)
    (skills / "mine" / "SKILL.md").write_text("mine")
    new.mkdir()
    (new / "SKILL.md").write_text("---\nname: new\n---\n# New")
    r = run("install", ".", "--target", str(skills), *force, cwd=new)
    assert [str(p.relative_to(skills)) for p in skills.rglob("*")] == [
        "mine",
        "mine/SKILL.md",
    ]
    assert r.returncode == 2
    assert "`skillscan install` is disabled" in r.stderr


def test_version():
    assert skillscan.__version__ == "0.4.2"
