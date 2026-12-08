"""Rules about the repository itself."""

import subprocess
from pathlib import Path


def test_no_skill_file_is_committed():
    files = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert [f for f in files if f.rsplit("/", 1)[-1].lower() == "skill.md"] == []


def test_old_release_workflow_is_gone():
    assert not Path(".github/workflows/release.yml").exists()


def test_package_imports():
    import touchstone  # noqa: F401
