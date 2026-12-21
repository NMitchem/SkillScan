from pathlib import Path


def test_weekly_never_fails_and_never_uses_secrets():
    w = Path(".github/workflows/weekly.yml").read_text()
    assert "continue-on-error: true" in w and "secrets." not in w
    assert "upload-artifact" not in w


def test_weekly_commits_every_page_that_render_writes():
    w = Path(".github/workflows/weekly.yml").read_text()
    assert "git add record.json README.md RESULTS.md" in w
