from pathlib import Path


def test_weekly_never_fails_and_never_uses_secrets():
    w = Path(".github/workflows/weekly.yml").read_text()
    assert "continue-on-error: true" in w and "secrets." not in w
    assert "upload-artifact" not in w
