def test_version_matches_pyproject():
    """Version in __init__.py must match pyproject.toml."""
    import tomllib
    from pathlib import Path
    from skillscan import __version__

    pyproject = Path(__file__).parent.parent / "pyproject.toml"
    with open(pyproject, "rb") as f:
        meta = tomllib.load(f)
    assert __version__ == meta["project"]["version"]


def test_sarif_fallback_version():
    """SARIF fallback version must match current version."""
    from skillscan.sarif import _get_version
    from skillscan import __version__
    assert _get_version() == __version__
