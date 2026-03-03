"""Tests for the analyzer interface, registry, and stub analyzers."""

from skillscan.analyzers import Analyzer, get_all_analyzers
from skillscan.models import ParsedSkill


def _make_dummy_skill() -> ParsedSkill:
    """Create a minimal ParsedSkill for testing."""
    return ParsedSkill(
        name="dummy",
        description="A dummy skill for testing",
        source_path="/tmp/dummy/SKILL.md",
        raw_content="---\nname: dummy\n---\nbody",
        frontmatter={"name": "dummy"},
        body="body",
    )


class TestAnalyzerInterface:
    """Tests that all analyzers implement the interface correctly."""

    def test_all_analyzers_have_analyze_method(self):
        analyzers = get_all_analyzers()
        for analyzer in analyzers:
            assert hasattr(analyzer, "analyze"), (
                f"{analyzer.__class__.__name__} missing analyze method"
            )

    def test_all_analyzers_return_list(self):
        skill = _make_dummy_skill()
        analyzers = get_all_analyzers()
        for analyzer in analyzers:
            result = analyzer.analyze(skill)
            assert isinstance(result, list), (
                f"{analyzer.__class__.__name__}.analyze() did not return a list"
            )

    def test_all_analyzers_have_name(self):
        analyzers = get_all_analyzers()
        for analyzer in analyzers:
            assert hasattr(analyzer, "name"), (
                f"{analyzer.__class__.__name__} missing name attribute"
            )
            assert isinstance(analyzer.name, str)
            assert len(analyzer.name) > 0

    def test_all_analyzers_are_instances_of_base(self):
        analyzers = get_all_analyzers()
        for analyzer in analyzers:
            assert isinstance(analyzer, Analyzer), (
                f"{analyzer.__class__.__name__} is not an Analyzer subclass"
            )


class TestRegistry:
    """Tests for get_all_analyzers registry."""

    def test_returns_exactly_eight_analyzers(self):
        analyzers = get_all_analyzers()
        assert len(analyzers) == 8

    def test_all_names_unique(self):
        analyzers = get_all_analyzers()
        names = [a.name for a in analyzers]
        assert len(names) == len(set(names)), f"Duplicate names found: {names}"

    def test_expected_analyzer_names(self):
        analyzers = get_all_analyzers()
        names = {a.name for a in analyzers}
        expected = {
            "pattern",
            "url",
            "envvar",
            "entitlement",
            "typosquat",
            "shell",
            "obfuscation",
            "macos",
        }
        assert names == expected
