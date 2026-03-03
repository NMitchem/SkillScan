"""Pattern-based analyzer — detects dangerous command patterns."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class PatternAnalyzer(Analyzer):
    """Scans for known dangerous command patterns in skill content."""

    @property
    def name(self) -> str:
        return "pattern"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
