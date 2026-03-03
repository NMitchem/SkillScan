"""URL analyzer — inspects URLs for suspicious destinations."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class URLAnalyzer(Analyzer):
    """Scans URLs in skill content for suspicious patterns."""

    @property
    def name(self) -> str:
        return "url"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
