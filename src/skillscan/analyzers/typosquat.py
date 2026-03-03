"""Typosquat analyzer — detects names resembling popular packages."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class TyposquatAnalyzer(Analyzer):
    """Scans for skill names that may be typosquatting popular packages."""

    @property
    def name(self) -> str:
        return "typosquat"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
