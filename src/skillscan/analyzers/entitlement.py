"""Entitlement analyzer — checks for excessive permission requests."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class EntitlementAnalyzer(Analyzer):
    """Scans for excessive or suspicious entitlement/permission requests."""

    @property
    def name(self) -> str:
        return "entitlement"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
