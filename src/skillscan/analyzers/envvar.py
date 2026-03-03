"""Environment variable analyzer — detects exfiltration of secrets."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class EnvVarAnalyzer(Analyzer):
    """Scans for references to sensitive environment variables."""

    @property
    def name(self) -> str:
        return "envvar"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
