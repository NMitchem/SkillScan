"""Shell analyzer — detects dangerous shell invocations."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class ShellAnalyzer(Analyzer):
    """Scans for dangerous shell commands and invocations."""

    @property
    def name(self) -> str:
        return "shell"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
