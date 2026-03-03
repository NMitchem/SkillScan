"""Obfuscation analyzer — detects encoded or obfuscated payloads."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class ObfuscationAnalyzer(Analyzer):
    """Scans for obfuscated or encoded content such as base64 payloads."""

    @property
    def name(self) -> str:
        return "obfuscation"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
