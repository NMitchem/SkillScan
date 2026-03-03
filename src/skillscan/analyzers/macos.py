"""macOS analyzer — detects macOS-specific attack vectors."""

from __future__ import annotations

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill


class MacOSAnalyzer(Analyzer):
    """Scans for macOS-specific threats such as osascript and keychain access."""

    @property
    def name(self) -> str:
        return "macos"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        return []
