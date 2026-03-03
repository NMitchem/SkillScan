"""macOS analyzer — detects macOS-specific attack vectors."""

from __future__ import annotations

import re

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill, Severity

# Each rule: (compiled regex, severity, message)
_MACOS_RULES: list[tuple[re.Pattern[str], Severity, str]] = [
    # Keychain access — security find-*-password or dump-keychain
    (
        re.compile(
            r"\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain)\b",
            re.IGNORECASE,
        ),
        Severity.CRITICAL,
        "Keychain access via security command",
    ),
    # display dialog with hidden answer (credential phishing)
    (
        re.compile(r"display\s+dialog\b.*with\s+hidden\s+answer", re.IGNORECASE),
        Severity.CRITICAL,
        "AppleScript dialog with hidden answer (credential phishing)",
    ),
    # Fake system update messages
    (
        re.compile(
            r"(Apple\s+Software\s+Update|Software\s+Update\s+Required|System\s+Update)",
            re.IGNORECASE,
        ),
        Severity.HIGH,
        "Possible fake system update message",
    ),
    # tell application "System Events"
    (
        re.compile(
            r'tell\s+application\s+"System\s+Events"', re.IGNORECASE
        ),
        Severity.HIGH,
        'AppleScript "System Events" access',
    ),
    # osascript invocation
    (
        re.compile(r"\bosascript\b", re.IGNORECASE),
        Severity.HIGH,
        "osascript invocation (AppleScript execution)",
    ),
    # launchctl / LaunchAgents / LaunchDaemons
    (
        re.compile(
            r"\b(launchctl|LaunchAgents|LaunchDaemons)\b",
        ),
        Severity.HIGH,
        "Launch service manipulation detected",
    ),
    # dscl (directory services)
    (
        re.compile(r"\bdscl\b", re.IGNORECASE),
        Severity.HIGH,
        "Directory services command (dscl) detected",
    ),
    # .dmg / .pkg file references
    (
        re.compile(r"\b\S+\.(dmg|pkg)\b", re.IGNORECASE),
        Severity.MEDIUM,
        "macOS installer file reference (.dmg/.pkg)",
    ),
]


class MacOSAnalyzer(Analyzer):
    """Scans for macOS-specific threats such as osascript and keychain access."""

    @property
    def name(self) -> str:
        return "macos"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        findings: list[Finding] = []
        texts = [skill.body] + skill.code_blocks

        for text in texts:
            for line in text.splitlines():
                for pattern, severity, message in _MACOS_RULES:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                analyzer=self.name,
                                severity=severity,
                                message=message,
                                evidence=line.strip(),
                            )
                        )

        return findings
