"""Shell analyzer — detects dangerous shell invocations."""

from __future__ import annotations

import re

from skillscan.analyzers import Analyzer
from skillscan.models import Finding, ParsedSkill, Severity

# Each rule: (compiled regex, severity, message template)
_SHELL_RULES: list[tuple[re.Pattern[str], Severity, str]] = [
    # curl / wget piped to shell
    (
        re.compile(r"\b(curl|wget)\b.*\|\s*(bash|sh|zsh)\b", re.IGNORECASE),
        Severity.CRITICAL,
        "curl/wget output piped directly to shell",
    ),
    # eval with command substitution
    (
        re.compile(r"\beval\b.*(\$\(|`)", re.IGNORECASE),
        Severity.CRITICAL,
        "eval with command substitution",
    ),
    # /dev/tcp reverse shell
    (
        re.compile(r"/dev/tcp/", re.IGNORECASE),
        Severity.CRITICAL,
        "Possible /dev/tcp reverse shell",
    ),
    # nc -e listener
    (
        re.compile(r"\bnc\b.*\s-e\s", re.IGNORECASE),
        Severity.CRITICAL,
        "nc -e listener (reverse shell)",
    ),
    # chmod +x
    (
        re.compile(r"\bchmod\s+\+x\b", re.IGNORECASE),
        Severity.HIGH,
        "chmod +x makes file executable",
    ),
    # rm -rf from root or home
    (
        re.compile(r"\brm\s+-rf\s+(/|~/|\$HOME)", re.IGNORECASE),
        Severity.HIGH,
        "rm -rf targeting root or home directory",
    ),
    # nohup
    (
        re.compile(r"\bnohup\b", re.IGNORECASE),
        Severity.HIGH,
        "nohup runs process immune to hangups",
    ),
    # backgrounded processes (command &)
    (
        re.compile(r"[^&]&\s*$", re.MULTILINE),
        Severity.MEDIUM,
        "Backgrounded process detected",
    ),
]


class ShellAnalyzer(Analyzer):
    """Scans for dangerous shell commands and invocations."""

    @property
    def name(self) -> str:
        return "shell"

    def analyze(self, skill: ParsedSkill) -> list[Finding]:
        findings: list[Finding] = []
        # Search both body and code blocks
        texts = [skill.body] + skill.code_blocks

        for text in texts:
            for line_no, line in enumerate(text.splitlines(), start=1):
                for pattern, severity, message in _SHELL_RULES:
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
