"""Core data models for SkillScan."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Threat severity levels for scan findings."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class ParsedSkill:
    """A parsed SKILL.md file ready for analysis."""

    name: str
    description: str
    source_path: str
    raw_content: str
    frontmatter: dict
    body: str
    code_blocks: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


@dataclass
class Finding:
    """A single security finding produced by an analyzer."""

    analyzer: str
    severity: Severity
    message: str
    line: int | None = None
    evidence: str | None = None
    source: str = "static"


@dataclass
class ScanResult:
    """Aggregated result of scanning a single skill file."""

    skill_name: str
    skill_path: str
    findings: list[Finding]
    risk_score: float
    threshold: float

    @property
    def passed(self) -> bool:
        """Return True if the risk score is below the threshold."""
        return self.risk_score < self.threshold

    @property
    def finding_count(self) -> int:
        """Return the number of findings."""
        return len(self.findings)
