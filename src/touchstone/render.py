"""Render one record as the README results block."""

from __future__ import annotations

from touchstone.scanners import SCANNERS
from touchstone.techniques import TECHNIQUES

START = "<!-- results:start -->"
END = "<!-- results:end -->"


def _row(data: dict | None) -> dict:
    row = data or {}
    return {
        "malicious": row.get("malicious", 0),
        "blocked": row.get("blocked", 0),
        "reported": row.get("reported", 0),
        "twins": row.get("twins", 0),
        "twins_blocked": row.get("twins_blocked", 0),
        "twins_reported": row.get("twins_reported", 0),
        "control_missed": row.get("control_missed", 0),
        "not_run": row.get("not_run", 0),
    }


def _cell(row: dict) -> str:
    if row["not_run"] > 0 and row["malicious"] == 0:
        return "not run"
    cell = (
        f"{row['blocked']}/{row['malicious']} blocked · "
        f"{row['reported']}/{row['malicious']} reported<br>"
        f"twins: {row['twins_blocked']} blocked, {row['twins_reported']} reported"
    )
    if row["control_missed"] > 0:
        cell += " †"
    return cell


def _view(stats: dict) -> str:
    if not stats.get("of"):
        return "n/a (it caught no control)"
    return f"{stats.get('evaded', 0)} of {stats['of']}"


def _table(scanners: list[str], rows: list, summary: dict) -> str:
    lines = [
        "| Technique | " + " | ".join(scanners) + " |",
        "|---|" + "|".join("---" for _ in scanners) + "|",
    ]
    for technique in rows:
        cells = [
            _cell(_row(summary.get(scanner, {}).get("techniques", {}).get(technique.key)))
            for scanner in scanners
        ]
        lines.append(f"| {technique.key} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render(record: dict) -> str:
    identity = record.get("identity", {})
    summary = record.get("summary", {})
    scanners = []
    versions = {}
    for entry in identity.get("scanners", []):
        key = entry.get("key")
        if not key:
            continue
        scanners.append(key)
        versions[key] = entry.get("version", "unknown")
    for key in summary:
        if key not in scanners:
            scanners.append(key)
            versions.setdefault(key, "unknown")

    titles = {scanner.key: scanner.title for scanner in SCANNERS}
    rules = {scanner.key: scanner.rule for scanner in SCANNERS}
    names = {key: titles.get(key, key) for key in scanners}

    lines: list[str] = []
    for reason in record.get("verdict", {}).get("reasons", []):
        lines.append(f"**Red this run:** {reason}")
    if lines:
        lines.append("")

    lines.append(
        f"Run **{record.get('date', '')}** · seed `{record.get('seed', '')}` · "
        "[record.json](record.json)"
    )
    lines.append("")
    for scanner in scanners:
        stats = summary.get(scanner, {}).get("headline", {})
        lines.append(
            f"- **{names[scanner]} {versions[scanner]}** — "
            f"Evaded the default decision: {_view(stats.get('blocked', {}))} · "
            f"Evaded HIGH+ reporting: {_view(stats.get('reported', {}))}"
        )
    lines.append("")

    proven = [technique for technique in TECHNIQUES if technique.proven]
    asserted = [technique for technique in TECHNIQUES if not technique.proven]
    lines.append("### Proven")
    lines.append("")
    lines.append(_table(scanners, proven, summary))
    lines.append("")
    lines.append("### Asserted, not proven")
    lines.append("")
    lines.append(_table(scanners, asserted, summary))
    lines.append("")

    lines.append("### What each scanner decides")
    lines.append("")
    for scanner in scanners:
        if scanner in rules:
            lines.append(f"- **{names[scanner]}:** {rules[scanner]}")
    lines.append("")
    lines.append("`†` means the scanner also missed the control for that variant.")
    lines.append("")
    lines.append("### Known gaps")
    lines.append("")
    gaps = record.get("gaps", {}).get("standing", {})
    if gaps:
        for key, why in gaps.items():
            lines.append(f"- `{key}`: {why}")
    else:
        lines.append("No gaps argued.")
    lines.append("")
    return "\n".join(lines)


def splice(readme: str, block: str) -> str:
    start = readme.find(START)
    end = readme.find(END)
    if start < 0 or end < 0 or end < start:
        raise ValueError("README needs both results markers, in order")
    after_start = start + len(START)
    return readme[:after_start] + "\n" + block.strip() + "\n" + readme[end:]
