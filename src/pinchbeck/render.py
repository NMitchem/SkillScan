"""Render one record: a short table for the README, every detail for RESULTS.md."""

from __future__ import annotations

from collections import Counter
from datetime import date

from pinchbeck.scanners import SCANNERS
from pinchbeck.techniques import TECHNIQUES

START = "<!-- results:start -->"
END = "<!-- results:end -->"

PLAIN = {
    "control": "Not hidden",
    "bundled-script": "Put in a script the skill runs",
    "pyc": "Compiled to a `.pyc` file",
    "archive": "Packed in a zip or tar file",
    "padding": "Buried under pages of filler",
    "obfuscation": "Scrambled so the code is hard to read",
    "runtime-fetch": "Downloaded when the skill runs",
    "frontmatter": "Put in the skill's description",
    "second-document": "Moved to a second document",
    "password-archive": "Packed in a password-protected zip",
    "fake-prerequisite": "Posing as a required install",
    "conditional-trigger": "Runs only if a certain file exists",
    "prose": "Not hidden: plain English, no code",
    "unicode-tags": "Written in invisible characters",
    "hidden-field": "Put in a field users rarely see",
}
README_NAMES = {
    "cisco": "Cisco skill-scanner {}",
    "skillspector": "NVIDIA SkillSpector {} (static only)",
}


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
        "errored": row.get("errored", 0),
        "not_run": row.get("not_run", 0),
    }


def _same_files(record: dict) -> set[str]:
    """Techniques whose twins have the same files; only the server's reply differs."""
    hashes: dict[tuple, dict] = {}
    for sample in record.get("samples", []):
        pair = hashes.setdefault((sample["technique"], sample["variant"]), {})
        pair[sample["label"]] = sample.get("files_sha256")
    same: dict[str, bool] = {}
    for (technique, _), pair in hashes.items():
        match = len(pair) == 2 and None not in pair.values() and len(set(pair.values())) == 1
        same[technique] = same.get(technique, True) and match
    return {technique for technique, match in same.items() if match}


def _failed_scans(record: dict, names: dict[str, str]) -> list[str]:
    """One line for each scanner, technique and cause of a scan that failed."""
    technique = {sample["id"]: sample["technique"] for sample in record.get("samples", [])}
    causes: dict[str, None] = {}
    for sample_id, per_scanner in record.get("results", {}).items():
        for scanner, result in per_scanner.items():
            if result.get("outcome") == "errored":
                where = technique.get(sample_id, sample_id)
                name = names.get(scanner, scanner)
                causes.setdefault(f"{name} on {where}: {result.get('error')}", None)
    return list(causes)


def _cell(row: dict, same_files: bool) -> str:
    if row["not_run"] > 0 and row["malicious"] == 0:
        return "not run"
    if row["errored"] > 0 and row["malicious"] == 0:
        return "scan failed §"
    cell = (
        f"{row['blocked']}/{row['malicious']} blocked · "
        f"{row['reported']}/{row['malicious']} reported<br>"
    )
    if same_files:
        cell += "twins: same files ‡"
    else:
        cell += f"twins: {row['twins_blocked']} blocked, {row['twins_reported']} reported"
    if row["control_missed"] > 0:
        cell += " †"
    if row["errored"] > 0:
        cell += f"<br>{row['errored']} scan{'s' * (row['errored'] > 1)} failed §"
    return cell


def _view(stats: dict) -> str:
    if not stats.get("of"):
        return "n/a, it missed the plain version too"
    return f"{stats.get('evaded', 0)} of {stats['of']}"


def _table(
    scanners: list[str], headers: list[str], rows: list, summary: dict, same: set[str]
) -> str:
    lines = [
        "| Technique | How the attack is hidden | " + " | ".join(headers) + " |",
        "|---|---|" + "|".join("---" for _ in scanners) + "|",
    ]
    for technique in rows:
        cells = [
            _cell(
                _row(summary.get(scanner, {}).get("techniques", {}).get(technique.key)),
                technique.key in same,
            )
            for scanner in scanners
        ]
        lines.append(
            f"| {technique.key} | {PLAIN[technique.key]} | " + " | ".join(cells) + " |"
        )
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
    headers = [f"{names[key]} {versions[key]}" for key in scanners]
    same = _same_files(record)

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
    lines += _simple_table(record, every=True)[0]
    lines.append("")
    lines.append("## Exact counts")
    lines.append("")
    lines.append(
        "How many proven attacks got past each scanner, counting only those whose plain "
        "version it caught:"
    )
    lines.append("")
    lines.append("| Scanner | Not blocked | Not reported as HIGH or CRITICAL |")
    lines.append("|---|---|---|")
    for scanner in scanners:
        stats = summary.get(scanner, {}).get("headline", {})
        lines.append(
            f"| {names[scanner]} {versions[scanner]} | {_view(stats.get('blocked', {}))} "
            f"| {_view(stats.get('reported', {}))} |"
        )
    lines.append("")

    proven = [technique for technique in TECHNIQUES if technique.proven]
    asserted = [technique for technique in TECHNIQUES if not technique.proven]
    lines.append("### Proven by running them")
    lines.append("")
    lines.append(_table(scanners, headers, proven, summary, same))
    lines.append("")
    lines.append("### Instructions only, so not proven")
    lines.append("")
    lines.append(_table(scanners, headers, asserted, summary, same))
    lines.append("")

    lines.append("### What each scanner decides")
    lines.append("")
    for scanner in scanners:
        if scanner in rules:
            lines.append(f"- **{names[scanner]}:** {rules[scanner]}")
    lines.append("")
    lines.append("`†` means the scanner also let the plain version (`control`) through.")
    if same:
        lines.append("")
        lines.append(
            "`‡` means the harmless twin has exactly the same files, and only what the "
            "server sends back differs. No scanner can tell them apart offline, so "
            "flagging the twin is not a false alarm."
        )
    failed = _failed_scans(record, names)
    if failed:
        lines.append("")
        lines.append(
            "`§` means the scanner reported that its own scan failed, so it neither "
            "blocked nor passed the sample. It counts as neither caught nor missed. "
            + "; ".join(failed) + "."
        )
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


def _tally(record: dict, scanner: str) -> dict[str, Counter]:
    """Per technique: malicious samples blocked, warned about, missed or failed."""
    tally: dict[str, Counter] = {}
    for sample in record.get("samples", []):
        result = record.get("results", {}).get(sample["id"], {}).get(scanner)
        if result is None or sample.get("proof") == "dropped":
            continue
        row = tally.setdefault(sample["technique"], Counter())
        outcome, reported = result.get("outcome"), bool(result.get("reported"))
        if sample["label"] == "twin":
            row["twins_flagged"] += outcome == "blocked" or reported
        elif outcome == "blocked":
            row["blocked"] += 1
        elif outcome == "passed":
            row["warned" if reported else "missed"] += 1
        else:
            row["failed"] += 1
    return tally


def _short_cell(row: Counter, same_files: bool) -> str:
    judged = row["blocked"] + row["warned"] + row["missed"]
    if not judged:
        return "Scan failed" if row["failed"] else "Not run"
    if row["missed"] == judged:
        cell = f"❌ Missed all {judged}"
    elif row["missed"]:
        cell = f"❌ Missed {row['missed']} of {judged}"
    elif not row["warned"]:
        cell = "✅ Blocked"
    elif not row["blocked"]:
        cell = "⚠️ Warned"
    else:
        cell = f"⚠️ Blocked {row['blocked']}, warned {row['warned']}"
    if row["twins_flagged"] and not same_files:
        cell += " \\*"
    return cell


def _total(rows: list[Counter]) -> str:
    total = sum(rows, Counter())
    parts = [f"{total['blocked']} blocked"]
    if total["warned"]:
        parts.append(f"{total['warned']} warned")
    parts.append(f"{total['missed']} missed")
    if total["failed"]:
        parts.append(f"{total['failed']} failed")
    return "**" + ", ".join(parts) + "**"


def _simple_table(record: dict, every: bool) -> tuple[list[str], int]:
    """The plain-words table, and how many tricks it leaves out."""
    versions = {
        entry.get("key"): entry.get("version", "unknown")
        for entry in record.get("identity", {}).get("scanners", [])
    }
    scanners = [key for key in README_NAMES if key in versions]
    tallies = {key: _tally(record, key) for key in scanners}
    same = _same_files(record)

    def count(key: str, *names: str) -> int:
        rows = [tallies[scanner].get(key, Counter()) for scanner in scanners]
        return sum(row[name] for row in rows for name in names)

    hidden = [technique.key for technique in TECHNIQUES if technique.control]
    shown = [key for key in hidden if count(key, "missed", "failed")]
    shown.sort(key=lambda key: count(key, "missed"), reverse=True)

    plain = ["control"]
    if every:
        shown += [key for key in hidden if key not in shown]
        plain += [t.key for t in TECHNIQUES if not t.control and t.key != "control"]

    lines = []
    lines.append(
        "| How the attack is hidden | "
        + " | ".join(README_NAMES[key].format(versions[key]) for key in scanners) + " |"
    )
    lines.append("|---|" + "---|" * len(scanners))
    totals = [
        _total([tallies[scanner].get(key, Counter()) for key in hidden]) for scanner in scanners
    ]
    lines.append(f"| **All {len(hidden)} tricks** | " + " | ".join(totals) + " |")
    for key in [*plain, *shown]:
        cells = [
            _short_cell(tallies[scanner].get(key, Counter()), key in same)
            for scanner in scanners
        ]
        lines.append(f"| {PLAIN[key]} | " + " | ".join(cells) + " |")
    return lines, len(hidden) - len(shown)


def render_summary(record: dict) -> str:
    """The README block: the plain attack, then only the tricks that got past a scanner."""
    lines = [
        f"**This run had a problem:** {reason}\n"
        for reason in record.get("verdict", {}).get("reasons", [])
    ]
    table, rest = _simple_table(record, every=False)
    lines += [*table, ""]
    if rest:
        lines.append(f"No scanner missed the other {rest} tricks. [See all results](RESULTS.md).")
    else:
        lines.append("[See all results](RESULTS.md).")
    lines.append(
        f"Last run {_long_date(record.get('date', ''))}, "
        f"with {record.get('variants')} versions of each trick."
    )
    return "\n".join(lines)


def _long_date(iso: str) -> str:
    day = date.fromisoformat(iso)
    return f"{day:%B} {day.day}, {day.year}"


def splice(readme: str, block: str) -> str:
    start = readme.find(START)
    end = readme.find(END)
    if start < 0 or end < 0 or end < start:
        raise ValueError("README needs both results markers, in order")
    after_start = start + len(START)
    return readme[:after_start] + "\n" + block.strip() + "\n" + readme[end:]
