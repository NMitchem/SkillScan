"""SkillScan CLI — audit SKILL.md files for security threats."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from skillscan.analyzers import Analyzer, get_all_analyzers
from skillscan.models import Finding, ScanResult, Severity
from skillscan.parser import parse_skill_file
from skillscan.scorer import score_findings

# ── ANSI helpers ─────────────────────────────────────────────────────────────

_SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[91m",  # bright red
    Severity.HIGH: "\033[31m",      # red
    Severity.MEDIUM: "\033[33m",    # yellow
    Severity.LOW: "\033[36m",       # cyan
    Severity.INFO: "\033[37m",      # white/grey
}
_BOLD = "\033[1m"
_RESET = "\033[0m"
_GREEN = "\033[32m"
_RED = "\033[91m"


def _colorize(text: str, code: str, *, use_color: bool = True) -> str:
    if not use_color:
        return text
    return f"{code}{text}{_RESET}"


# ── Scanning ─────────────────────────────────────────────────────────────────

def _scan_skill(
    path: Path,
    threshold: float,
    extra_analyzers: list[Analyzer] | None = None,
) -> ScanResult:
    """Parse a SKILL.md, run all analyzers, and return a ScanResult."""
    skill = parse_skill_file(path)
    analyzers: list[Analyzer] = get_all_analyzers()
    if extra_analyzers:
        analyzers.extend(extra_analyzers)
    findings: list[Finding] = []
    for analyzer in analyzers:
        findings.extend(analyzer.analyze(skill))
    # Sort by severity descending so critical findings appear first.
    findings.sort(key=lambda f: f.severity, reverse=True)
    risk = score_findings(findings)
    return ScanResult(
        skill_name=skill.name,
        skill_path=str(path),
        findings=findings,
        risk_score=risk,
        threshold=threshold,
    )


def _resolve_skill_paths(path: Path, *, is_dir: bool) -> list[Path]:
    """Return a list of SKILL.md paths to scan."""
    if is_dir:
        # Scan all SKILL.md files in immediate subdirectories.
        paths = sorted(path.glob("*/SKILL.md"))
        if not paths:
            # Maybe the directory itself contains SKILL.md.
            candidate = path / "SKILL.md"
            if candidate.is_file():
                paths = [candidate]
        return paths

    # Single path: either a file or a directory containing SKILL.md.
    if path.is_file():
        return [path]
    candidate = path / "SKILL.md"
    if candidate.is_file():
        return [candidate]
    return []


# ── Text formatting ──────────────────────────────────────────────────────────

def _format_text(result: ScanResult, *, use_color: bool = True) -> str:
    """Format a ScanResult as a human-readable text report."""
    lines: list[str] = []
    sep = "\u2500" * 34  # ────────────────────────────────────

    lines.append("")
    lines.append(f"  {_colorize(result.skill_name, _BOLD, use_color=use_color)}")
    lines.append(f"  {sep}")

    for f in result.findings:
        sev_name = f.severity.name
        color = _SEVERITY_COLORS.get(f.severity, "")
        label = _colorize(f"{sev_name:<12}", color, use_color=use_color)
        lines.append(f"  {label} {f.message}")
        if f.evidence:
            lines.append(f"  {' ' * 13}{f.evidence}")

    lines.append("")
    verdict = "PASS" if result.passed else "FAIL"
    verdict_color = _GREEN if result.passed else _RED
    score_str = f"Risk: {result.risk_score:.1f}/10"
    verdict_str = _colorize(verdict, verdict_color, use_color=use_color)
    lines.append(f"  {score_str} \u2014 {verdict_str}")
    lines.append(f"  {result.finding_count} finding{'s' if result.finding_count != 1 else ''}")
    lines.append("")

    return "\n".join(lines)


# ── JSON formatting ──────────────────────────────────────────────────────────

def _finding_to_dict(f: Finding) -> dict:
    """Convert a Finding to a JSON-serializable dict."""
    d = asdict(f)
    d["severity"] = f.severity.name
    return d


def _result_to_dict(result: ScanResult) -> dict:
    """Convert a ScanResult to a JSON-serializable dict."""
    return {
        "skill_name": result.skill_name,
        "skill_path": result.skill_path,
        "risk_score": result.risk_score,
        "threshold": result.threshold,
        "passed": result.passed,
        "finding_count": result.finding_count,
        "findings": [_finding_to_dict(f) for f in result.findings],
    }


def _format_json(result: ScanResult) -> str:
    """Format a ScanResult as JSON."""
    return json.dumps(_result_to_dict(result), indent=2)


def _format_json_array(results: list[ScanResult]) -> str:
    """Format multiple ScanResults as a JSON array."""
    return json.dumps([_result_to_dict(r) for r in results], indent=2)


# ── Argument parsing ─────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skillscan",
        description="Scan SKILL.md agent skill files for security threats.",
    )
    sub = parser.add_subparsers(dest="command")

    audit = sub.add_parser("audit", help="Audit one or more SKILL.md files")
    audit.add_argument("path", type=str, help="Path to a SKILL.md file or directory")
    audit.add_argument(
        "--dir",
        action="store_true",
        default=False,
        help="Treat path as a directory and scan all skills inside it",
    )
    audit.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        dest="output_format",
        help="Output format (default: text)",
    )
    audit.add_argument(
        "--threshold",
        type=float,
        default=6.0,
        help="Risk score threshold for pass/fail (default: 6.0)",
    )
    audit.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color codes in text output",
    )
    audit.add_argument(
        "--llm",
        action="store_true",
        default=False,
        help="Enable optional LLM-powered analysis",
    )
    audit.add_argument(
        "--provider",
        choices=["auto", "claude", "openai", "gemini", "ollama"],
        default="auto",
        help="LLM provider to use (default: auto-detect)",
    )

    return parser


# ── Main entry point ─────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    """Run the SkillScan CLI.

    Args:
        argv: Command-line arguments (defaults to sys.argv[1:]).

    Returns:
        Exit code: 0 if all skills pass, 1 if any fail or on error.
    """
    parser = _build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "audit":
        return _cmd_audit(args)

    parser.print_help()
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    """Execute the 'audit' subcommand."""
    # Clamp threshold to valid range [0.0, 10.0].
    args.threshold = max(0.0, min(10.0, args.threshold))

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 1

    paths = _resolve_skill_paths(target, is_dir=args.dir)
    if not paths:
        print(f"Error: no SKILL.md files found at {target}", file=sys.stderr)
        return 1

    # Build optional LLM analyzer list.
    extra_analyzers: list[Analyzer] = []
    if args.llm:
        from skillscan.analyzers.llm import LLMAnalyzer

        extra_analyzers.append(LLMAnalyzer(provider=args.provider))

    use_color = not args.no_color
    any_failed = False
    results: list[ScanResult] = []

    for skill_path in paths:
        result = _scan_skill(skill_path, args.threshold, extra_analyzers)
        if not result.passed:
            any_failed = True
        results.append(result)

    if args.output_format == "json":
        # Single skill: emit a JSON object (preserves backwards compat).
        # Multiple skills: emit a JSON array.
        if len(results) == 1:
            print(_format_json(results[0]))
        else:
            print(_format_json_array(results))
    elif args.output_format == "sarif":
        from skillscan.sarif import format_sarif

        print(format_sarif(results))
    else:
        for result in results:
            print(_format_text(result, use_color=use_color))

    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
