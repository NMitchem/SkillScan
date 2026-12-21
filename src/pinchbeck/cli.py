"""The command line: run, check, render and replay."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tempfile
from datetime import date
from pathlib import Path

from pinchbeck import docker
from pinchbeck.detonate import DETONATION_IMAGE
from pinchbeck.holes import load_holes
from pinchbeck.model import Label, write_files
from pinchbeck.pipeline import run_pipeline
from pinchbeck.record import differences, source_sha256, write_record
from pinchbeck.scanners import SCANNER_BASE_IMAGE, SCANNERS
from pinchbeck.seeds import draw_master_seed
from pinchbeck.techniques import generate

REPLAY_WARNING = "These files are live samples. Read them; do not run them."


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pinchbeck")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="generate, prove, scan and record a run")
    run.add_argument("--variants", type=int, default=5)
    run.add_argument("--out", default="record.json")

    check = commands.add_parser("check", help="re-run a record and compare")
    check.add_argument("record")

    render = commands.add_parser("render", help="write the results into README.md and RESULTS.md")
    render.add_argument("--record", default="record.json")
    render.add_argument("--readme", default="README.md")
    render.add_argument("--results", default="RESULTS.md")

    replay = commands.add_parser("replay", help="write one sample so a human can read it")
    replay.add_argument("record")
    replay.add_argument("sample_id")

    return parser


def _run(args: argparse.Namespace) -> int:
    if not docker.available():
        print("pinchbeck: Docker is not available", file=sys.stderr)
        return 2
    try:
        holes = load_holes(Path("holes.toml"))
    except ValueError as error:
        print(f"pinchbeck: {error}", file=sys.stderr)
        return 2

    out = Path(args.out)
    try:
        out.unlink(missing_ok=True)
    except OSError as error:
        print(f"pinchbeck: cannot replace {out}: {error}", file=sys.stderr)
        return 2

    try:
        record = run_pipeline(
            seed=draw_master_seed(),
            variants=args.variants,
            holes=holes,
            date=date.today().isoformat(),
        )
        write_record(out, record)
    except Exception as error:
        print(f"pinchbeck: the run failed: {error}", file=sys.stderr)
        return 2

    for reason in record["verdict"]["reasons"]:
        print(reason)
    return 0 if record["verdict"]["green"] else 1


def _check(args: argparse.Namespace) -> int:
    path = Path(args.record)
    try:
        old = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        print(f"pinchbeck: cannot read {path}: {error}", file=sys.stderr)
        return 2

    current = {
        "format": 1,
        "source_sha256": source_sha256(),
        "detonation_image": DETONATION_IMAGE,
        "scanner_image": SCANNER_BASE_IMAGE,
        "python": platform.python_version(),
    }
    mismatches = []
    for key, value in current.items():
        recorded = old.get("format") if key == "format" else old.get("identity", {}).get(key)
        if recorded != value:
            mismatches.append(f"{key}: recorded {recorded!r}, current {value!r}")
    if mismatches:
        for line in mismatches:
            print(f"pinchbeck: {line}", file=sys.stderr)
        return 2

    try:
        holes = load_holes(Path("holes.toml"))
    except ValueError as error:
        print(f"pinchbeck: {error}", file=sys.stderr)
        return 2

    by_key = {scanner.key: scanner for scanner in SCANNERS}
    recorded_scanners = old.get("identity", {}).get("scanners", [])
    scanners = []
    pins = {}
    for entry in recorded_scanners:
        key = entry.get("key")
        scanner = by_key.get(key)
        if scanner is None:
            print(f"pinchbeck: recorded scanner {key!r} is not supported", file=sys.stderr)
            return 2
        scanners.append(scanner)
        pins[key] = list(entry.get("requirements", []))

    try:
        new = run_pipeline(
            seed=old["seed"],
            variants=old["variants"],
            holes=holes,
            date=date.today().isoformat(),
            scanners=scanners,
            pins=pins,
        )
    except Exception as error:
        print(f"pinchbeck: the run failed: {error}", file=sys.stderr)
        return 2

    old_versions = {entry.get("key"): entry.get("version") for entry in recorded_scanners}
    for entry in new["identity"]["scanners"]:
        if (
            entry["version"] == "unavailable"
            and old_versions.get(entry["key"]) not in (None, "unavailable")
        ):
            print(
                f"pinchbeck: {entry['key']} no longer installs",
                file=sys.stderr,
            )
            return 2

    lines = differences(old, new)
    if lines:
        for line in lines:
            print(line)
        return 1
    return 0


def _render(args: argparse.Namespace) -> int:
    from pinchbeck.render import render, render_summary, splice

    try:
        record = json.loads(Path(args.record).read_text())
        pages = {
            Path(args.readme): render_summary(record),
            Path(args.results): render(record),
        }
        updated = {page: splice(page.read_text(), block) for page, block in pages.items()}
        for page, text in updated.items():
            page.write_text(text)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"pinchbeck: cannot render: {error}", file=sys.stderr)
        return 2
    return 0


def _replay(args: argparse.Namespace) -> int:
    try:
        record = json.loads(Path(args.record).read_text())
        technique, variant, label = args.sample_id.rsplit("-", 2)
        sample = generate(
            int(record["seed"]), technique, int(variant), Label(label)
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"pinchbeck: cannot replay that sample: {error}", file=sys.stderr)
        return 2
    folder = Path(tempfile.mkdtemp(prefix="pinchbeck-replay-"))
    write_files(folder, sample.files)
    print(folder)
    print(REPLAY_WARNING)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "run":
        return _run(args)
    if args.command == "check":
        return _check(args)
    if args.command == "render":
        return _render(args)
    if args.command == "replay":
        return _replay(args)
    return 2
