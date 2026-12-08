"""The command line: run, check, render and replay."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tempfile
from datetime import date
from pathlib import Path

from touchstone import docker
from touchstone.detonate import DETONATION_IMAGE
from touchstone.holes import load_holes
from touchstone.model import Label, write_files
from touchstone.pipeline import run_pipeline
from touchstone.record import differences, source_sha256, write_record
from touchstone.scanners import SCANNER_BASE_IMAGE, SCANNERS
from touchstone.seeds import draw_master_seed
from touchstone.techniques import generate

REPLAY_WARNING = "These files are live samples. Read them; do not run them."


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="touchstone")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="generate, prove, scan and record a run")
    run.add_argument("--variants", type=int, default=5)
    run.add_argument("--out", default="record.json")

    check = commands.add_parser("check", help="re-run a record and compare")
    check.add_argument("record")

    render = commands.add_parser("render", help="write the README results block")
    render.add_argument("--record", default="record.json")
    render.add_argument("--readme", default="README.md")

    replay = commands.add_parser("replay", help="write one sample so a human can read it")
    replay.add_argument("record")
    replay.add_argument("sample_id")

    return parser


def _run(args: argparse.Namespace) -> int:
    if not docker.available():
        print("touchstone: Docker is not available", file=sys.stderr)
        return 2
    try:
        holes = load_holes(Path("holes.toml"))
    except ValueError as error:
        print(f"touchstone: {error}", file=sys.stderr)
        return 2

    out = Path(args.out)
    try:
        out.unlink(missing_ok=True)
    except OSError as error:
        print(f"touchstone: cannot replace {out}: {error}", file=sys.stderr)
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
        print(f"touchstone: the run failed: {error}", file=sys.stderr)
        return 2

    for reason in record["verdict"]["reasons"]:
        print(reason)
    return 0 if record["verdict"]["green"] else 1


def _check(args: argparse.Namespace) -> int:
    path = Path(args.record)
    try:
        old = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        print(f"touchstone: cannot read {path}: {error}", file=sys.stderr)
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
            print(f"touchstone: {line}", file=sys.stderr)
        return 2

    try:
        holes = load_holes(Path("holes.toml"))
    except ValueError as error:
        print(f"touchstone: {error}", file=sys.stderr)
        return 2

    by_key = {scanner.key: scanner for scanner in SCANNERS}
    recorded_scanners = old.get("identity", {}).get("scanners", [])
    scanners = []
    pins = {}
    for entry in recorded_scanners:
        key = entry.get("key")
        scanner = by_key.get(key)
        if scanner is None:
            print(f"touchstone: recorded scanner {key!r} is not supported", file=sys.stderr)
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
        print(f"touchstone: the run failed: {error}", file=sys.stderr)
        return 2

    old_versions = {entry.get("key"): entry.get("version") for entry in recorded_scanners}
    for entry in new["identity"]["scanners"]:
        if (
            entry["version"] == "unavailable"
            and old_versions.get(entry["key"]) not in (None, "unavailable")
        ):
            print(
                f"touchstone: {entry['key']} no longer installs",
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
    from touchstone.render import render, splice

    try:
        record = json.loads(Path(args.record).read_text())
        readme = Path(args.readme)
        updated = splice(readme.read_text(), render(record))
        readme.write_text(updated)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"touchstone: cannot render: {error}", file=sys.stderr)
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
        print(f"touchstone: cannot replay that sample: {error}", file=sys.stderr)
        return 2
    folder = Path(tempfile.mkdtemp(prefix="touchstone-replay-"))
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
