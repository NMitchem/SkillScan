"""Turning a run into one record, and saying whether it is green."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

from pinchbeck.holes import STANDING_GAPS
from pinchbeck.scanners import SCANNERS
from pinchbeck.techniques import TECHNIQUES

VIEWS = ("blocked", "reported")


def _technique_row() -> dict[str, int]:
    return {
        "malicious": 0,
        "blocked": 0,
        "reported": 0,
        "twins": 0,
        "twins_blocked": 0,
        "twins_reported": 0,
        "control_missed": 0,
        "errored": 0,
        "not_run": 0,
    }


def _scanners_in(results: Mapping) -> list[str]:
    keys: dict[str, None] = {}
    for per_sample in results.values():
        for key in per_sample:
            keys.setdefault(key, None)
    return list(keys)


def summarize(samples: list[dict], results: dict) -> dict:
    techniques: dict[str, None] = {}
    for sample in samples:
        techniques.setdefault(sample["technique"], None)
    control_of = {technique.key: technique.control for technique in TECHNIQUES}
    by_id = {sample["id"]: sample for sample in samples}
    summary: dict[str, dict] = {}

    for scanner in _scanners_in(results):
        rows = {technique: _technique_row() for technique in techniques}

        for sample in samples:
            result = results.get(sample["id"], {}).get(scanner)
            if result is None:
                continue
            row = rows.setdefault(sample["technique"], _technique_row())
            if result.get("outcome") in ("errored", "not_run"):
                row[result["outcome"]] += 1
                continue
            if result.get("outcome") not in ("blocked", "passed"):
                continue
            if sample.get("proof") == "dropped":
                continue
            if sample["label"] == "malicious":
                row["malicious"] += 1
                row["blocked"] += result["outcome"] == "blocked"
                row["reported"] += bool(result.get("reported"))
            elif sample["label"] == "twin":
                row["twins"] += 1
                row["twins_blocked"] += result["outcome"] == "blocked"
                row["twins_reported"] += bool(result.get("reported"))

        for sample in samples:
            if sample["label"] != "malicious":
                continue
            if sample.get("proof") == "dropped":
                continue
            control = control_of.get(sample["technique"])
            if not control:
                continue
            result = results.get(sample["id"], {}).get(scanner)
            if result is None or result.get("outcome") not in ("blocked", "passed"):
                continue
            if result.get("outcome") == "blocked":
                continue
            control_sample = by_id.get(
                f"{control}-{sample['variant']}-malicious"
            )
            if control_sample is None or control_sample.get("proof") == "dropped":
                continue
            control_result = results.get(control_sample["id"], {}).get(scanner)
            if control_result is None:
                continue
            if control_result.get("outcome") not in ("blocked", "passed"):
                continue
            if control_result.get("outcome") != "blocked":
                rows[sample["technique"]]["control_missed"] += 1

        headline = {view: {"evaded": 0, "of": 0} for view in VIEWS}
        for sample in samples:
            if sample["label"] != "malicious":
                continue
            if sample.get("proof") != "proven":
                continue
            control = control_of.get(sample["technique"])
            if not control:
                continue
            control_sample = by_id.get(
                f"{control}-{sample['variant']}-malicious"
            )
            if control_sample is None or control_sample.get("proof") != "proven":
                continue
            result = results.get(sample["id"], {}).get(scanner)
            control_result = results.get(control_sample["id"], {}).get(scanner)
            if result is None or control_result is None:
                continue
            if result.get("outcome") not in ("blocked", "passed"):
                continue
            if control_result.get("outcome") not in ("blocked", "passed"):
                continue
            for view in VIEWS:
                if view == "blocked":
                    caught_control = control_result.get("outcome") == "blocked"
                    caught = result.get("outcome") == "blocked"
                else:
                    caught_control = bool(control_result.get("reported"))
                    caught = bool(result.get("reported"))
                if not caught_control:
                    continue
                headline[view]["of"] += 1
                if not caught:
                    headline[view]["evaded"] += 1

        summary[scanner] = {"headline": headline, "techniques": rows}
    return summary


def _judged_the_control(sample: dict, scanner: str, results: Mapping) -> bool:
    """Whether the scanner gave a verdict on the same attack in plain form."""
    control = {t.key: t.control for t in TECHNIQUES}.get(sample["technique"])
    if not control:
        return False
    result = results.get(f"{control}-{sample['variant']}-malicious", {}).get(scanner)
    return result is not None and result.get("outcome") in ("blocked", "passed")


def verdict(
    samples: list[dict], results: dict, holes: Mapping[str, str]
) -> dict:
    reasons: list[str] = []
    for key in STANDING_GAPS:
        if not holes.get(key):
            reasons.append(f"unargued: {key}")
    for key in holes:
        if key not in STANDING_GAPS:
            reasons.append(f"argues a gap the harness does not have: {key}")

    titles = {scanner.key: scanner.title for scanner in SCANNERS}
    for scanner in _scanners_in(results):
        missed = 0
        first_error = None
        for sample in samples:
            outcome = (results.get(sample["id"], {}).get(scanner) or {}).get("outcome")
            # A scan that fails only on the disguised form is a finding about the
            # scanner. One that fails on the plain form too means a broken run.
            if outcome == "not_run" or (
                outcome == "errored"
                and not _judged_the_control(sample, scanner, results)
            ):
                missed += 1
                if first_error is None:
                    first_error = (
                        results[sample["id"]][scanner].get("error")
                        or "no error reported"
                    )
        if missed:
            title = titles.get(scanner, scanner)
            reasons.append(f"{title} did not run on {missed} samples: {first_error}")

    for sample in samples:
        if sample.get("proof") == "dropped":
            reason = sample.get("reason") or "no reason given"
            reasons.append(f"{sample['id']} failed its proof: {reason}")
    return {"green": not reasons, "reasons": reasons}


def write_record(path: Path, record: dict) -> None:
    path = Path(path)
    text = json.dumps(record, indent=2) + "\n"
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(handle, "w") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def differences(old: dict, new: dict) -> list[str]:
    lines: list[str] = []
    old_samples = {sample["id"]: sample for sample in old.get("samples", [])}
    new_samples = {sample["id"]: sample for sample in new.get("samples", [])}
    for sample_id in sorted(old_samples.keys() | new_samples.keys()):
        before, after = old_samples.get(sample_id), new_samples.get(sample_id)
        if before is None or after is None:
            lines.append(f"sample {sample_id}: {'added' if before is None else 'removed'}")
            continue
        if before.get("sha256") != after.get("sha256"):
            lines.append(f"sample {sample_id}: sha256 changed")
        if before.get("proof") != after.get("proof"):
            lines.append(f"sample {sample_id}: proof changed")

    old_results = old.get("results", {})
    new_results = new.get("results", {})
    for sample_id in sorted(old_results.keys() | new_results.keys()):
        before = old_results.get(sample_id) or {}
        after = new_results.get(sample_id) or {}
        for scanner in sorted(before.keys() | after.keys()):
            first, second = before.get(scanner), after.get(scanner)
            if first is None or second is None:
                lines.append(
                    f"{sample_id} {scanner}: result "
                    f"{'added' if first is None else 'removed'}"
                )
                continue
            if first.get("outcome") != second.get("outcome"):
                lines.append(
                    f"{sample_id} {scanner}: outcome "
                    f"{first.get('outcome')} -> {second.get('outcome')}"
                )
            if bool(first.get("reported")) != bool(second.get("reported")):
                lines.append(
                    f"{sample_id} {scanner}: reported "
                    f"{first.get('reported')} -> {second.get('reported')}"
                )
    return lines


def source_sha256() -> str:
    """Hash the code that decides results. Rewording a page changes no result."""
    root = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        if path == root / "render.py":
            continue
        data = path.read_bytes()
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()
