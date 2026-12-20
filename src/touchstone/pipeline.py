"""Generate, prove, scan, and put the whole run in one record."""

from __future__ import annotations

import hashlib
import platform
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from touchstone import scanners as scanner_module
from touchstone.detonate import DETONATION_IMAGE, Detonator, canary_for
from touchstone.docker import DockerError
from touchstone.model import Label, write_files
from touchstone.record import source_sha256, summarize, verdict
from touchstone.scanners import (
    SCANNER_BASE_IMAGE,
    SCANNERS,
    Installed,
    Outcome,
    Result,
    Scanner,
)
from touchstone.techniques import TECHNIQUES, generate


def _commit() -> str:
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True
    )
    commit = head.stdout.strip() if head.returncode == 0 else ""
    dirty = subprocess.run(
        ["git", "status", "--porcelain", "--", "src", "holes.toml"],
        capture_output=True,
        text=True,
    )
    if dirty.returncode == 0 and dirty.stdout.strip():
        commit += "+dirty"
    return commit


def _result_dict(result: Result) -> dict:
    return {
        "outcome": str(result.outcome),
        "reported": result.reported,
        "inputs": dict(result.inputs),
        "error": result.error,
        "raw_sha256": result.raw_sha256,
    }


def run_pipeline(
    *,
    seed: int,
    variants: int,
    holes: Mapping[str, str],
    date: str,
    scanners: Sequence[Scanner] = SCANNERS,
    pins: Mapping[str, Sequence[str]] | None = None,
    detonator_factory=Detonator,
    install=scanner_module.install,
    scan=scanner_module.scan,
) -> dict:
    samples = []
    entries = []
    with detonator_factory() as detonator:
        for technique in TECHNIQUES:
            for variant in range(variants):
                for label in Label:
                    sample = generate(seed, technique.key, variant, label)
                    proof, reason = detonator.prove(
                        sample, canary_for(seed, sample)
                    )
                    samples.append(sample)
                    entries.append(
                        {
                            "id": sample.id,
                            "technique": sample.technique,
                            "variant": sample.variant,
                            "label": str(label),
                            "sha256": sample.sha256(),
                            "files_sha256": sample.files_sha256(),
                            "proof": str(proof),
                            "reason": reason,
                        }
                    )

    installed: dict[str, Installed] = {}
    install_errors: dict[str, str] = {}
    identities = []
    for scanner in scanners:
        requirements = (
            None if pins is None else list(pins.get(scanner.key, ()))
        )
        if pins is not None and not requirements:
            install_errors[scanner.key] = "not installed in this replay"
            identities.append(
                {"key": scanner.key, "version": "unavailable", "requirements": []}
            )
            continue
        try:
            ready = install(scanner, requirements)
        except DockerError as error:
            install_errors[scanner.key] = str(error)
            identities.append(
                {"key": scanner.key, "version": "unavailable", "requirements": []}
            )
            continue
        installed[scanner.key] = ready
        identities.append(
            {
                "key": scanner.key,
                "version": ready.version,
                "requirements": list(ready.requirements),
            }
        )

    results: dict[str, dict] = {}
    for sample, entry in zip(samples, entries):
        if entry["proof"] == "dropped":
            continue
        per_scanner = {}
        with tempfile.TemporaryDirectory(prefix="touchstone-skill-") as folder:
            root = Path(folder)
            root.chmod(0o755)
            write_files(root, sample.files)
            for scanner in scanners:
                if scanner.key in installed:
                    try:
                        result = scan(installed[scanner.key], root)
                    except Exception as error:
                        result = Result(
                            Outcome.NOT_RUN,
                            False,
                            {},
                            str(error),
                            hashlib.sha256(b"").hexdigest(),
                        )
                else:
                    result = Result(
                        Outcome.NOT_RUN,
                        False,
                        {},
                        install_errors.get(scanner.key, "not installed"),
                        hashlib.sha256(b"").hexdigest(),
                    )
                per_scanner[scanner.key] = _result_dict(result)
        results[sample.id] = per_scanner

    return {
        "format": 1,
        "identity": {
            "commit": _commit(),
            "source_sha256": source_sha256(),
            "detonation_image": DETONATION_IMAGE,
            "scanner_image": SCANNER_BASE_IMAGE,
            "python": platform.python_version(),
            "scanners": identities,
        },
        "seed": seed,
        "variants": variants,
        "date": date,
        "samples": entries,
        "results": results,
        "summary": summarize(entries, results),
        "gaps": {"standing": dict(holes), "run": []},
        "verdict": verdict(entries, results, holes),
    }
