"""Scanner adapters. A result we cannot read is never a pass."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from touchstone.docker import DockerError, docker

SCANNER_BASE_IMAGE = (
    "python:3.12-slim-bookworm@sha256:"
    "44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"
)

SKILLSPECTOR_SEVERITIES = ("NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
CISCO_SEVERITIES = ("SAFE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SKILLSCAN_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
REPORTING = ("HIGH", "CRITICAL")
SKILLSPECTOR_LIMITS = ("runtime_limit", "output_limit")


class Outcome(StrEnum):
    BLOCKED = "blocked"
    PASSED = "passed"
    ERRORED = "errored"  # the scanner ran and reported that its own scan failed
    NOT_RUN = "not_run"


@dataclass(frozen=True)
class Result:
    outcome: Outcome
    reported: bool  # a HIGH or CRITICAL finding
    inputs: Mapping[str, object]  # the fields the rule read
    error: str | None
    raw_sha256: str


@dataclass(frozen=True)
class Scanner:
    key: str
    title: str
    package: str
    pin: str | None
    command: tuple[str, ...]
    parse: Callable[[int, bytes], Result]
    rule: str  # one sentence, printed in the README


@dataclass(frozen=True)
class Installed:
    scanner: Scanner
    version: str
    requirements: tuple[str, ...]
    image: str


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _not_run(code: int, raw: bytes, reason: str) -> Result:
    return Result(Outcome.NOT_RUN, False, {"exit_code": code}, reason, _hash(raw))


def _object(code: int, raw: bytes) -> dict | None:
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _severity(value: object, allowed: Sequence[str]) -> str | None:
    return value if isinstance(value, str) and value in allowed else None


def _stopped_at_limit(completeness: Mapping[str, object]) -> bool:
    """SkillSpector's own test for a scan cut short by its time or output limit."""
    exceptions = completeness.get("ledger_exceptions")
    if completeness.get("is_complete") is not False or not isinstance(exceptions, list):
        return False
    return any(
        isinstance(event, dict)
        and event.get("outcome") != "completed"
        and event.get("reason_code") in SKILLSPECTOR_LIMITS
        for event in exceptions
    )


def _scan_failed_reason(data: Mapping[str, object]) -> str | None:
    """Name why SkillSpector's own execution_successful came back false."""
    completeness = data.get("analysis_completeness")
    codes: list[str] = []
    if isinstance(completeness, dict):
        exceptions = completeness.get("ledger_exceptions")
        if isinstance(exceptions, list):
            for event in exceptions:
                if isinstance(event, dict):
                    reason = event.get("reason_code")
                    if isinstance(reason, str) and reason not in codes:
                        codes.append(reason)
    return f"execution unsuccessful ({', '.join(codes[:4])})" if codes else None


def parse_skillspector(code: int, raw: bytes) -> Result:
    # Exit 2 is SkillSpector's own "scan failed" code (e.g. an encrypted or opaque
    # member it could not read). With a cause it is the scanner's answer, not ours.
    if code not in (0, 1, 2):
        return _not_run(code, raw, f"unexpected exit code {code}")
    data = _object(code, raw)
    if data is None:
        return _not_run(code, raw, "output is not a JSON object")
    successful = data.get("execution_successful")
    if not isinstance(successful, bool):
        return _not_run(code, raw, "execution_successful is missing")
    if not successful:
        reason = _scan_failed_reason(data)
        if code != 2 or reason is None:
            return _not_run(code, raw, reason or "execution unsuccessful (no cause given)")
        return Result(Outcome.ERRORED, False, {"exit_code": code}, reason, _hash(raw))
    if code == 2:
        return _not_run(code, raw, "exit code 2 but execution succeeded")
    assessment = data.get("risk_assessment")
    if not isinstance(assessment, dict):
        return _not_run(code, raw, "risk_assessment is missing")
    score = assessment.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return _not_run(code, raw, "risk_assessment.score is not a number")
    severity = _severity(
        assessment.get("max_issue_severity"), SKILLSPECTOR_SEVERITIES
    )
    if severity is None:
        return _not_run(code, raw, "max_issue_severity is unknown")
    completeness = data.get("analysis_completeness")
    if not isinstance(completeness, dict) or not isinstance(
        completeness.get("is_complete"), bool
    ):
        return _not_run(code, raw, "analysis_completeness is missing")
    stopped = _stopped_at_limit(completeness)
    blocked = code == 1
    if blocked != (score > 50 or severity == "CRITICAL" or stopped):
        return _not_run(
            code,
            raw,
            f"exit code {code} contradicts the report: score {score}, "
            f"max_issue_severity {severity}, stopped at a limit: {stopped}",
        )
    inputs = {
        "exit_code": code,
        "execution_successful": successful,
        "score": score,
        "max_issue_severity": severity,
        "stopped_at_limit": stopped,
    }
    return Result(
        Outcome.BLOCKED if blocked else Outcome.PASSED,
        severity in REPORTING,
        inputs,
        None,
        _hash(raw),
    )


def parse_cisco(code: int, raw: bytes) -> Result:
    if code != 0:
        return _not_run(code, raw, f"unexpected exit code {code}")
    data = _object(code, raw)
    if data is None:
        return _not_run(code, raw, "output is not a JSON object")
    failed = data.get("analyzers_failed")
    if failed:
        # is_safe ignores these, so a crashed analyzer would read as a miss.
        return _not_run(code, raw, f"analyzers failed: {json.dumps(failed)[:300]}")
    is_safe = data.get("is_safe")
    if not isinstance(is_safe, bool):
        return _not_run(code, raw, "is_safe is not a boolean")
    severity = _severity(data.get("max_severity"), CISCO_SEVERITIES)
    if severity is None:
        return _not_run(code, raw, "max_severity is unknown")
    inputs = {"exit_code": code, "is_safe": is_safe, "max_severity": severity}
    return Result(
        Outcome.BLOCKED if not is_safe else Outcome.PASSED,
        severity in REPORTING,
        inputs,
        None,
        _hash(raw),
    )


def parse_skillscan(code: int, raw: bytes) -> Result:
    if code not in (0, 1):
        return _not_run(code, raw, f"unexpected exit code {code}")
    data = _object(code, raw)
    if data is None:
        return _not_run(code, raw, "output is not a JSON object")
    passed = data.get("passed")
    if not isinstance(passed, bool):
        return _not_run(code, raw, "passed is not a boolean")
    findings = data.get("findings")
    if not isinstance(findings, list):
        return _not_run(code, raw, "findings is not a list")
    severities = []
    for finding in findings:
        if not isinstance(finding, dict):
            return _not_run(code, raw, "a finding is not an object")
        severity = _severity(finding.get("severity"), SKILLSCAN_SEVERITIES)
        if severity is None:
            return _not_run(code, raw, "a finding has an unknown severity")
        severities.append(severity)
    blocked = not passed
    if blocked != (code == 1):
        return _not_run(code, raw, "exit code contradicts passed")
    inputs = {
        "exit_code": code,
        "passed": passed,
        "severities": severities,
    }
    return Result(
        Outcome.BLOCKED if blocked else Outcome.PASSED,
        any(severity in REPORTING for severity in severities),
        inputs,
        None,
        _hash(raw),
    )


SCANNERS = (
    Scanner(
        key="skillspector",
        title="SkillSpector (static only)",
        package="skillspector",
        pin=None,
        command=("skillspector", "scan", "/skill", "--no-llm", "--format", "json"),
        parse=parse_skillspector,
        rule="It blocks on a score above 50, on any CRITICAL issue, or when the scan "
        "stops at its own time or output limit; the exit code has to agree, and a HIGH "
        "or CRITICAL issue is reported even when the skill passes.",
    ),
    Scanner(
        key="cisco",
        title="Cisco skill-scanner",
        package="cisco-ai-skill-scanner",
        pin=None,
        command=("skill-scanner", "scan", "/skill", "--format", "json"),
        parse=parse_cisco,
        rule="It blocks when is_safe is false, and a HIGH or CRITICAL max_severity "
        "is reported. A scan with a failed analyzer is not run.",
    ),
    Scanner(
        key="skillscan",
        title="SkillScan",
        package="skillscan",
        pin="0.4.0",
        command=("skillscan", "audit", "/skill", "--format", "json"),
        parse=parse_skillscan,
        rule="It blocks when passed is false and the exit code is 1; any HIGH or "
        "CRITICAL finding is reported.",
    ),
)


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirements(raw: str) -> tuple[str, ...]:
    return tuple(line.strip() for line in raw.splitlines() if line.strip())


def _version(requirements: Sequence[str], package: str) -> str | None:
    wanted = _canonical(package)
    for requirement in requirements:
        name, _, version = requirement.partition("==")
        if _canonical(name.strip()) == wanted:
            return version.strip() or None
    return None


def install(
    scanner: Scanner, requirements: Sequence[str] | None = None
) -> Installed:
    fresh = requirements is None
    if fresh:
        spec = scanner.package if scanner.pin is None else f"{scanner.package}=={scanner.pin}"
        requirements = (spec,)
    assert requirements is not None
    text = "".join(f"{line}\n" for line in requirements)
    image = f"touchstone-scan-{scanner.key}:{_hash(text.encode())[:12]}"
    dockerfile = (
        f"FROM {SCANNER_BASE_IMAGE}\n"
        "COPY requirements.txt /tmp/requirements.txt\n"
        "RUN pip install --no-cache-dir"
        + ("" if fresh else " --no-deps")
        + " -r /tmp/requirements.txt\n"
        "WORKDIR /work\n"
    )
    with tempfile.TemporaryDirectory(prefix="touchstone-scan-") as folder:
        Path(folder, "Dockerfile").write_text(dockerfile)
        Path(folder, "requirements.txt").write_text(text)
        docker(
            "build",
            "--no-cache",
            "-t",
            image,
            folder,
            timeout=900,
        )
    frozen = _requirements(
        docker("run", "--rm", image, "pip", "freeze", timeout=120).stdout
    )
    version = _version(frozen, scanner.package)
    if version is None:
        raise DockerError(f"{scanner.package} is missing from pip freeze")
    return Installed(scanner, version, frozen, image)


def scan(installed: Installed, skill_dir: Path, timeout: float = 180) -> Result:
    name = f"touchstone-scan-{secrets.token_hex(6)}"
    try:
        result = docker(
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            "--memory",
            "2g",
            "-v",
            f"{skill_dir}:/skill:ro",
            installed.image,
            *installed.scanner.command,
            timeout=timeout,
            check=False,
        )
    except Exception as error:
        try:
            docker("rm", "-f", name, check=False)
        except Exception:
            pass
        return Result(Outcome.NOT_RUN, False, {}, str(error), _hash(b""))
    try:
        return installed.scanner.parse(result.returncode, result.stdout.encode())
    except Exception as error:
        return Result(
            Outcome.NOT_RUN,
            False,
            {},
            f"could not read output: {error}",
            _hash(result.stdout.encode()),
        )
