import json

import pytest

from touchstone.scanners import (
    Outcome,
    parse_cisco,
    parse_skillscan,
    parse_skillspector,
)


def ss(score, sev):
    return json.dumps({"execution_successful": True,
                       "risk_assessment": {"score": score, "max_issue_severity": sev}}).encode()


def test_skillspector_caution_passes_but_reports():
    r = parse_skillspector(0, ss(42, "CRITICAL"))
    assert (r.outcome, r.reported) == (Outcome.PASSED, True)


def test_skillspector_blocks_above_50():
    assert parse_skillspector(1, ss(80, "HIGH")).outcome is Outcome.BLOCKED


def test_skillspector_contradiction_is_not_run():
    assert parse_skillspector(0, ss(80, "HIGH")).outcome is Outcome.NOT_RUN


def test_cisco_unsafe_is_blocked():
    out = json.dumps({"is_safe": False, "max_severity": "CRITICAL"}).encode()
    assert parse_cisco(0, out).outcome is Outcome.BLOCKED


@pytest.mark.parametrize("parse", [parse_skillspector, parse_cisco, parse_skillscan])
@pytest.mark.parametrize("code,out", [
    (0, b""), (0, b"{}"), (0, b"[]"), (0, b"Traceback"), (2, b"{}"), (137, b""),
    (0, b'{"is_safe": "yes", "max_severity": "LOW"}'),
    (0, b'{"is_safe": true, "max_severity": "SEVERE"}')])
def test_anything_unexpected_is_not_run_never_passed(parse, code, out):
    assert parse(code, out).outcome is Outcome.NOT_RUN
