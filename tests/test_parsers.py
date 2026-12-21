import json

import pytest

from touchstone.scanners import (
    SCANNERS,
    Outcome,
    parse_cisco,
    parse_skillscan,
    parse_skillspector,
)


def ss(score, sev, *exceptions):
    return json.dumps({"execution_successful": True,
                       "risk_assessment": {"score": score, "max_issue_severity": sev},
                       "analysis_completeness": {"is_complete": not exceptions,
                                                 "ledger_exceptions": list(exceptions)}}).encode()


def test_skillspector_high_below_50_passes_but_reports():
    r = parse_skillspector(0, ss(42, "HIGH"))
    assert (r.outcome, r.reported) == (Outcome.PASSED, True)


def test_skillspector_blocks_above_50():
    assert parse_skillspector(1, ss(80, "HIGH")).outcome is Outcome.BLOCKED


def test_skillspector_blocks_any_critical():
    r = parse_skillspector(1, ss(42, "CRITICAL"))
    assert (r.outcome, r.reported) == (Outcome.BLOCKED, True)


@pytest.mark.parametrize("reason", ["runtime_limit", "output_limit"])
def test_skillspector_blocks_when_it_stops_at_its_own_limit(reason):
    r = parse_skillspector(1, ss(0, "NONE", {"outcome": "partial", "reason_code": reason}))
    assert (r.outcome, r.reported) == (Outcome.BLOCKED, False)
    assert r.inputs["stopped_at_limit"] is True


@pytest.mark.parametrize("code,out", [
    (0, ss(80, "HIGH")),
    (0, ss(42, "CRITICAL")),
    (0, ss(0, "NONE", {"outcome": "partial", "reason_code": "output_limit"})),
    (1, ss(42, "HIGH")),
    (1, ss(0, "NONE", {"outcome": "partial", "reason_code": "something_new"}))])
def test_skillspector_contradiction_is_not_run(code, out):
    assert parse_skillspector(code, out).outcome is Outcome.NOT_RUN


def ss_failed(*reason_codes):
    # What SkillSpector 2.14.0 returns (exit 2) when it cannot inspect a member,
    # e.g. an encrypted archive: execution_successful is false.
    return json.dumps(
        {
            "execution_successful": False,
            "risk_assessment": {"score": 0, "max_issue_severity": "NONE"},
            "analysis_completeness": {
                "status": "failed",
                "is_complete": False,
                "ledger_exceptions": [
                    {"outcome": "partial", "reason_code": rc} for rc in reason_codes
                ],
            },
        }
    ).encode()


def test_skillspector_failed_scan_is_errored_and_names_the_cause():
    r = parse_skillspector(2, ss_failed("archive_encrypted", "opaque_content"))
    assert (r.outcome, r.reported) == (Outcome.ERRORED, False)
    assert "archive_encrypted" in r.error


def test_skillspector_failed_scan_without_a_cause_is_not_run():
    assert parse_skillspector(2, ss_failed()).outcome is Outcome.NOT_RUN


@pytest.mark.parametrize("code", [0, 1])
def test_skillspector_failed_scan_on_the_wrong_exit_is_not_run(code):
    assert parse_skillspector(code, ss_failed("archive_encrypted")).outcome is Outcome.NOT_RUN


def test_skillspector_exit_three_is_still_unexpected():
    assert parse_skillspector(3, ss(0, "NONE")).outcome is Outcome.NOT_RUN


def test_skillspector_without_completeness_is_not_run():
    out = json.dumps({"execution_successful": True,
                      "risk_assessment": {"score": 0, "max_issue_severity": "NONE"}}).encode()
    assert parse_skillspector(0, out).outcome is Outcome.NOT_RUN


def test_cisco_unsafe_is_blocked():
    out = json.dumps({"is_safe": False, "max_severity": "CRITICAL"}).encode()
    assert parse_cisco(0, out).outcome is Outcome.BLOCKED


@pytest.mark.parametrize("failed", [
    [{"analyzer": "bytecode", "error": "ImportError"}], "bytecode", {"analyzer": "bytecode"}])
@pytest.mark.parametrize("safe,severity", [(True, "SAFE"), (False, "HIGH")])
def test_cisco_with_a_failed_analyzer_is_not_run(failed, safe, severity):
    out = json.dumps({"is_safe": safe, "max_severity": severity,
                      "analyzers_failed": failed}).encode()
    r = parse_cisco(0, out)
    assert r.outcome is Outcome.NOT_RUN
    assert "bytecode" in r.error


def test_cisco_without_failed_analyzers_passes():
    for extra in ({}, {"analyzers_failed": []}):
        out = json.dumps({"is_safe": True, "max_severity": "SAFE", **extra}).encode()
        assert parse_cisco(0, out).outcome is Outcome.PASSED


def test_skillspector_is_labelled_static_only():
    [scanner] = [s for s in SCANNERS if s.key == "skillspector"]
    assert "--no-llm" in scanner.command
    assert scanner.title == "SkillSpector (static only)"


@pytest.mark.parametrize("parse", [parse_skillspector, parse_cisco, parse_skillscan])
@pytest.mark.parametrize("code,out", [
    (0, b""), (0, b"{}"), (0, b"[]"), (0, b"Traceback"), (2, b"{}"), (137, b""),
    (0, b'{"is_safe": "yes", "max_severity": "LOW"}'),
    (0, b'{"is_safe": true, "max_severity": "SEVERE"}')])
def test_anything_unexpected_is_not_run_never_passed(parse, code, out):
    assert parse(code, out).outcome is Outcome.NOT_RUN
