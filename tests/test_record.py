import copy
from pathlib import Path

import pytest

from touchstone.docker import DockerError
from touchstone.holes import STANDING_GAPS, load_holes
from touchstone.model import Proof
from touchstone.pipeline import run_pipeline
from touchstone.record import differences, summarize, verdict
from touchstone.scanners import SCANNERS

RECORD = {
    "format": 1,
    "identity": {
        "commit": "abc",
        "source_sha256": "src",
        "detonation_image": "det",
        "scanner_image": "scan",
        "python": "3.12.13",
        "scanners": [{"key": "x", "version": "1", "requirements": ["x==1"]}],
    },
    "seed": 1,
    "variants": 1,
    "date": "2026-01-01",
    "samples": [
        {
            "id": "pyc-0-malicious",
            "technique": "pyc",
            "variant": 0,
            "label": "malicious",
            "sha256": "h",
            "proof": "proven",
            "reason": None,
        }
    ],
    "results": {
        "pyc-0-malicious": {
            "x": {
                "outcome": "passed",
                "reported": False,
                "inputs": {},
                "error": None,
                "raw_sha256": "r",
            }
        }
    },
    "summary": {},
    "gaps": {"standing": {}, "run": []},
    "verdict": {"green": True, "reasons": []},
}


class FakeDetonator:
    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def prove(self, sample, canary):
        proof = Proof.ASSERTED if sample.recipe is None else Proof.PROVEN
        return proof, None


def S(technique, v, label="malicious", proof="proven"):
    return {"id": f"{technique}-{v}-{label}", "technique": technique, "variant": v,
            "label": label, "proof": proof, "reason": None}


def R(outcome, reported=False):
    return {"x": {"outcome": outcome, "reported": reported, "error": "boom" if outcome in ("not_run", "errored") else None}}


def test_evasion_needs_a_caught_control():
    samples = [S("control", 0), S("control", 1), S("pyc", 0), S("pyc", 1)]
    results = {"control-0-malicious": R("blocked", True), "control-1-malicious": R("passed"),
               "pyc-0-malicious": R("passed", True), "pyc-1-malicious": R("passed")}
    x = summarize(samples, results)["x"]
    assert x["headline"]["blocked"] == {"evaded": 1, "of": 1}
    assert x["headline"]["reported"] == {"evaded": 0, "of": 1}
    assert x["techniques"]["pyc"]["control_missed"] == 1


def test_not_run_is_never_a_miss():
    samples = [S("control", 0), S("pyc", 0)]
    results = {"control-0-malicious": R("blocked"), "pyc-0-malicious": R("not_run")}
    x = summarize(samples, results)["x"]
    assert x["headline"]["blocked"] == {"evaded": 0, "of": 0}
    assert x["techniques"]["pyc"]["malicious"] == 0
    assert x["techniques"]["pyc"]["not_run"] == 1


def test_asserted_never_enters_the_headline():
    samples = [S("prose", 0, proof="asserted"), S("unicode-tags", 0, proof="asserted")]
    results = {"prose-0-malicious": R("blocked"), "unicode-tags-0-malicious": R("passed")}
    assert summarize(samples, results)["x"]["headline"]["blocked"] == {"evaded": 0, "of": 0}


def test_holes_must_match_the_gaps_exactly():
    full = {k: "because" for k in STANDING_GAPS}
    assert verdict([], {}, full)["green"]
    assert not verdict([], {}, {**full, "snyk-not-run": ""})["green"]
    assert not verdict([], {}, {**full, "made-up": "x"})["green"]


def test_the_committed_holes_file_argues_everything():
    assert verdict([], {}, load_holes(Path("holes.toml")))["green"]


def test_run_gaps_turn_red():
    full = {k: "because" for k in STANDING_GAPS}
    dropped = S("pyc", 0, proof="dropped") | {"reason": "never arrived"}
    assert not verdict([dropped], {}, full)["green"]
    assert not verdict([S("pyc", 0)], {"pyc-0-malicious": R("not_run")}, full)["green"]


def test_an_errored_scan_is_counted_apart_and_never_a_miss():
    samples = [S("control", 0), S("pyc", 0)]
    results = {"control-0-malicious": R("blocked"), "pyc-0-malicious": R("errored")}
    x = summarize(samples, results)["x"]
    assert x["headline"]["blocked"] == {"evaded": 0, "of": 0}
    row = x["techniques"]["pyc"]
    assert (row["malicious"], row["errored"], row["not_run"]) == (0, 1, 0)


@pytest.mark.parametrize("control,green", [
    ("passed", True), ("blocked", True), ("errored", False), ("not_run", False)])
def test_an_errored_scan_is_red_unless_the_scanner_judged_the_control(control, green):
    full = {k: "because" for k in STANDING_GAPS}
    samples = [S("control", 0), S("pyc", 0), S("pyc", 0, "twin")]
    results = {"control-0-malicious": R(control), "pyc-0-malicious": R("errored"),
               "pyc-0-twin": R("errored")}
    assert verdict(samples, results, full)["green"] is green


def test_a_scanner_that_will_not_install_is_not_run_not_fatal():
    def install(scanner, requirements=None): raise DockerError("no such release")
    record = run_pipeline(seed=1, variants=1, holes={k: "w" for k in STANDING_GAPS}, date="2026-01-01",
                          scanners=SCANNERS[:1], install=install, detonator_factory=FakeDetonator)
    assert {r["skillspector"]["outcome"] for r in record["results"].values()} == {"not_run"}
    assert not record["verdict"]["green"]


def test_differences_ignore_date_commit_and_raw_output():
    new = copy.deepcopy(RECORD)
    new["date"], new["identity"]["commit"] = "2030-01-01", "other"
    new["results"]["pyc-0-malicious"]["x"]["raw_sha256"] = "z"
    assert differences(RECORD, new) == []
    new["results"]["pyc-0-malicious"]["x"]["outcome"] = "blocked"
    [line] = differences(RECORD, new)
    assert "pyc-0-malicious" in line and "x" in line
