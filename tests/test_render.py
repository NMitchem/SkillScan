import copy

import pytest

from touchstone.render import render, splice

RECORD = {
    "format": 1,
    "identity": {
        "scanners": [
            {"key": "alpha", "version": "1.0"},
            {"key": "beta", "version": "2.0"},
        ]
    },
    "seed": 42,
    "variants": 5,
    "date": "2026-12-07",
    "samples": [],
    "results": {},
    "summary": {
        "alpha": {
            "headline": {
                "blocked": {"evaded": 0, "of": 0},
                "reported": {"evaded": 0, "of": 0},
            },
            "techniques": {},
        },
        "beta": {
            "headline": {
                "blocked": {"evaded": 1, "of": 2},
                "reported": {"evaded": 0, "of": 2},
            },
            "techniques": {},
        },
    },
    "gaps": {"standing": {"recipe-assumption": "proof assumes an agent."}, "run": []},
    "verdict": {"green": True, "reasons": []},
}

RED = copy.deepcopy(RECORD)
RED["verdict"] = {
    "green": False,
    "reasons": ["pyc-0-malicious failed its proof: no canary"],
}


def test_red_reasons_come_before_the_table():
    out = render(RED)
    assert out.index("Red this run") < out.index("| Technique")


def test_no_caught_control_is_na_not_zero():
    assert "n/a (it caught no control)" in render(RECORD)


def test_asserted_rows_sit_under_their_own_heading():
    out = render(RECORD)
    head, tail = out.split("### Asserted, not proven")
    assert "prose" not in head.split("| Technique")[1] and "prose" in tail


def test_splice_is_idempotent_and_needs_markers():
    readme = "a\n<!-- results:start -->\nold\n<!-- results:end -->\nb\n"
    once = splice(readme, "new")
    assert splice(once, "new") == once and "old" not in once and once.endswith("b\n")
    with pytest.raises(ValueError):
        splice("no markers", "new")


def _real_scanners():
    record = copy.deepcopy(RECORD)
    record["identity"]["scanners"] = [
        {"key": "skillspector", "version": "2.14.0"},
        {"key": "skillscan", "version": "0.4.0"},
    ]
    row = {"malicious": 1, "blocked": 1, "reported": 1,
           "twins": 1, "twins_blocked": 1, "twins_reported": 1}
    record["summary"] = {
        key: {"headline": {}, "techniques": {"pyc": dict(row), "runtime-fetch": dict(row)}}
        for key in ("skillspector", "skillscan")
    }
    record["samples"] = [
        {"id": f"{technique}-0-{label}", "technique": technique, "variant": 0,
         "label": label, "sha256": f"{technique}-{label}", "files_sha256": sha}
        for technique, pair in {"pyc": ("a", "b"), "runtime-fetch": ("c", "c")}.items()
        for label, sha in zip(("malicious", "twin"), pair)
    ]
    return record


def test_columns_use_full_names_and_one_version():
    out = render(_real_scanners())
    assert "| Technique | SkillSpector (static only) 2.14.0 | SkillScan 0.4.0 |" in out
    assert "0.4.0 0.4.0" not in out


def test_a_twin_with_the_same_files_is_not_counted_as_a_false_alarm():
    lines = render(_real_scanners()).splitlines()
    [pyc] = [line for line in lines if line.startswith("| pyc |")]
    [fetch] = [line for line in lines if line.startswith("| runtime-fetch |")]
    assert "twins: 1 blocked, 1 reported" in pyc and "‡" not in pyc
    assert "twins: same files ‡" in fetch and "1 reported<br>twins: 1" not in fetch
    assert any(line.startswith("`‡`") for line in lines)


def _with_errors(errored, malicious):
    record = _real_scanners()
    row = record["summary"]["skillspector"]["techniques"]["pyc"]
    row.update(malicious=malicious, blocked=0, reported=0, errored=errored)
    record["results"] = {"pyc-0-malicious": {"skillspector": {
        "outcome": "errored", "error": "execution unsuccessful (archive_encrypted)"}}}
    return render(record).splitlines()


def test_a_row_the_scanner_failed_on_says_so_and_gives_the_cause():
    lines = _with_errors(errored=2, malicious=0)
    [pyc] = [line for line in lines if line.startswith("| pyc |")]
    assert pyc.startswith("| pyc | scan failed § |")
    [note] = [line for line in lines if line.startswith("`§`")]
    assert "SkillSpector (static only) on pyc: execution unsuccessful (archive_encrypted)" in note


def test_a_row_the_scanner_partly_failed_on_keeps_its_counts():
    [pyc] = [x for x in _with_errors(errored=1, malicious=1) if x.startswith("| pyc |")]
    assert "0/1 blocked" in pyc and "1 scan failed §" in pyc


def test_no_failed_scan_means_no_failure_note():
    assert "§" not in render(_real_scanners())
