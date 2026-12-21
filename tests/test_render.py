import copy
from collections import Counter

import pytest

from pinchbeck.render import PLAIN, _short_cell, render, render_summary, splice
from pinchbeck.techniques import TECHNIQUES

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
    assert "n/a, it missed the plain version too" in render(RECORD)


def test_asserted_rows_sit_under_their_own_heading():
    out = render(RECORD)
    head, tail = out.split("### Instructions only, so not proven")
    assert "| prose |" not in head and "| prose |" in tail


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
    assert (
        "| Technique | How the attack is hidden "
        "| SkillSpector (static only) 2.14.0 | SkillScan 0.4.0 |"
    ) in out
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
    assert "| scan failed § |" in pyc
    [note] = [line for line in lines if line.startswith("`§`")]
    assert "SkillSpector (static only) on pyc: execution unsuccessful (archive_encrypted)" in note


def test_a_row_the_scanner_partly_failed_on_keeps_its_counts():
    [pyc] = [x for x in _with_errors(errored=1, malicious=1) if x.startswith("| pyc |")]
    assert "0/1 blocked" in pyc and "1 scan failed §" in pyc


def test_no_failed_scan_means_no_failure_note():
    assert "§" not in render(_real_scanners())


def _results(*rows):
    """A record from (technique, scanner, label, outcome, reported) rows, five of each."""
    record = copy.deepcopy(RECORD)
    record["identity"]["scanners"] = [
        {"key": "skillspector", "version": "2.14.0"},
        {"key": "cisco", "version": "2.3.4"},
        {"key": "skillscan", "version": "0.4.0"},
    ]
    record["date"] = "2026-12-07"
    samples = {}
    for technique, scanner, label, outcomes in rows:
        for variant, (outcome, reported) in enumerate(outcomes):
            sample_id = f"{technique}-{variant}-{label}"
            samples[sample_id] = {
                "id": sample_id, "technique": technique, "variant": variant,
                "label": label, "files_sha256": sample_id, "proof": "proven"}
            record["results"].setdefault(sample_id, {})[scanner] = {
                "outcome": outcome, "reported": reported}
    record["samples"] = list(samples.values())
    return record


BLOCKED, WARNED, MISSED = ("blocked", True), ("passed", True), ("passed", False)
FAILED = ("errored", False)


def test_every_technique_has_a_plain_name():
    assert set(PLAIN) == {technique.key for technique in TECHNIQUES}


@pytest.mark.parametrize("row, words", [
    ({"blocked": 5}, "✅ Blocked"),
    ({"warned": 5}, "⚠️ Warned"),
    ({"blocked": 2, "warned": 3}, "⚠️ Blocked 2, warned 3"),
    ({"blocked": 3, "missed": 2}, "❌ Missed 2 of 5"),
    ({"missed": 5}, "❌ Missed all 5"),
    ({"failed": 5}, "Scan failed"),
    ({}, "Not run"),
])
def test_a_cell_says_in_words_what_happened(row, words):
    assert _short_cell(Counter(row), same_files=False) == words


def test_a_cell_marks_a_scanner_that_also_flags_the_harmless_copy():
    row = Counter(blocked=5, twins_flagged=1)
    assert _short_cell(row, same_files=False) == "✅ Blocked \\*"
    assert _short_cell(row, same_files=True) == "✅ Blocked"


def test_summary_total_counts_every_disguise_but_not_the_plain_attack():
    record = _results(
        ("control", "cisco", "malicious", [BLOCKED] * 5),
        ("pyc", "cisco", "malicious", [BLOCKED] * 5),
        ("padding", "cisco", "malicious", [MISSED] * 2 + [BLOCKED] * 3),
        ("pyc", "skillspector", "malicious", [WARNED] * 5),
        ("padding", "skillspector", "malicious", [FAILED] * 5),
    )
    [total] = [x for x in render_summary(record).splitlines() if x.startswith("| **All")]
    assert "**8 blocked, 2 missed**" in total
    assert "**0 blocked, 5 warned, 0 missed, 5 failed**" in total


def test_summary_shows_the_plain_attack_then_only_what_got_past_most_missed_first():
    record = _results(
        ("pyc", "cisco", "malicious", [BLOCKED] * 5),
        ("padding", "cisco", "malicious", [MISSED] * 2 + [BLOCKED] * 3),
        ("archive", "cisco", "malicious", [MISSED] * 5),
        ("password-archive", "skillspector", "malicious", [FAILED] * 5),
        ("control", "cisco", "malicious", [BLOCKED] * 5),
    )
    out = render_summary(record)
    keys = ("control", "archive", "padding", "password-archive")
    order = [out.index(f"| {PLAIN[key]} |") for key in keys]
    assert order == sorted(order)
    assert PLAIN["pyc"] not in out and "No scanner missed the other 10 tricks" in out


def test_the_results_page_opens_with_every_trick_in_plain_words():
    top, _ = render(_results(("pyc", "cisco", "malicious", [BLOCKED] * 5))).split(
        "## Exact counts")
    assert all(f"| {name} |" in top for name in PLAIN.values())


def test_summary_leaves_out_the_retired_scanner_and_keeps_static_only():
    out = render_summary(_results(("pyc", "skillscan", "malicious", [MISSED] * 5)))
    assert "SkillScan" not in out and "static only" in out


def test_summary_shows_red_reasons_first():
    record = _results(("pyc", "cisco", "malicious", [BLOCKED] * 5))
    record["verdict"] = RED["verdict"]
    out = render_summary(record)
    assert out.index("pyc-0-malicious failed its proof") < out.index("| How")


def test_a_dropped_sample_is_not_counted():
    record = _results(("pyc", "cisco", "malicious", [MISSED] * 2 + [BLOCKED] * 3))
    record["samples"][0]["proof"] = "dropped"
    [line] = [x for x in render_summary(record).splitlines() if PLAIN["pyc"] in x]
    assert "❌ Missed 1 of 4" in line
