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
