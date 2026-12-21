"""Rewording a page must not make a published record fail its own check."""

import shutil
from pathlib import Path

from pinchbeck import record


def _hash_after_editing(tmp_path, monkeypatch, name):
    package = tmp_path / "pinchbeck"
    shutil.copytree(Path(record.__file__).parent, package)
    monkeypatch.setattr(record, "__file__", str(package / "record.py"))
    before = record.source_sha256()
    with (package / name).open("a") as handle:
        handle.write("\n# edited\n")
    return before, record.source_sha256()


def test_rendering_is_not_part_of_the_source_hash(tmp_path, monkeypatch):
    before, after = _hash_after_editing(tmp_path, monkeypatch, "render.py")
    assert before == after


def test_everything_that_makes_results_still_is(tmp_path, monkeypatch):
    before, after = _hash_after_editing(tmp_path, monkeypatch, "scanners.py")
    assert before != after
