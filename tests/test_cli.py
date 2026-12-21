import pytest

from pinchbeck import cli
from pinchbeck.cli import main


def test_run_refuses_a_chosen_seed():
    with pytest.raises(SystemExit) as e:
        main(["run", "--seed", "1"])
    assert e.value.code == 2


def test_docker_down_keeps_the_old_record(tmp_path, monkeypatch):
    out = tmp_path / "record.json"; out.write_text("old")
    monkeypatch.setattr(cli.docker, "available", lambda: False)
    assert main(["run", "--out", str(out)]) == 2 and out.read_text() == "old"


def test_bad_holes_file_keeps_the_old_record(tmp_path, monkeypatch):
    out = tmp_path / "record.json"; out.write_text("old")
    (tmp_path / "holes.toml").write_text("[[hole]\n")
    monkeypatch.chdir(tmp_path); monkeypatch.setattr(cli.docker, "available", lambda: True)
    assert main(["run", "--out", str(out)]) == 2 and out.read_text() == "old"


@pytest.mark.parametrize("green,code", [(True, 0), (False, 1)])
def test_exit_code_follows_the_verdict(tmp_path, monkeypatch, green, code):
    monkeypatch.setattr(cli.docker, "available", lambda: True)
    monkeypatch.setattr(cli, "load_holes", lambda p: {})
    monkeypatch.setattr(cli, "run_pipeline", lambda **kw: {"verdict": {"green": green, "reasons": []}})
    out = tmp_path / "r.json"
    assert main(["run", "--out", str(out)]) == code and out.exists()


def test_replay_writes_a_sample_and_no_record(tmp_path, capsys):
    rec = tmp_path / "r.json"; rec.write_text('{"format": 1, "seed": 1}')
    assert main(["replay", str(rec), "pyc-0-malicious"]) == 0
    assert "do not run them" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == [rec]


def test_render_writes_the_readme_and_the_results_page(tmp_path):
    pages = {name: tmp_path / name for name in ("README.md", "RESULTS.md")}
    for page in pages.values():
        page.write_text("top\n<!-- results:start -->\n<!-- results:end -->\nend\n")
    code = main([
        "render", "--record", "record.json",
        "--readme", str(pages["README.md"]), "--results", str(pages["RESULTS.md"]),
    ])
    assert code == 0
    assert "How the attack is hidden" in pages["README.md"].read_text()
    assert "### Known gaps" in pages["RESULTS.md"].read_text()
    assert "### Known gaps" not in pages["README.md"].read_text()
