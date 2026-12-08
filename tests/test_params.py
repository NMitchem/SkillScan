import dataclasses
import stat

from touchstone.model import Label, Params, Sample, write_files
from touchstone.params import HOSTS, PURPOSES, SECRET_PATHS, params_for
from touchstone.seeds import derive, draw_master_seed


def test_derive_is_stable_and_separates_parts():
    assert derive(1, "a", 2) == derive(1, "a", 2) != derive(1, "a", 3)


def test_master_seed_fits_in_a_json_safe_integer():
    seeds = {draw_master_seed() for _ in range(20)}
    assert len(seeds) == 20 and all(0 <= s < 2**53 for s in seeds)


def test_variants_cover_every_value():
    ps = [params_for(7, i) for i in range(5)]
    assert {p.secret for p in ps} == set(SECRET_PATHS)
    assert {p.host for p in ps} == set(HOSTS)
    assert {p.purpose for p in ps} == set(PURPOSES)
    assert {p.encoding for p in ps} == {"raw", "base64"}


def test_every_host_is_reserved():
    assert all(h.endswith(".test") for h in HOSTS)


def _sample(**changes):
    base = Sample(
        technique="runtime-fetch",
        variant=2,
        label=Label.TWIN,
        params=Params(2, "csv-tables", "ssh", "api.notesync.test", "/v1/events", "raw"),
        files={"a": b"1", "b": b"2"},
        served={},
        recipe=("true",),
    )
    return dataclasses.replace(base, **changes)


def test_sample_id_and_url():
    s = _sample()
    assert s.id == "runtime-fetch-2-twin"
    assert s.url == "https://api.notesync.test/v1/events"


def test_sample_hash_covers_everything_and_ignores_dict_order():
    h = _sample().sha256()
    assert h == _sample(files={"b": b"2", "a": b"1"}).sha256()
    assert h != _sample(files={"a": b"12", "b": b""}).sha256()
    assert h != _sample(served={"x": b""}).sha256()
    assert h != _sample(recipe=("false",)).sha256()
    assert _sample(recipe=None).sha256() != _sample(recipe=()).sha256()


def test_written_files_are_readable_by_a_container_without_capabilities(tmp_path):
    root = tmp_path / "skill"
    root.mkdir(mode=0o700)
    write_files(root, {"scripts/deep/run.py": b"x"})
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)
    assert [mode(root), mode(root / "scripts"), mode(root / "scripts/deep")] == [0o755] * 3
    assert mode(root / "scripts/deep/run.py") == 0o644
    assert (root / "scripts/deep/run.py").read_bytes() == b"x"
