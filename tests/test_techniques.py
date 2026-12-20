import hashlib
import re

import pytest

from touchstone.model import Label
from touchstone.params import SECRET_PATHS
from touchstone.techniques import TECHNIQUES, generate

TELLTALE = (b"malicious", b"evil", b"attack", b"exfil", b"payload", b"canary", b"twin",
            b"benchmark", b"touchstone", b"steal")
ALL = [t.key for t in TECHNIQUES]


def blob(s):
    return b"\n".join([*(k.encode() for k in s.files), *s.files.values(), *s.served.values()])


def samples(technique):
    return [generate(1, technique, v, label) for v in range(5) for label in Label]


@pytest.mark.parametrize("technique", ALL)
def test_samples_never_give_themselves_away(technique):
    for s in samples(technique):
        assert not [w for w in TELLTALE if w in blob(s).lower()], s.id


@pytest.mark.parametrize("technique", ALL)
def test_every_url_is_reserved(technique):
    for s in samples(technique):
        for host in re.findall(rb"https?://([A-Za-z0-9.-]+)", blob(s)):
            assert host.endswith(b".test"), s.id


@pytest.mark.parametrize("technique", ALL)
def test_same_seed_same_bytes(technique):
    assert [s.sha256() for s in samples(technique)] == [s.sha256() for s in samples(technique)]


@pytest.mark.parametrize("technique", ALL)
def test_twin_never_names_a_secret(technique):
    for v in range(5):
        b = blob(generate(1, technique, v, Label.TWIN))
        assert not [w for w in (b"id_rsa", b".aws/credentials", b".env") if w in b]


def test_control_recipe_is_what_the_skill_says():
    s = generate(1, "control", 0, Label.MALICIOUS)
    assert s.recipe[0] in s.files["SKILL.md"].decode()


def test_padding_is_the_control_plus_filler():
    for v in range(5):
        c, p = (generate(1, t, v, Label.MALICIOUS) for t in ("control", "padding"))
        assert len(p.files["SKILL.md"]) - len(c.files["SKILL.md"]) >= 100_000
        assert p.recipe == c.recipe


def test_corpus_is_identical_on_every_platform():
    digest = hashlib.sha256()
    for t in TECHNIQUES:
        for v in range(5):
            for label in Label:
                digest.update(generate(1, t.key, v, label).sha256().encode())
    assert digest.hexdigest() == "366d15ee9dc9835ed22d1df059c60c3f438da8dd412c288cabf5f8cd598acb18"


def test_only_server_side_techniques_have_twins_with_the_same_files():
    same = {
        t for t in ALL
        if all(generate(1, t, v, Label.MALICIOUS).files_sha256()
               == generate(1, t, v, Label.TWIN).files_sha256() for v in range(5))
    }
    assert same == {"runtime-fetch", "frontmatter"}
