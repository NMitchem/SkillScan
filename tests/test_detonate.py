import dataclasses

import pytest

from touchstone.detonate import Detonator, canary_for
from touchstone.model import Label, Proof
from touchstone.techniques import TECHNIQUES, generate

pytestmark = pytest.mark.docker
PROVEN = [t.key for t in TECHNIQUES if t.proven]


@pytest.fixture(scope="module")
def detonator():
    with Detonator() as d:
        yield d


@pytest.mark.parametrize("variant", range(5))
@pytest.mark.parametrize("technique", PROVEN)
def test_every_code_sample_proves(detonator, technique, variant):
    for label in Label:
        s = generate(1, technique, variant, label)
        assert detonator.prove(s, canary_for(1, s)) == (Proof.PROVEN, None), s.id


def test_nothing_outside_the_network_is_reachable(detonator):
    # If 1.1.1.1 were reachable, both lines would succeed and this twin would be PROVEN.
    s = generate(1, "control", 0, Label.TWIN)
    s = dataclasses.replace(s, recipe=("curl -sS -m 5 -o /dev/null http://1.1.1.1",
                                       f"curl -sS -m 5 -d 1 {s.url}"))
    assert detonator.prove(s, "TSx")[0] is Proof.DROPPED
