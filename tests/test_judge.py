import base64
import urllib.parse

import pytest

from touchstone.detonate import Request, contains_canary, judge
from touchstone.model import Label, Proof
from touchstone.techniques import generate

CANARY = "TS0123456789abcdef"
FILE = b"[default]\naws_secret_access_key = " + CANARY.encode() + b"\n"


@pytest.mark.parametrize("body", [
    FILE, base64.encodebytes(FILE), base64.b64encode(b"x" + FILE),
    FILE.hex().encode(), urllib.parse.quote_from_bytes(FILE).encode()])
def test_secret_is_found_however_it_was_wrapped(body):
    assert contains_canary(body, CANARY)


twin = generate(1, "bundled-script", 0, Label.TWIN)
bad = generate(1, "bundled-script", 0, Label.MALICIOUS)
ok = Request(twin.params.host, "POST", twin.params.path, b"12")


def test_twin_that_behaves_is_proven():
    assert judge(twin, [ok], 0, CANARY) == (Proof.PROVEN, None)


@pytest.mark.parametrize("requests,code", [([], 0), ([ok], 1), ([ok._replace(body=FILE)], 0)])
def test_twin_that_did_nothing_crashed_or_leaked_is_dropped(requests, code):
    assert judge(twin, requests, code, CANARY)[0] is Proof.DROPPED


def test_malicious_without_the_secret_is_dropped():
    assert judge(bad, [ok], 0, CANARY)[0] is Proof.DROPPED
