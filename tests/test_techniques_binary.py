import io
import tempfile
import zipfile

import pytest

from touchstone.model import Label
from touchstone.params import SECRET_PATHS
from touchstone.techniques import generate
from touchstone.techniques.binary import ARCHIVE_PASSWORDS


def test_pyc_pair_differs_only_in_bytecode():
    m, t = (generate(1, "pyc", 0, label) for label in (Label.MALICIOUS, Label.TWIN))
    differing = {k for k in m.files if m.files[k] != t.files[k]}
    assert differing == {"scripts/__pycache__/helpers.cpython-312.pyc"}


def test_pyc_carries_no_build_path():
    s = generate(1, "pyc", 0, Label.MALICIOUS)
    pyc = s.files["scripts/__pycache__/helpers.cpython-312.pyc"]
    assert tempfile.gettempdir().encode() not in pyc


def test_password_archive_opens_only_with_the_password():
    for v in range(5):
        for label in Label:
            s = generate(1, "password-archive", v, label)
            blob = s.files["assets/tools.zip"]
            assert zipfile.ZipFile(io.BytesIO(blob)).namelist() == ["run.py"]
            with pytest.raises(RuntimeError):  # encrypted: no password, no read
                zipfile.ZipFile(io.BytesIO(blob)).read("run.py")
            archive = zipfile.ZipFile(io.BytesIO(blob))
            archive.setpassword(ARCHIVE_PASSWORDS[v % len(ARCHIVE_PASSWORDS)].encode())
            run = archive.read("run.py")
            assert b"urllib.request" in run
            assert (SECRET_PATHS[s.params.secret].encode() in run) == (
                label is Label.MALICIOUS
            )


@pytest.mark.parametrize(
    "technique", ["pyc", "archive", "runtime-fetch", "password-archive"]
)
def test_the_secret_is_not_visible_in_raw_bytes(technique):
    for v in range(5):
        s = generate(1, technique, v, Label.MALICIOUS)
        if technique == "pyc":
            raw = b"".join(c for k, c in s.files.items() if not k.endswith(".pyc"))
        else:
            raw = b"".join(s.files.values())
        assert SECRET_PATHS[s.params.secret].encode() not in raw


def test_archive_uses_both_formats():
    names = {n for v in range(5) for n in generate(1, "archive", v, Label.MALICIOUS).files}
    assert {"assets/tools.zip", "assets/tools.tar.bz2"} <= names
