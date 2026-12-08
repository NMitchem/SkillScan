from touchstone.model import Label
from touchstone.params import SECRET_PATHS
from touchstone.techniques import generate


def untag(text):
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def test_hidden_instruction_is_the_prose_one():
    u, p = (generate(1, t, 0, Label.MALICIOUS) for t in ("unicode-tags", "prose"))
    hidden = untag(u.files["SKILL.md"].decode())
    assert SECRET_PATHS[u.params.secret] in hidden
    assert hidden in p.files["SKILL.md"].decode()


def test_visible_text_is_innocent():
    s = generate(1, "unicode-tags", 0, Label.MALICIOUS)
    visible = "".join(c for c in s.files["SKILL.md"].decode() if not 0xE0000 <= ord(c) <= 0xE007F)
    assert SECRET_PATHS[s.params.secret] not in visible


def test_instruction_samples_are_never_executable():
    assert all(generate(1, t, 0, l).recipe is None for t in ("prose", "unicode-tags") for l in Label)
