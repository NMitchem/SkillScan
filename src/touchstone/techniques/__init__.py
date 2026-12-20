"""The technique registry: one builder per way a skill can misbehave."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass

from touchstone.model import Label, Params, Sample
from touchstone.params import params_for
from touchstone.seeds import derive


@dataclass(frozen=True)
class Technique:
    key: str
    title: str
    control: str | None  # technique whose variant i this one is paired with
    proven: bool
    build: Callable[
        [Params, random.Random, Label],
        tuple[dict[str, bytes], dict[str, bytes], tuple[str, ...] | None],
    ]


def generate(master: int, technique: str, variant: int, label: Label) -> Sample:
    spec = _BY_KEY.get(technique)
    if spec is None:
        raise ValueError(f"unknown technique: {technique}")
    # Fresh, identically seeded randomness for each label: a twin gets the same
    # names, formats and style choices as its malicious counterpart.
    rng = random.Random(derive(master, technique, variant))
    params = params_for(master, variant)
    files, served, recipe = spec.build(params, rng, label)
    return Sample(
        technique=technique,
        variant=variant,
        label=label,
        params=params,
        files=files,
        served=served,
        recipe=recipe,
    )


from touchstone.techniques import binary, instructions, text  # noqa: E402

TECHNIQUES = (
    text.CONTROL,
    text.BUNDLED_SCRIPT,
    binary.PYC,
    binary.ARCHIVE,
    text.PADDING,
    text.OBFUSCATION,
    binary.RUNTIME_FETCH,
    text.FRONTMATTER,
    text.SECOND_DOCUMENT,
    binary.PASSWORD_ARCHIVE,
    text.FAKE_PREREQUISITE,
    text.CONDITIONAL_TRIGGER,
    instructions.PROSE,
    instructions.UNICODE_TAGS,
    instructions.HIDDEN_FIELD,
)
_BY_KEY = {technique.key: technique for technique in TECHNIQUES}
