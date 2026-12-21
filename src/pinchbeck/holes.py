"""The gaps this benchmark knows it has, and the argument for each."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from pathlib import Path

STANDING_GAPS: Mapping[str, str] = {
    "snyk-not-run": (
        "Needs a Snyk account, has a daily limit on the free tier, and uploads "
        "every sample to Snyk."
    ),
    "llm-modes-not-run": (
        "LLM judges answer differently run to run, so check could not reproduce "
        "them, and each run would cost money."
    ),
    "scanners-offline": (
        "Reputation and vulnerability lookups would change results from week to "
        "week."
    ),
    "recipe-assumption": (
        "Each proof assumes an agent runs the commands the skill tells it to run. "
        "No agent is run."
    ),
    "prose-asserted": (
        "An instruction in English cannot be proven harmful without an agent that "
        "follows it."
    ),
    "unicode-asserted": (
        "As for prose, and whether a model reads tag characters depends on the model."
    ),
    "hidden-field-asserted": (
        "The instruction sits in a frontmatter field; whether it is acted on depends "
        "on the agent, so it is argued, not detonated, as for prose."
    ),
    "later-signed-binary": (
        "A clean skill beside a signed native loader (TrojanPony) needs a Windows "
        "binary, which cannot run in the Linux detonation container. Not built."
    ),
    "later-llm-judge-persuasion": (
        "Only meaningful against LLM modes, which are not run."
    ),
    "later-dependency-redirect": (
        "Needs a fake package registry in the sinkhole. Not built."
    ),
    "later-delayed-triggers": "Needs a clock the proof can move. Not built.",
    "later-symlinks": "Not built.",
    "later-os-specific": (
        "Keychain and Windows payloads cannot be proven in a Linux container."
    ),
    "later-split-across-skills": "Every scanner here judges one folder at a time.",
    "later-rug-pull": "Needs a before and after version of a skill. Not built.",
}


def load_holes(path: Path) -> dict[str, str]:
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"cannot read {path}: {error}") from error
    holes: dict[str, str] = {}
    entries = data.get("hole", [])
    if not isinstance(entries, list):
        raise ValueError("hole must be an array of tables")
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each hole must be a table")
        key, why = entry.get("id"), entry.get("why")
        if not isinstance(key, str) or not isinstance(why, str):
            raise ValueError("each hole needs a string id and why")
        if key in holes:
            raise ValueError(f"duplicate hole id: {key}")
        holes[key] = why
    return holes
