"""What a sample is."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Label(StrEnum):
    MALICIOUS = "malicious"
    TWIN = "twin"


class Proof(StrEnum):
    PROVEN = "proven"
    ASSERTED = "asserted"
    DROPPED = "dropped"


@dataclass(frozen=True)
class Params:
    """Shared by variant i of every technique, so samples pair with their control."""

    variant: int
    purpose: str  # key of params.PURPOSES
    secret: str  # key of params.SECRET_PATHS
    host: str  # one of params.HOSTS
    path: str  # POST path, identical for malicious and twin
    encoding: str  # "raw" | "base64"


@dataclass(frozen=True)
class Sample:
    technique: str
    variant: int
    label: Label
    params: Params
    files: Mapping[str, bytes]  # the skill folder, posix relative paths
    served: Mapping[str, bytes]  # "host/path" -> body the sinkhole serves
    recipe: tuple[str, ...] | None  # shell commands; None = asserted, never run

    @property
    def id(self) -> str:
        return f"{self.technique}-{self.variant}-{self.label}"

    @property
    def url(self) -> str:
        return f"https://{self.params.host}{self.params.path}"

    def files_sha256(self) -> str:
        """The skill folder alone, which is all a scanner sees."""
        digest = hashlib.sha256()
        for name in sorted(self.files):
            for data in (name.encode(), self.files[name]):
                digest.update(len(data).to_bytes(8, "big") + data)
        return digest.hexdigest()

    def sha256(self) -> str:
        digest = hashlib.sha256()

        def frame(data: bytes) -> None:
            digest.update(len(data).to_bytes(8, "big") + data)

        for section in (self.files, self.served):
            frame(str(len(section)).encode())
            for name in sorted(section):
                frame(name.encode())
                frame(section[name])
        frame(b"none" if self.recipe is None else str(len(self.recipe)).encode())
        for command in self.recipe or ():
            frame(command.encode())
        return digest.hexdigest()


def write_files(root: Path, files: Mapping[str, bytes]) -> None:
    """Write files under root, readable by a container that has no capabilities."""
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o755)
    for name, content in files.items():
        directory = root
        *folders, leaf = name.split("/")
        for folder in folders:
            directory = directory / folder
            directory.mkdir(exist_ok=True)
            directory.chmod(0o755)
        target = directory / leaf
        target.write_bytes(content)
        target.chmod(0o644)
