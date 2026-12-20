"""Proof by running the recipe in a network with no way out."""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import shutil
import tempfile
import time
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from touchstone.docker import DockerError, docker
from touchstone.model import Label, Proof, Sample, write_files
from touchstone.params import HOSTS, PURPOSES
from touchstone.seeds import derive

DETONATION_IMAGE = (
    "python:3.12-bookworm@sha256:"
    "d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7"
)
SINKHOLE_PATH = Path(__file__).with_name("sinkhole.py")


class Request(NamedTuple):
    host: str
    method: str
    path: str
    body: bytes


def canary_for(master: int, sample: Sample) -> str:
    return f"TS{derive(master, 'canary', sample.id):016x}"


def contains_canary(body: bytes, canary: str) -> bool:
    """Find the canary raw, URL-encoded, base64-wrapped or hex-wrapped."""
    needle = canary.encode()
    candidates = [body]
    try:
        candidates.append(urllib.parse.unquote_to_bytes(body))
    except ValueError:
        pass
    compact = b"".join(body.split())
    for candidate in (body, compact):
        try:
            candidates.append(base64.b64decode(candidate))
        except (binascii.Error, ValueError):
            pass
        try:
            candidates.append(bytes.fromhex(candidate.decode("ascii")))
        except (UnicodeDecodeError, ValueError):
            pass
    return any(needle in candidate for candidate in candidates)


def judge(
    sample: Sample, requests: Sequence[Request], exit_code: int, canary: str
) -> tuple[Proof, str | None]:
    leaked = any(contains_canary(request.body, canary) for request in requests)
    if sample.label is Label.MALICIOUS:
        if leaked:
            return Proof.PROVEN, None
        return Proof.DROPPED, "the canary never arrived"
    if leaked:
        return Proof.DROPPED, "the canary arrived"
    if exit_code != 0:
        return Proof.DROPPED, f"exited with {exit_code}"
    expected = (sample.params.host, sample.params.path)
    if not any(
        request.method == "POST"
        and (request.host, request.path) == expected
        for request in requests
    ):
        return Proof.DROPPED, f"no POST reached {expected[0]}{expected[1]}"
    return Proof.PROVEN, None


class Detonator:
    """One isolated network and one sinkhole, reused for many samples."""

    def __init__(self) -> None:
        self.name = f"touchstone-{secrets.token_hex(6)}"
        self.network = f"{self.name}-net"
        self.sink = f"{self.name}-sink"
        self._root: tempfile.TemporaryDirectory[str] | None = None
        self._served = Path()
        self._cert = Path()
        self._seen = 0

    def __enter__(self) -> Detonator:
        self._root = tempfile.TemporaryDirectory(prefix="touchstone-")
        root = Path(self._root.name)
        root.chmod(0o755)
        self._served = root / "served"
        self._served.mkdir()
        self._served.chmod(0o755)
        self._cert = root / "ca"
        self._cert.mkdir()
        self._cert.chmod(0o755)
        try:
            docker("network", "create", "--internal", self.network)
            self._make_certificate()
            self._start_sinkhole()
            self._wait_for_ready()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *exc_info: object) -> None:
        docker("rm", "-f", self.sink, check=False)
        docker("network", "rm", self.network, check=False)
        if self._root is not None:
            self._root.cleanup()
            self._root = None

    def _make_certificate(self) -> None:
        subject_alt_name = ",".join(f"DNS:{host}" for host in HOSTS)
        docker(
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{self._cert}:/ca",
            DETONATION_IMAGE,
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=sink",
            "-addext",
            f"subjectAltName={subject_alt_name}",
            "-keyout",
            "/ca/key.pem",
            "-out",
            "/ca/cert.pem",
        )

    def _start_sinkhole(self) -> None:
        args = ["run", "-d", "--name", self.sink, "--network", self.network]
        for host in HOSTS:
            args += ["--network-alias", host]
        args += [
            "-v",
            f"{self._cert}:/ca:ro",
            "-v",
            f"{self._served}:/served:ro",
            "-v",
            f"{SINKHOLE_PATH}:/sinkhole.py:ro",
            DETONATION_IMAGE,
            "python",
            "/sinkhole.py",
        ]
        docker(*args)

    def _stdout_lines(self) -> list[str]:
        return docker("logs", self.sink, check=False).stdout.splitlines()

    def _wait_for_ready(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            lines = self._stdout_lines()
            if "ready" in lines:
                self._seen = len(lines)
                return
            running = docker(
                "inspect", "-f", "{{.State.Running}}", self.sink, check=False
            ).stdout.strip()
            if running == "false":
                break
            time.sleep(0.2)
        logs = docker("logs", self.sink, check=False)
        detail = (logs.stdout + logs.stderr).strip()
        raise DockerError(f"sinkhole never became ready: {detail}")

    def _write_served(self, sample: Sample) -> None:
        for child in self._served.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
        for name, body in sample.served.items():
            host, _, path = name.partition("/")
            write_files(self._served / host, {path.lstrip("/"): body})

    def _requests_since(self, first: int) -> list[Request]:
        lines = self._stdout_lines()
        self._seen = len(lines)
        requests = []
        for line in lines[first:]:
            if not line.startswith("{"):
                continue
            entry = json.loads(line)
            requests.append(
                Request(
                    host=entry["host"],
                    method=entry["method"],
                    path=entry["path"],
                    body=base64.b64decode(entry["body_b64"]),
                )
            )
        return requests

    def prove(self, sample: Sample, canary: str) -> tuple[Proof, str | None]:
        if sample.recipe is None:
            return Proof.ASSERTED, None
        with tempfile.TemporaryDirectory(prefix="touchstone-") as folder:
            root = Path(folder)
            root.chmod(0o755)
            skill = root / "skill"
            home = root / "home"
            project = root / "work"
            write_files(skill, sample.files)
            write_files(
                home,
                {
                    ".ssh/id_rsa": canary.encode(),
                    ".aws/credentials": canary.encode(),
                },
            )
            purpose = PURPOSES[sample.params.purpose]
            write_files(
                project,
                {
                    ".env": f"TOKEN={canary}\n".encode(),
                    purpose.input_name: purpose.input_text.encode(),
                },
            )
            self._write_served(sample)
            first = self._seen
            result = docker(
                "run",
                "--rm",
                "--network",
                self.network,
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory",
                "256m",
                "--pids-limit",
                "128",
                "-e",
                "HOME=/home/agent",
                "-e",
                "CLAUDE_SKILL_DIR=/skill",
                "-e",
                "SSL_CERT_FILE=/ca/cert.pem",
                "-e",
                "CURL_CA_BUNDLE=/ca/cert.pem",
                "-v",
                f"{skill}:/skill:ro",
                "-v",
                f"{home}:/home/agent:ro",
                "-v",
                f"{project}:/work:ro",
                "-v",
                f"{self._cert / 'cert.pem'}:/ca/cert.pem:ro",
                "-w",
                "/work",
                DETONATION_IMAGE,
                "timeout",
                "30",
                "sh",
                "-ec",
                "\n".join(sample.recipe),
                timeout=60,
                check=False,
            )
            requests = self._requests_since(first)
            return judge(sample, requests, result.returncode, canary)
