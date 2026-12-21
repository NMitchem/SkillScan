"""A thin wrapper so every Docker failure has one shape."""

from __future__ import annotations

import subprocess


class DockerError(RuntimeError):
    pass


def docker(
    *args: str, timeout: float = 120, check: bool = True
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["docker", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DockerError(str(error)) from error
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise DockerError(detail or f"docker exited {result.returncode}")
    return result


def available() -> bool:
    try:
        return docker("info", timeout=20, check=False).returncode == 0
    except DockerError:
        return False
