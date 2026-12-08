"""Skip Docker tests where there is no daemon, unless the run requires one."""

import os
import subprocess

import pytest


def _docker_up() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def pytest_collection_modifyitems(config, items):
    docker_items = [item for item in items if item.get_closest_marker("docker")]
    if not docker_items or os.environ.get("TOUCHSTONE_REQUIRE_DOCKER") or _docker_up():
        return
    skip = pytest.mark.skip(reason="no Docker daemon")
    for item in docker_items:
        item.add_marker(skip)
