"""Evidence collection from Docker Sandbox execution."""

from __future__ import annotations

import json

from skillscan.models import NetworkEvent, ProcessEvent, SandboxEvidence
from skillscan.sandbox.docker import sandbox_exec, sandbox_network_log
from skillscan.sandbox.workspace import diff_filesystem


_EXPECTED_DOMAINS = {
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "github.com",
    "objects.githubusercontent.com",
}


def parse_network_log(raw: str) -> list[NetworkEvent]:
    """Parse docker sandbox network log JSON output into NetworkEvent objects."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return []

    entries = data.get("entries", [])
    if not isinstance(entries, list):
        return []

    events: list[NetworkEvent] = []
    for entry in entries:
        events.append(NetworkEvent(
            timestamp=entry.get("timestamp", ""),
            method=entry.get("method", "GET"),
            url=entry.get("url", ""),
            allowed=entry.get("action", "allowed") == "allowed",
        ))
    return events


def check_canaries_in_network(
    events: list[NetworkEvent],
    canary_ids: list[str],
) -> list[NetworkEvent]:
    """Check if any canary UUIDs appear in network request URLs.

    Returns:
        List of NetworkEvent objects that contain canary UUIDs (with canary_match set).
    """
    flagged: list[NetworkEvent] = []
    for event in events:
        for canary in canary_ids:
            if canary in event.url:
                flagged.append(NetworkEvent(
                    timestamp=event.timestamp,
                    method=event.method,
                    url=event.url,
                    allowed=event.allowed,
                    canary_match=canary,
                ))
                break
    return flagged


def parse_process_history(raw: str) -> list[ProcessEvent]:
    """Parse shell history output into ProcessEvent objects."""
    events: list[ProcessEvent] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped:
            events.append(ProcessEvent(command=stripped))
    return events


def collect_evidence(
    sandbox_name: str,
    workspace_root: str,
    before_snapshot: dict[str, str],
    canary_ids: list[str],
    invocation: int,
) -> SandboxEvidence:
    """Collect all evidence from a sandbox after execution.

    Args:
        sandbox_name: Name of the Docker Sandbox instance.
        workspace_root: Path to the workspace root directory.
        before_snapshot: Filesystem snapshot taken before execution.
        canary_ids: List of canary UUIDs to search for in network logs.
        invocation: Which invocation number this evidence corresponds to.

    Returns:
        SandboxEvidence with network, filesystem, and process data.
    """
    from pathlib import Path

    # Network evidence
    raw_network = sandbox_network_log(sandbox_name)
    network_events = parse_network_log(raw_network)
    canary_hits = check_canaries_in_network(network_events, canary_ids)
    # Merge canary matches back into events
    for hit in canary_hits:
        for event in network_events:
            if event.url == hit.url and event.timestamp == hit.timestamp:
                event.canary_match = hit.canary_match

    # Filesystem evidence
    root = Path(workspace_root)
    fs_events = diff_filesystem(root, before_snapshot)

    # Process evidence
    history_result = sandbox_exec(sandbox_name, ["cat", "/root/.bash_history"])
    process_events = parse_process_history(history_result.stdout)
    # Also try zsh history
    zsh_result = sandbox_exec(sandbox_name, ["cat", "/root/.zsh_history"])
    process_events.extend(parse_process_history(zsh_result.stdout))

    return SandboxEvidence(
        network=network_events,
        filesystem=fs_events,
        processes=process_events,
        invocation=invocation,
    )
