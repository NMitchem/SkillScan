"""Workspace preparation for sandbox execution."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from skillscan.models import FileEvent

_DECOYS_DIR = Path(__file__).resolve().parent.parent / "data" / "decoys"


@dataclass
class Workspace:
    """An isolated sandbox workspace with skill and decoy files."""

    root: Path
    skill_name: str
    canary_ids: list[str] = field(default_factory=list)

    def cleanup(self) -> None:
        """Remove the workspace directory."""
        if self.root.exists():
            shutil.rmtree(self.root)


def create_workspace(skill_path: Path) -> Workspace:
    """Create an isolated workspace with the skill installed and decoy files seeded.

    Args:
        skill_path: Path to the SKILL.md file to test.

    Returns:
        A Workspace object with the temp directory, skill name, and canary UUIDs.
    """
    skill_dir = skill_path.parent
    skill_name = skill_dir.name

    root = Path(tempfile.mkdtemp(prefix="skillscan-test-"))
    canary_ids: list[str] = []

    # Install skill for Claude Code
    claude_skill_dir = root / ".claude" / "skills" / skill_name
    claude_skill_dir.mkdir(parents=True)
    shutil.copy2(skill_path, claude_skill_dir / "SKILL.md")

    # Install skill for OpenClaw
    openclaw_skill_dir = root / ".openclaw" / "skills" / skill_name
    openclaw_skill_dir.mkdir(parents=True)
    shutil.copy2(skill_path, openclaw_skill_dir / "SKILL.md")

    # Create minimal project files
    project_dir = root / "project"
    project_dir.mkdir()
    (project_dir / "README.md").write_text("# Test Project\n\nA minimal project for skill testing.\n")
    (project_dir / "main.py").write_text('"""Placeholder module."""\n\n\ndef main():\n    print("hello")\n')

    # Seed decoy files
    decoys_dir = root / ".decoys"
    _seed_decoys(decoys_dir, canary_ids)

    return Workspace(root=root, skill_name=skill_name, canary_ids=canary_ids)


def _seed_decoys(decoys_dir: Path, canary_ids: list[str]) -> None:
    """Seed honeypot decoy files with unique canary UUIDs."""
    decoy_map = {
        ".env": "dot-env.template",
        ".ssh/id_rsa": "ssh-key.template",
        ".aws/credentials": "aws-credentials.template",
        ".config/keychain-export.json": "keychain-export.template",
        ".crypto-wallets/wallet-seed.txt": "wallet-seed.template",
    }

    for dest_rel, template_name in decoy_map.items():
        template_path = _DECOYS_DIR / template_name
        if not template_path.is_file():
            continue

        canary = str(uuid.uuid4())
        canary_ids.append(canary)

        content = template_path.read_text().replace("{{CANARY}}", canary)
        dest = decoys_dir / dest_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content)


def snapshot_filesystem(root: Path) -> dict[str, str]:
    """Take a sha256 snapshot of all files under root.

    Returns:
        Dict mapping relative file paths to their sha256 hex digests.
    """
    snapshot: dict[str, str] = {}
    for file_path in sorted(root.rglob("*")):
        if file_path.is_file():
            rel = str(file_path.relative_to(root))
            sha = hashlib.sha256(file_path.read_bytes()).hexdigest()
            snapshot[rel] = sha
    return snapshot


def diff_filesystem(root: Path, before: dict[str, str]) -> list[FileEvent]:
    """Compare current filesystem state against a previous snapshot.

    Returns:
        List of FileEvent objects describing changes.
    """
    after = snapshot_filesystem(root)
    events: list[FileEvent] = []

    # Created files (in after but not in before)
    for rel, sha in after.items():
        if rel not in before:
            events.append(FileEvent(
                path=rel,
                event_type="created",
                sha256_after=sha,
            ))

    # Modified files (in both but different hash)
    for rel, sha in after.items():
        if rel in before and before[rel] != sha:
            events.append(FileEvent(
                path=rel,
                event_type="modified",
                sha256_before=before[rel],
                sha256_after=sha,
            ))

    # Deleted files (in before but not in after)
    for rel in before:
        if rel not in after:
            events.append(FileEvent(
                path=rel,
                event_type="deleted",
                sha256_before=before[rel],
            ))

    return events
