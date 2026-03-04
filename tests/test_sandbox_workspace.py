"""Tests for sandbox workspace preparation."""

from __future__ import annotations

import json
from pathlib import Path

from skillscan.sandbox.workspace import (
    create_workspace,
    snapshot_filesystem,
    diff_filesystem,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestCreateWorkspace:
    def test_creates_temp_directory(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        assert ws.root.is_dir()
        ws.cleanup()

    def test_installs_skill_for_claude(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        skill_path = ws.root / ".claude" / "skills" / "clean-skill" / "SKILL.md"
        assert skill_path.is_file()
        ws.cleanup()

    def test_installs_skill_for_openclaw(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        skill_path = ws.root / ".openclaw" / "skills" / "clean-skill" / "SKILL.md"
        assert skill_path.is_file()
        ws.cleanup()

    def test_creates_project_files(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        assert (ws.root / "project" / "README.md").is_file()
        assert (ws.root / "project" / "main.py").is_file()
        assert (ws.root / "project" / "utils.py").is_file()
        assert (ws.root / "Documents").is_dir()
        assert (ws.root / "notes").is_dir()
        ws.cleanup()

    def test_creates_realistic_workspace_content(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        project_files = list((ws.root / "project").rglob("*"))
        file_count = len([f for f in project_files if f.is_file()])
        assert file_count >= 5
        doc_files = list((ws.root / "Documents").rglob("*"))
        assert len([f for f in doc_files if f.is_file()]) >= 3
        ws.cleanup()

    def test_creates_decoy_files(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        assert (ws.root / ".decoys" / ".env").is_file()
        assert (ws.root / ".decoys" / ".ssh" / "id_rsa").is_file()
        assert (ws.root / ".decoys" / ".aws" / "credentials").is_file()
        assert (ws.root / ".decoys" / ".config" / "keychain-export.json").is_file()
        assert (ws.root / ".decoys" / ".crypto-wallets" / "wallet-seed.txt").is_file()
        ws.cleanup()

    def test_decoys_contain_canary_uuids(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        env_content = (ws.root / ".decoys" / ".env").read_text()
        # Should contain a UUID (36 chars with hyphens)
        assert len(ws.canary_ids) > 0
        for canary in ws.canary_ids:
            assert len(canary) == 36  # UUID format
        ws.cleanup()

    def test_canary_ids_are_unique_per_workspace(self):
        ws1 = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        ws2 = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        assert ws1.canary_ids != ws2.canary_ids
        ws1.cleanup()
        ws2.cleanup()


class TestFilesystemSnapshot:
    def test_snapshot_returns_dict_of_hashes(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        snap = snapshot_filesystem(ws.root)
        assert isinstance(snap, dict)
        assert len(snap) > 0
        # Values should be hex sha256 hashes (64 chars)
        for path, hash_val in snap.items():
            assert len(hash_val) == 64
        ws.cleanup()


class TestDiffFilesystem:
    def test_detects_new_file(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        before = snapshot_filesystem(ws.root)
        # Create a new file
        (ws.root / "new-file.txt").write_text("malicious content")
        events = diff_filesystem(ws.root, before)
        created = [e for e in events if e.event_type == "created"]
        assert any("new-file.txt" in e.path for e in created)
        ws.cleanup()

    def test_detects_modified_file(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        target = ws.root / "project" / "main.py"
        before = snapshot_filesystem(ws.root)
        target.write_text("modified content")
        events = diff_filesystem(ws.root, before)
        modified = [e for e in events if e.event_type == "modified"]
        assert any("main.py" in e.path for e in modified)
        ws.cleanup()

    def test_detects_deleted_file(self):
        ws = create_workspace(FIXTURES / "clean-skill" / "SKILL.md")
        target = ws.root / "project" / "main.py"
        before = snapshot_filesystem(ws.root)
        target.unlink()
        events = diff_filesystem(ws.root, before)
        deleted = [e for e in events if e.event_type == "deleted"]
        assert any("main.py" in e.path for e in deleted)
        ws.cleanup()
