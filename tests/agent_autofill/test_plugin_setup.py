# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Tests for the bundled skills, Antigravity plugin, and DeepSeek Harness setup command."""

from __future__ import annotations

import json
from pathlib import Path

from agent_autofill import cli
from agent_autofill.plugin_setup import SKILL_NAMES


def test_plugin_setup_antigravity_and_dsh_idempotent(tmp_path: Path, capsys) -> None:
    rc = cli.main(["plugin-setup", "--antigravity", "--dsh", "--home", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "agent-autofill-plugin-setup mode=applied" in out

    plugin_dir = tmp_path / ".gemini" / "config" / "plugins" / "agent-autofill"
    assert (plugin_dir / "plugin.json").is_file()
    assert (plugin_dir / "rules" / "AGENTS.md").is_file()
    assert (plugin_dir / "assets" / "logo.svg").is_file()
    mcp_cfg = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
    assert mcp_cfg["mcpServers"]["agent-autofill"]["command"] == "uvx"
    for name in SKILL_NAMES:
        assert (plugin_dir / "skills" / name / "SKILL.md").is_file()
        assert (tmp_path / ".agents" / "skills" / name / "SKILL.md").is_file()

    dsh_patch = tmp_path / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
    first_patch = dsh_patch.read_text(encoding="utf-8")
    assert "mcp-agent-autofill" in first_patch
    assert 'serverName: "agent-autofill"' in first_patch

    # Second run is strictly idempotent on cordis.patch.yml
    assert cli.main(["plugin-setup", "--dsh", "--home", str(tmp_path)]) == 0
    assert dsh_patch.read_text(encoding="utf-8") == first_patch


def test_plugin_setup_dry_run_and_use_installed_bin(tmp_path: Path, capsys) -> None:
    (tmp_path / ".claude").mkdir()
    rc = cli.main(["plugin-setup", "--all", "--dry-run", "--home", str(tmp_path)])
    assert rc == 0
    assert "mode=dry-run" in capsys.readouterr().out
    assert not (tmp_path / ".claude" / "skills" / "agent-autofill").exists()

    rc = cli.main(
        ["plugin-setup", "--antigravity", "--use-installed-bin", "--home", str(tmp_path)]
    )
    assert rc == 0
    mcp_cfg = json.loads(
        (
            tmp_path
            / ".gemini"
            / "config"
            / "plugins"
            / "agent-autofill"
            / "mcp_config.json"
        ).read_text(encoding="utf-8")
    )
    assert mcp_cfg["mcpServers"]["agent-autofill"]["command"] == "agent-autofill-server"
