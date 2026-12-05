# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Tests for the bundled skills, Antigravity plugin, and DeepSeek Harness setup command."""

from __future__ import annotations

import json
from pathlib import Path
import re

from agent_autofill import cli
from agent_autofill.plugin_setup import SKILL_NAMES

REPO_ROOT = Path(__file__).resolve().parents[2]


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


def test_repo_and_bundled_skill_parity_frontmatter_and_doc_links() -> None:
    repo_skill = REPO_ROOT / ".agents" / "skills" / "agent-autofill"
    bundle_skill = REPO_ROOT / "agent_autofill" / "bundle" / "skills" / "agent-autofill"

    def snapshot(root: Path) -> dict[str, bytes]:
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store"
        }

    assert snapshot(repo_skill) == snapshot(bundle_skill)

    skill_text = (bundle_skill / "SKILL.md").read_text(encoding="utf-8")
    lines = skill_text.splitlines()
    assert lines[0].strip() == "---" and "---" in lines[1:]
    fm = "\n".join(lines[1 : lines.index("---", 1)])
    assert re.search(r"^name:\s*agent-autofill\s*$", fm, re.MULTILINE)
    assert re.search(r"^description:\s*\S+", fm, re.MULTILINE)
    assert len(lines) <= 120

    root_agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "<!-- lifan-builds:agent-notice -->" in root_agents
    assert "<!-- /lifan-builds:agent-notice -->" in root_agents

    from agent_autofill.catalog import TOOLS

    registered_tools = {tool["name"] for tool in TOOLS}
    tool_ref_re = re.compile(
        r"`((?:request|match|list|search|get|write|update|generate)_[a-z0-9_]+|record_form_[a-z0-9_]+)`"
    )
    for ref in tool_ref_re.findall(skill_text):
        assert ref in registered_tools, f"SKILL.md references unknown MCP tool {ref!r}"

    from agent_autofill.service_financial import _SAFE_HINT_KEYS

    contracts_text = (bundle_skill / "references" / "record-contracts.md").read_text(
        encoding="utf-8"
    )
    hints_match = re.search(
        r"Allowed `matching_hints` keys:\*\*([^\n]+)", contracts_text
    )
    assert hints_match, "record-contracts.md missing Allowed matching_hints keys line"
    documented_hints = set(re.findall(r"`([a-z0-9_]+)`", hints_match.group(1)))
    assert documented_hints == _SAFE_HINT_KEYS, (
        f"record-contracts.md matching_hints drift: {documented_hints ^ _SAFE_HINT_KEYS}"
    )

    link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)\)")
    md_files = [
        REPO_ROOT / "AGENTS.md",
        REPO_ROOT / "agent_autofill" / "README.md",
        *sorted((REPO_ROOT / "docs").glob("*.md")),
        *sorted(repo_skill.rglob("*.md")),
    ]
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        assert "agent-autofill-chrome-intake" not in text, f"Stale skill ref in {md}"
        in_fence = False
        for line in text.splitlines():
            if line.strip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for target in link_re.findall(line):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                assert (md.parent / target).exists(), f"Broken link {target!r} in {md}"

    assert (REPO_ROOT / "AGENTS.md").stat().st_size <= 3000
    assert (REPO_ROOT / "docs" / "agent-autofill.md").stat().st_size <= 8192
    design_doc = REPO_ROOT / "docs" / "contextual-memory-design.md"
    if design_doc.exists():
        assert design_doc.stat().st_size <= 2560
