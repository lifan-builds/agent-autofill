# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Install the Agent Autofill skill and register its local MCP server with agent clients."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .mcp_config import MCP_CONFIG_PATHS, mcp_command, write_mcp_config

BUNDLE_ROOT = Path(__file__).resolve().parent / "bundle"
SKILLS_SOURCE_DIR = BUNDLE_ROOT / "skills"
ANTIGRAVITY_SOURCE = BUNDLE_ROOT / "antigravity"
SKILL_NAMES = ("agent-autofill",)


def _copy_file(src: Path, dst: Path, dry_run: bool) -> str:
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return str(dst)


def _copy_skill_tree(skill_name: str, dest_root: Path, dry_run: bool) -> list[str]:
    src_dir = SKILLS_SOURCE_DIR / skill_name
    dst_dir = dest_root / skill_name
    written: list[str] = []
    for src_file in sorted(p for p in src_dir.rglob("*") if p.is_file()):
        rel = src_file.relative_to(src_dir)
        written.append(_copy_file(src_file, dst_dir / rel, dry_run))
    return written


def install_skills(dest_root: Path, dry_run: bool = False) -> list[str]:
    written: list[str] = []
    for name in SKILL_NAMES:
        written.extend(_copy_skill_tree(name, dest_root, dry_run))
    return written


def _build_antigravity_mcp_config(use_installed_bin: bool) -> dict:
    if use_installed_bin:
        return {
            "mcpServers": {
                "agent-autofill": {
                    "command": "agent-autofill-server",
                    "args": ["--service", "antigravity"],
                }
            }
        }
    return json.loads((ANTIGRAVITY_SOURCE / "mcp_config.json").read_text(encoding="utf-8"))


def install_antigravity_plugin(
    home: Path, dry_run: bool = False, use_installed_bin: bool = False
) -> list[str]:
    plugin_dir = home / ".gemini" / "config" / "plugins" / "agent-autofill"
    mcp_dst = plugin_dir / "mcp_config.json"
    if not dry_run:
        mcp_dst.parent.mkdir(parents=True, exist_ok=True)
        mcp_dst.write_text(
            json.dumps(_build_antigravity_mcp_config(use_installed_bin), indent=2) + "\n",
            encoding="utf-8",
        )
    written = [
        _copy_file(ANTIGRAVITY_SOURCE / "plugin.json", plugin_dir / "plugin.json", dry_run),
        str(mcp_dst),
        _copy_file(
            ANTIGRAVITY_SOURCE / "rules" / "AGENTS.md",
            plugin_dir / "rules" / "AGENTS.md",
            dry_run,
        ),
        _copy_file(
            ANTIGRAVITY_SOURCE / "assets" / "logo.svg",
            plugin_dir / "assets" / "logo.svg",
            dry_run,
        ),
    ]
    written.extend(install_skills(plugin_dir / "skills", dry_run=dry_run))
    return written


def _build_dsh_entry(use_installed_bin: bool) -> str:
    if use_installed_bin:
        cmd_block = (
            '        command: "agent-autofill-server"\n'
            '        args: [ "--service", "dsh" ]'
        )
    else:
        cmd_block = (
            '        command: "uvx"\n'
            '        args: [ "--from", "agent-autofill", "agent-autofill-server", "--service", "dsh" ]'
        )
    return (
        "- insert:\n"
        "    - id: mcp-agent-autofill\n"
        '      name: "@deepseek-ai/dsh-mcp-client"\n'
        "      config:\n"
        '        serverName: "agent-autofill"\n'
        '        transport: "stdio"\n'
        f"{cmd_block}\n"
        "        startupTimeoutMs: 120000\n"
    )


def install_dsh_config(
    home: Path, dry_run: bool = False, use_installed_bin: bool = False
) -> str:
    patch_file = home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
    if dry_run:
        return str(patch_file)
    patch_file.parent.mkdir(parents=True, exist_ok=True)
    existing = patch_file.read_text(encoding="utf-8") if patch_file.exists() else ""
    if (
        "mcp-agent-autofill" in existing
        or 'serverName: "agent-autofill"' in existing
        or "serverName: agent-autofill" in existing
    ):
        return str(patch_file)
    kept_lines = [ln for ln in existing.splitlines() if ln.strip() != "[]"]
    prefix = "\n".join(kept_lines).rstrip()
    entry = _build_dsh_entry(use_installed_bin)
    new_text = f"{prefix}\n\n{entry}" if prefix else entry
    patch_file.write_text(new_text, encoding="utf-8")
    return str(patch_file)


def configure_plugin_setup_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument(
        "--antigravity",
        action="store_true",
        help="Install the native Antigravity plugin (MCP + bundled skill + routing rule)",
    )
    parser.add_argument(
        "--claude",
        action="store_true",
        help="Install the Claude Code skill and register MCP in ~/.claude.json",
    )
    parser.add_argument(
        "--codex",
        action="store_true",
        help="Install the Codex skill and register MCP in ~/.codex/config.toml",
    )
    parser.add_argument(
        "--cursor",
        action="store_true",
        help="Install the Cursor skill and register MCP in ~/.cursor/mcp.json",
    )
    parser.add_argument(
        "--dsh",
        action="store_true",
        help="Install shared skill and register MCP in ~/.dsh/profiles/desktop/cordis.patch.yml",
    )
    parser.add_argument(
        "--skill-only",
        action="store_true",
        help="Install only the shared Agent Autofill skill into ~/.agents/skills/",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Install shared skills plus Antigravity, Claude Code, Codex, Cursor, and DeepSeek Harness targets when present",
    )
    parser.add_argument(
        "--use-installed-bin",
        action="store_true",
        help="Point MCP configs to `agent-autofill-server` instead of `uvx --from agent-autofill ...`",
    )
    parser.add_argument(
        "--no-pair",
        action="store_true",
        help="Skip pairing Keychain local service identities during plugin setup",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show target paths without writing files",
    )
    parser.add_argument(
        "--home",
        type=Path,
        default=None,
        help="Override home directory",
    )
    return parser


def run_plugin_setup_args(
    args: argparse.Namespace,
    *,
    db_path: str | None = None,
    error_fn=None,
) -> int:
    home = (args.home or Path.home()).expanduser().resolve()
    targets_selected = any(
        (args.antigravity, args.claude, args.codex, args.cursor, args.dsh, args.all)
    )
    if args.skill_only and targets_selected:
        msg = "--skill-only cannot be combined with --all or an agent target"
        if error_fn:
            error_fn(msg)
        raise SystemExit(msg)
    explicit = args.skill_only or targets_selected

    do_antigravity = (
        args.antigravity
        or (args.all and (home / ".gemini").exists())
        or (not explicit and (home / ".gemini").exists())
    )
    do_claude = args.claude or (
        (args.all or not explicit)
        and ((home / ".claude").is_dir() or (home / MCP_CONFIG_PATHS["claude"]).is_file())
    )
    do_codex = args.codex or ((args.all or not explicit) and (home / ".codex").exists())
    do_cursor = args.cursor or ((args.all or not explicit) and (home / ".cursor").exists())
    do_dsh = args.dsh or ((args.all or not explicit) and (home / ".dsh").exists())
    do_shared = args.skill_only or args.dsh or args.all or not explicit

    written: list[str] = []
    notes: list[str] = []
    services_to_pair: list[str] = []
    registration_failed = False
    registration = "Would register" if args.dry_run else "Registered"
    resolved_db = None if db_path in (None, "agent-autofill.sqlite3") else db_path

    if do_shared:
        written.extend(install_skills(home / ".agents" / "skills", dry_run=args.dry_run))
    if do_antigravity:
        written.extend(
            install_antigravity_plugin(
                home, dry_run=args.dry_run, use_installed_bin=args.use_installed_bin
            )
        )
        services_to_pair.append("antigravity")
        plugin_dir = home / ".gemini" / "config" / "plugins" / "agent-autofill"
        notes.append(f"{registration} Antigravity MCP in {plugin_dir / 'mcp_config.json'}.")
    for client, label, selected in (
        ("claude", "Claude Code", do_claude),
        ("codex", "Codex", do_codex),
        ("cursor", "Cursor", do_cursor),
    ):
        if not selected:
            continue
        written.extend(install_skills(home / f".{client}" / "skills", dry_run=args.dry_run))
        config = home / MCP_CONFIG_PATHS[client]
        if not args.dry_run:
            command, server_args = mcp_command(
                client, use_installed_bin=args.use_installed_bin, db_path=resolved_db,
            )
            try:
                write_mcp_config(client, config, command, server_args)
            except (OSError, ValueError):
                notes.append(
                    f"{label} skill installed. Could not register MCP in {config}. "
                    f"Check the file format and permissions, then rerun plugin-setup --{client}."
                )
                registration_failed = True
                continue
        written.append(str(config))
        services_to_pair.append(client)
        notes.append(f"{registration} {label} MCP in {config}.")
    if do_dsh:
        dsh_path = install_dsh_config(
            home, dry_run=args.dry_run, use_installed_bin=args.use_installed_bin
        )
        written.append(dsh_path)
        services_to_pair.append("dsh")
        notes.append(f"{registration} DeepSeek Harness MCP in {dsh_path}.")

    if not args.skill_only and not services_to_pair and not registration_failed:
        notes.append(
            "No MCP client detected. Select a client with --claude, --codex, --cursor, "
            "--antigravity, or --dsh to register the server."
        )

    if not args.dry_run and not args.no_pair and args.home is None and services_to_pair:
        from .local import connect_service

        for svc in services_to_pair:
            try:
                conn = connect_service(svc, resolved_db)
                conn.close()
                notes.append(f"Paired vault service {svc}.")
            except RuntimeError as exc:
                notes.append(f"Vault pairing skipped for {svc}: {exc}")
    elif services_to_pair and not args.dry_run:
        notes.append(f"Vault pairing skipped with {'--home' if args.home is not None else '--no-pair'}.")

    action = "Would write" if args.dry_run else "Installed"
    sys.stdout.write(
        f"# agent-autofill-plugin-setup mode={'dry-run' if args.dry_run else 'applied'} files={len(written)}\n"
    )
    for path in written:
        sys.stdout.write(f"- {action}: {path}\n")
    for note in notes:
        sys.stdout.write(f"Note: {note}\n")
    if not args.dry_run and getattr(sys.stdout, "isatty", lambda: False)():
        sys.stdout.write("Star on GitHub: https://github.com/lifan-builds/agent-autofill\n")
    return int(registration_failed)
