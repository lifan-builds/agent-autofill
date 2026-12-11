# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""User-scoped stdio MCP configuration shared by the CLI installers."""

from __future__ import annotations

import json
import shutil
import tempfile
import tomllib
from datetime import date, time
from io import StringIO
from pathlib import Path
from typing import Any

MCP_CONFIG_PATHS = {
    "claude": ".claude.json",
    "codex": ".codex/config.toml",
    "cursor": ".cursor/mcp.json",
    "antigravity": ".gemini/config/mcp_config.json",
}


def mcp_command(
    service: str, *, use_installed_bin: bool, db_path: str | None = None
) -> tuple[str, list[str]]:
    args = ["--service", service]
    if db_path is not None:
        args.extend(["--db", str(Path(db_path).expanduser().resolve())])
    if use_installed_bin:
        return "agent-autofill-server", args
    return "uvx", ["--from", "agent-autofill", "agent-autofill-server", *args]


def _toml_value(value: Any) -> str:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        fields = (f"{_toml_value(k)} = {_toml_value(v)}" for k, v in value.items())
        return "{" + ", ".join(fields) + "}"
    if isinstance(value, (date, time)):
        return value.isoformat()
    return str(value).lower()


def _toml_statements(source: str):
    lines = iter(StringIO(source))
    for statement in lines:
        while True:
            try:
                fields = tomllib.loads(statement)
                break
            except tomllib.TOMLDecodeError:
                statement += next(lines)
        yield statement, fields


def _codex_config(source: str, command: str, args: list[str]) -> str:
    config = tomllib.loads(source)
    if "mcp_servers" in config:
        if not isinstance(config["mcp_servers"], dict):
            raise ValueError("Expected mcp_servers to be a TOML table")
        kept = []
        header = {}
        in_server = False
        for statement, fields in _toml_statements(source):
            if not fields:
                kept.append(statement)
                continue
            if statement.lstrip().startswith("["):
                header = fields
                in_server = "agent-autofill" in header.get("mcp_servers", {})
            else:
                if not header and "mcp_servers" in fields:
                    if "." not in statement.partition("=")[0]:
                        for name, server in fields["mcp_servers"].items():
                            if name != "agent-autofill":
                                kept.append(f"mcp_servers.{_toml_value(name)} = {_toml_value(server)}\n")
                        continue
                    if "agent-autofill" in fields["mcp_servers"]:
                        continue
                if header == {"mcp_servers": {}} and "agent-autofill" in fields:
                    continue
            if not in_server:
                kept.append(statement)
        source = "".join(kept)

    section = (
        "[mcp_servers.agent-autofill]\n"
        f"command = {_toml_value(command)}\n"
        f"args = {_toml_value(args)}\n"
    )
    merged = source.rstrip("\n") + "\n\n" + section if source else section
    tomllib.loads(merged)
    return merged


def write_mcp_config(client: str, path: Path, command: str, args: list[str]) -> None:
    """Merge the server into the client's config, preserving other settings."""
    path = path.resolve()
    try:
        source = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        source = None
    if client == "codex":
        contents = _codex_config(source or "", command, args)
    else:
        config = json.loads(source) if source is not None else {}
        if not isinstance(config, dict) or not isinstance(config.setdefault("mcpServers", {}), dict):
            raise ValueError("Expected a JSON object containing an mcpServers object")
        config["mcpServers"]["agent-autofill"] = {"command": command, "args": args}
        contents = json.dumps(config, indent=2) + "\n"
    if contents == source:
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as staging_dir:
        staged = Path(staging_dir) / path.name
        staged.write_text(contents, encoding="utf-8")
        if source is None:
            staged.chmod(0o600)
        else:
            shutil.copymode(path, staged)
        staged.replace(path)
