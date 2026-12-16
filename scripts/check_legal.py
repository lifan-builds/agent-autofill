#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Verify required legal files, SPDX license headers, and manifest version alignment."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

from bump_version import version_changes

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_LEGAL_FILES = (
    "LICENSE",
    "CLA.md",
    "ATTRIBUTION.md",
    "TRADEMARKS.md",
    "NOTICE",
    "server.json",
    "glama.json",
    "Dockerfile",
    ".agents/skills/agent-autofill/LICENSE",
    "agent_autofill/bundle/skills/agent-autofill/LICENSE",
)

SKILL_DOCS = (
    ".agents/skills/agent-autofill/SKILL.md",
    "agent_autofill/bundle/skills/agent-autofill/SKILL.md",
)

SOURCE_SUFFIXES = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs"})
EXCLUDED_TOP_DIRS = frozenset({"media"})
EXPECTED_LICENSE = "AGPL-3.0-only"
EXPECTED_LICENSE_FILES = {"LICENSE", "ATTRIBUTION.md", "TRADEMARKS.md", "NOTICE"}


def _git_tracked_files() -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    raw = proc.stdout.decode("utf-8", errors="replace")
    return [entry for entry in raw.split("\0") if entry]


def _check_skill_frontmatter(rel: str, errors: list[str]) -> None:
    path = ROOT / rel
    if not path.is_file():
        errors.append(f"Missing skill manifest: {rel}")
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---" or "---" not in lines[1:]:
        errors.append(f"Skill manifest missing YAML frontmatter: {rel}")
        return
    frontmatter = "\n".join(lines[1 : lines.index("---", 1)])
    if not re.search(r"^license:\s*MIT\s*$", frontmatter, re.MULTILINE):
        errors.append(f"Skill manifest missing 'license: MIT' frontmatter: {rel}")


def main() -> int:
    errors: list[str] = []

    # 1. Required legal, registry, and skill license files
    for rel in REQUIRED_LEGAL_FILES:
        path = ROOT / rel
        if not path.is_file() or path.stat().st_size == 0:
            errors.append(f"Missing or empty required legal file: {rel}")

    for rel in (
        ".agents/skills/agent-autofill/LICENSE",
        "agent_autofill/bundle/skills/agent-autofill/LICENSE",
    ):
        path = ROOT / rel
        if path.is_file() and "MIT License" not in path.read_text(encoding="utf-8"):
            errors.append(f"Skill LICENSE is not MIT: {rel}")

    for rel in SKILL_DOCS:
        _check_skill_frontmatter(rel, errors)

    # 2. SPDX AGPL-3.0-only + Section 7 ATTRIBUTION.md headers on tracked source files
    checked_sources = 0
    for rel in _git_tracked_files():
        posix = PurePosixPath(rel)
        if posix.parts and posix.parts[0] in EXCLUDED_TOP_DIRS:
            continue
        if posix.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        path = ROOT / posix
        if not path.is_file():
            continue
        checked_sources += 1
        head = path.read_text(encoding="utf-8", errors="replace")[:400]
        if f"SPDX-License-Identifier: {EXPECTED_LICENSE}" not in head:
            errors.append(f"Missing {EXPECTED_LICENSE} SPDX header: {rel}")
        if "ATTRIBUTION.md" not in head:
            errors.append(f"Missing Section 7 ATTRIBUTION.md notice: {rel}")

    # 3. Manifest metadata and version alignment with pyproject.toml
    pyproject_version = ""
    pyproject_path = ROOT / "pyproject.toml"
    if pyproject_path.is_file():
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = pyproject.get("project", {})
        pyproject_version = str(project.get("version", ""))
        if project.get("license") != EXPECTED_LICENSE:
            errors.append(
                f"pyproject.toml license must be {EXPECTED_LICENSE!r}, got {project.get('license')!r}"
            )
        license_files = set(project.get("license-files", []))
        missing_lf = sorted(EXPECTED_LICENSE_FILES - license_files)
        if missing_lf:
            errors.append(
                f"pyproject.toml license-files missing: {', '.join(missing_lf)}"
            )
    else:
        errors.append("Missing pyproject.toml")

    try:
        for path in version_changes(pyproject_version):
            errors.append(f"Version mismatch: {path} does not match pyproject.toml {pyproject_version}")
    except (OSError, ValueError) as error:
        errors.append(str(error))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"Legal & license audit passed: {checked_sources} tracked source files verified "
        f"({EXPECTED_LICENSE} + Section 7), {len(REQUIRED_LEGAL_FILES)} required files present, "
        f"versions aligned at {pyproject_version}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
