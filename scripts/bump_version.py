#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Synchronize release metadata without reformatting manifests or resolving dependencies."""

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMULA = "packaging/homebrew/agent-autofill.rb"
JSON_VERSIONS = {
    ".claude-plugin/marketplace.json": 2,
    ".claude-plugin/plugin.json": 1,
    "agent_autofill/bundle/antigravity/plugin.json": 1,
    "browser_extension/manifest.json": 1,
    "integrations/dsh-plugin/package.json": 1,
    "server.json": 2,
}


def version_changes(version: str, pin_sdist: tuple[str, str] | None = None) -> dict[str, str]:
    if not re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", version):
        raise ValueError("Expected a release version such as 0.3.4")
    changes = {}
    for path in ("pyproject.toml", "uv.lock", "rust/Cargo.toml", "rust/Cargo.lock", *JSON_VERSIONS):
        original = (ROOT / path).read_text(encoding="utf-8")
        if path in JSON_VERSIONS:
            json.loads(original)
            pattern = r'("version"\s*:\s*")[^"]*'
        else:
            name = "agent-autofill-rs" if path.startswith("rust/") else "agent-autofill"
            pattern = rf'(^name = "{name}"\nversion = ")[^"]*'
        updated, count = re.subn(pattern, rf"\g<1>{version}", original, flags=re.MULTILINE)
        expected = JSON_VERSIONS.get(path, 1)
        if count != expected:
            raise ValueError(f"Expected {expected} version field(s) in {path}, found {count}")
        if updated != original:
            changes[path] = updated

    formula = (ROOT / FORMULA).read_text(encoding="utf-8")
    source = re.search(r'^  url "([^"]+)"(?:\n  sha256 "([0-9a-f]{64})")?', formula, re.MULTILINE)
    if not source:
        raise ValueError(f"Missing source URL in {FORMULA}")
    tag = f"https://github.com/lifan-builds/agent-autofill/archive/refs/tags/v{version}.tar.gz"
    sdist = rf"https://files\.pythonhosted\.org/packages/[0-9a-f/]+/agent_autofill-{re.escape(version)}\.tar\.gz"
    if pin_sdist:
        url, digest = pin_sdist
        if changes or not re.fullmatch(sdist, url) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("The published sdist must match the current project version and SHA-256")
        replacement = f'  url "{url}"\n  sha256 "{digest}"'
    elif source[1] == tag or (re.fullmatch(sdist, source[1]) and source[2]):
        return changes
    else:
        # A new release has no PyPI artifact yet. Never carry forward the old checksum.
        replacement = f'  url "{tag}"'
    updated = formula[:source.start()] + replacement + formula[source.end():]
    if updated != formula:
        changes[FORMULA] = updated
    return changes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?")
    parser.add_argument("--check", action="store_true", help="Report drift without writing files")
    parser.add_argument("--pin-sdist", nargs=2, metavar=("URL", "SHA256"))
    args = parser.parse_args()
    if not args.version and not args.check:
        parser.error("provide a version or use --check")
    version = args.version or tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    try:
        changes = version_changes(version, args.pin_sdist)
    except ValueError as error:
        parser.error(str(error))
    if args.check and changes:
        print(f"Version mismatch for {version}: {', '.join(changes)}", file=sys.stderr)
        return 1
    for path, contents in changes.items():
        (ROOT / path).write_text(contents, encoding="utf-8")
    print(f"Version {version} aligned. Updated {len(changes)} files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
