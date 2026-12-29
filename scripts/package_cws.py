#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Build the Chrome Web Store upload from the extension's runtime files."""

import hashlib
import json
import re
import struct
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
ICONS = {str(size): f"icons/{size}.png" for size in (16, 32, 48, 128)}


def validate_manifest(manifest: dict) -> None:
    if manifest.get("manifest_version") != 3:
        raise ValueError("Expected manifest_version 3")
    for field, limit in (("name", 75), ("short_name", 12), ("description", 132)):
        value = manifest.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError(f"{field} must contain 1 to {limit} characters")
    version = manifest.get("version")
    parts = version.split(".") if isinstance(version, str) else []
    if (
        not 1 <= len(parts) <= 4
        or any(not re.fullmatch(r"0|[1-9][0-9]{0,4}", part) or int(part) > 65535 for part in parts)
        or all(part == "0" for part in parts)
    ):
        raise ValueError("Invalid Chrome extension version")
    if set(manifest["permissions"]) != {"activeTab", "scripting", "storage"}:
        raise ValueError("Unexpected extension permissions")
    if set(manifest["host_permissions"]) != {"http://127.0.0.1:8766/*", "http://localhost:8766/*"}:
        raise ValueError("Expected only the local fill-server host_permissions")
    if manifest.get("icons") != ICONS:
        raise ValueError("Missing or incorrect extension icons")
    action = manifest["action"]
    if action["default_popup"] != "popup.html" or action["default_icon"] != {
        size: ICONS[size] for size in ("16", "32")
    }:
        raise ValueError("Unexpected popup or toolbar icons")


def build_package(source: Path, dist: Path) -> Path:
    # Normalize checkout line endings and include only the files we distribute.
    files = {
        name: (source / name).read_text(encoding="utf-8").encode()
        for name in ("manifest.json", "popup.html", "popup.js", "login_fields.js")
    }
    manifest = json.loads(files["manifest.json"])
    validate_manifest(manifest)
    for size, name in ICONS.items():
        png = (source / name).read_bytes()
        header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", int(size), int(size))
        if not png.startswith(header) or not png.endswith(b"IEND\xaeB\x60\x82"):
            raise ValueError(f"Expected a {size}x{size} PNG at {name}")
        files[name] = png
    files["LICENSE.txt"] = b"\n".join(
        (ROOT / name).read_text(encoding="utf-8").encode() for name in ("LICENSE", "ATTRIBUTION.md")
    )

    output = dist / f"agent-autofill-{manifest['version']}.zip"
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w") as archive:
        for name, data in sorted(files.items()):
            # ZipInfo defaults to 1980-01-01 and stores bytes without zlib variance.
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return output


if __name__ == "__main__":
    path = build_package(ROOT / "browser_extension", ROOT / "dist")
    with ZipFile(path) as package:
        print(*package.namelist(), sep="\n")
    print(f"{path} ({path.stat().st_size} bytes)")
    print(f"SHA256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
