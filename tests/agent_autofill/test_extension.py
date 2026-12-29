# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import os
import shutil
from pathlib import Path
from zipfile import ZipFile

import pytest

from agent_autofill import cli, cli_parser, fill_server
from scripts.package_cws import build_package, validate_manifest

SOURCE = Path(__file__).resolve().parents[2] / "browser_extension"


def test_popup_explains_scoped_handle_and_manual_consent_boundary():
    popup = (SOURCE / "popup.html").read_text(encoding="utf-8")

    assert "scoped, one-time verification handoff" in popup
    assert "grant is the consent step" in popup
    assert "not a reusable link" in popup
    assert "review and submit yourself" in popup
    assert "Pair this browser session" in popup


def test_extension_manifest_keeps_the_bridge_loopback_only():
    manifest = json.loads((SOURCE / "manifest.json").read_bytes())
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"] == [
        "http://127.0.0.1:8766/*",
        "http://localhost:8766/*",
    ]
    assert "<all_urls>" not in manifest["host_permissions"]
    assert "tabs" not in manifest["permissions"]


@pytest.mark.parametrize(("key", "bad_value"), [
    ("manifest_version", 2), ("name", " "), ("name", "x" * 76),
    ("short_name", "x" * 13), ("description", "x" * 133),
    ("version", "0.0"), ("version", "1.02"), ("version", "1.65536"),
    ("version", "1.2.3.4.5"), ("version", "1-beta"), ("version", 1),
    ("icons", {}), ("permissions", ["tabs"]), ("host_permissions", ["<all_urls>"]),
])
def test_cws_rejects_invalid_manifest(key, bad_value):
    manifest = json.loads((SOURCE / "manifest.json").read_bytes())
    with pytest.raises(ValueError, match=key):
        validate_manifest({**manifest, key: bad_value})


@pytest.fixture
def extension(tmp_path):
    return shutil.copytree(SOURCE, tmp_path / "extension", ignore=shutil.ignore_patterns("*.md"))


def test_cws_package_is_reproducible_and_only_contains_release_files(extension, tmp_path):
    first = build_package(extension, tmp_path / "first").read_bytes()
    for name in [".DS_Store", "test.js", "icons/debug.png", ".env"]:
        (extension / name).write_bytes(b"junk")
    popup = extension / "popup.js"
    popup.write_bytes(popup.read_text(encoding="utf-8").replace("\n", "\r\n").encode())
    os.utime(popup, (1000000000, 1000000000))
    rebuilt = build_package(extension, tmp_path / "second")
    assert first == rebuilt.read_bytes()
    with ZipFile(rebuilt) as archive:
        assert archive.testzip() is None
        assert archive.namelist() == [
            "LICENSE.txt", "icons/128.png", "icons/16.png", "icons/32.png", "icons/48.png",
            "login_fields.js", "manifest.json", "popup.html", "popup.js",
        ]
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["name"] == "Agent Autofill"
        assert manifest["minimum_chrome_version"] == "106"
        assert manifest["homepage_url"].startswith("https://")
        assert manifest["action"]["default_popup"] == "popup.html"
        for size in ("16", "32", "48", "128"):
            name = manifest["icons"][size]
            assert archive.read(name) == (SOURCE / name).read_bytes()


def test_cws_rejects_wrong_size_icon_before_writing_archive(extension, tmp_path):
    shutil.copyfile(extension / "icons/16.png", extension / "icons/128.png")
    with pytest.raises(ValueError, match="128x128 PNG"):
        build_package(extension, tmp_path / "dist")
    assert not (tmp_path / "dist").exists()


def test_cws_store_screenshot_and_docs_are_ready_for_listing():
    screenshot = SOURCE.parent / "docs" / "cws-assets" / "store-screenshot-01.png"
    assert screenshot.is_file()
    data = screenshot.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    assert data.endswith(b"IEND\xaeB\x60\x82")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    assert (width, height) == (1280, 800)

    icon128 = (SOURCE / "icons" / "128.png").read_bytes()
    assert icon128.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    assert (int.from_bytes(icon128[16:20], "big"), int.from_bytes(icon128[20:24], "big")) == (128, 128)

    privacy = (SOURCE.parent / "docs" / "chrome-web-store-privacy.md").read_text(encoding="utf-8")
    assert "zero-plaintext" in privacy.lower()
    assert "127.0.0.1:8766" in privacy
    assert "no remote" in privacy.lower() or "zero remote" in privacy.lower()

    listing = (SOURCE.parent / "docs" / "chrome-web-store-listing.md").read_text(encoding="utf-8")
    manifest = json.loads((SOURCE / "manifest.json").read_bytes())
    assert manifest["description"] in listing
    for perm in manifest["permissions"]:
        assert perm in listing
    assert "Single purpose" in listing
    assert "store-screenshot-01.png" in listing


@pytest.mark.parametrize("url", [None, "https://chromewebstore.google.com/detail/" + "a" * 32])
def test_extension_install_instructions(monkeypatch, capsys, url):
    monkeypatch.setattr(cli_parser, "CHROME_WEB_STORE_URL", url)
    monkeypatch.setattr(cli, "_broker", lambda db: object())
    monkeypatch.setattr(fill_server, "serve", lambda broker, host, port: None)
    assert cli.main(["fill-server"]) == 0
    hint = capsys.readouterr().err.strip()
    if url:
        assert url in hint
        assert "Load unpacked" not in hint
    else:
        assert cli_parser.CHROME_EXTENSION_RELEASE_URL in hint
        assert "chrome://extensions" in hint and "Load unpacked" in hint
        assert "browser_extension/" in hint
    for command in ("fill-server", "pair-browser"):
        with pytest.raises(SystemExit) as result:
            cli.main([command, "--help"])
        assert result.value.code == 0
        assert hint in capsys.readouterr().out
