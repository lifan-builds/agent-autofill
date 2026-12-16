# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from scripts import bump_version


def test_bump_check_and_pypi_pin(tmp_path: Path):
    manifests = [
        "pyproject.toml", "rust/Cargo.toml", "rust/Cargo.lock", "uv.lock",
        *bump_version.JSON_VERSIONS, bump_version.FORMULA,
    ]
    for name in [*manifests, "scripts/bump_version.py"]:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bump_version.ROOT / name, tmp_path / name)

    def run(*args, expected=0):
        result = subprocess.run(
            [sys.executable, "scripts/bump_version.py", *args], cwd=tmp_path,
            capture_output=True, text=True,
        )
        assert result.returncode == expected, result.stderr
        return result.stderr

    def snapshot():
        return {name: (tmp_path / name).read_bytes() for name in manifests}

    before = snapshot()
    version = "42.5.3"
    errors = run(version, "--check", expected=1)
    assert all(name in errors for name in manifests)
    assert snapshot() == before
    run(version)
    run("--check")
    bumped = snapshot()
    assert len(bumped) == 11
    for name in ("rust/Cargo.lock", "uv.lock"):
        packages = tomllib.loads(before[name].decode())["package"]
        package_name = "agent-autofill-rs" if name.startswith("rust") else "agent-autofill"
        next(p for p in packages if p["name"] == package_name)["version"] = version
        assert tomllib.loads(bumped[name].decode())["package"] == packages
    assert b"sha256" not in bumped[bump_version.FORMULA]
    url = f"https://files.pythonhosted.org/packages/ab/cd/ef/agent_autofill-{version}.tar.gz"
    digest = "a" * 64
    run("42.5.2", "--pin-sdist", url, digest, expected=2)
    run(version, "--pin-sdist", url, "invalid", expected=2)
    assert snapshot() == bumped
    run(version, "--pin-sdist", url, digest)
    pinned = snapshot()
    formula = tmp_path / bump_version.FORMULA
    assert f'url "{url}"\n  sha256 "{digest}"' in formula.read_text(encoding="utf-8")
    run("--check")
    run(version)
    assert snapshot() == pinned
    run("42.5.4")
    assert digest not in formula.read_text(encoding="utf-8")
