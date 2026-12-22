# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""macOS native broker installation. Also runs standalone from Cargo and Homebrew."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

BINARY = "agent-autofill-rs"
IDENTIFIER = "com.lifanbuilds.agent-autofill-rs"
CODESIGN = "/usr/bin/codesign"
IDENTITY_ENV = "AGENT_AUTOFILL_CODESIGN_IDENTITY"
MIGRATION = "agent-autofill setup-signing"
LOCAL_NAME = "Agent Autofill Local Code Signing"


def install_path() -> Path:
    return (
        Path(os.environ.get("AGENT_AUTOFILL_BIN_DIR", Path.home() / ".local/bin"))
        / BINARY
    )


def installed_binary() -> Path:
    if "AGENT_AUTOFILL_BIN_DIR" in os.environ:
        return install_path()
    return Path(shutil.which(BINARY) or install_path())


def profile() -> Path:
    return Path.home() / ".agent-autofill/signing"


def configured() -> bool:
    return profile().exists() or IDENTITY_ENV in os.environ


def signing_keychain() -> Path:
    if profile().exists():
        return Path((profile() / "keychain").read_text())
    default = Path.home() / "Library/Keychains/login.keychain-db"
    return Path(os.environ.get("AGENT_AUTOFILL_CODESIGN_KEYCHAIN", default)).expanduser()


def requirement(pin: str) -> str:
    return f'identifier "{IDENTIFIER}" and certificate leaf = H"{pin}"'


def signature_info(output: str) -> dict[str, str]:
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    match = re.search(
        rf'^designated => identifier "{re.escape(IDENTIFIER)}" and certificate (?:leaf|0) = H"([0-9a-fA-F]{{40}})"$',
        output,
        re.MULTILINE,
    )
    if (
        match
        and fields.get("Identifier") == IDENTIFIER
        and "Signature=adhoc" not in output
        and "Signature size" in fields
    ):
        return {
            "state": "certificate",
            "certificate": match[1].lower(),
            "summary": "App identifier and signing certificate are pinned. Reuse this identity for upgrades.",
        }
    if "Signature=adhoc" in output or "designated => cdhash " in output:
        return {
            "state": "ad-hoc",
            "summary": f"Ad-hoc signature (cdhash). Upgrades can prompt again. Run {MIGRATION}.",
        }
    return {
        "state": "unverified",
        "summary": f"App signing identity unverified. Run {MIGRATION}.",
    }


def inspect(binary: Path) -> dict[str, str]:
    try:
        details = subprocess.run(
            [CODESIGN, "-d", "-r-", "--verbose=4", str(binary)],
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
        result = signature_info(details.stderr + details.stdout)
        if pin := result.get("certificate"):
            subprocess.run(
                [
                    CODESIGN,
                    "--verify",
                    "--strict",
                    "-R=" + requirement(pin),
                    str(binary),
                ],
                capture_output=True,
                check=True,
                timeout=10,
            )
        return result
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return signature_info("")


def developer_pin(requested: str, listing: str) -> str:
    """Never pass partial names or automatic identity selection to codesign."""
    matches = {
        pin.lower()
        for pin, name in re.findall(
            r'^\s*\d+\)\s+([0-9a-fA-F]{40}) "([^"]+)"\s*$', listing, re.MULTILINE
        )
        if name.startswith("Developer ID Application: ")
        and (requested == name or requested.lower() == pin.lower())
    }
    if len(matches) != 1:
        raise ValueError(
            "Specify one valid Developer ID Application by full name or fingerprint."
        )
    return matches.pop()


def _compile(source: str, output: Path, *flags: str) -> None:
    subprocess.run(
        [
            "/usr/bin/clang",
            "-O2",
            "-fobjc-arc",
            "-Wno-deprecated-declarations",
            "-framework",
            "Security",
            "-framework",
            "Foundation",
            *flags,
            str(Path(__file__).parent / "bundle/macos" / source),
            "-o",
            str(output),
        ],
        check=True,
    )


def _local_identity(folder: Path, keychain: Path) -> str:
    signer = folder / "sign"
    _compile("sign.m", signer)
    subprocess.run([CODESIGN, "-f", "-s", "-", "-o", "runtime", signer], check=True)
    cert = folder / "local.der"
    config = f"""[req]
prompt=no
distinguished_name=dn
x509_extensions=signer
[dn]
CN={LOCAL_NAME}
[signer]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
"""
    key = subprocess.check_output(
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-sha256",
            "-nodes",
            "-days",
            "3650",
            "-config",
            "/dev/stdin",
            "-keyout",
            "/dev/stdout",
            "-outform",
            "DER",
            "-out",
            str(cert),
        ],
        input=config.encode(),
        stderr=subprocess.PIPE,
    )
    pin = hashlib.sha1(cert.read_bytes()).hexdigest()
    provider = folder / "agent-autofill-keychain"
    _compile("keychain.m", provider, f'-DBROKER_CERT="{pin}"')
    subprocess.run([signer, keychain, cert, "--import"], input=key, check=True)
    _verify_provider(folder, pin)
    return pin


def _verify_provider(folder: Path, pin: str) -> None:
    subprocess.run([CODESIGN, "--verify", "--strict",
                    f'-R=identifier "{IDENTIFIER}.keychain" and certificate leaf = H"{pin}"',
                    folder / "agent-autofill-keychain"], check=True)


def identity(*, setup: bool, requested: str | None = None) -> str | None:
    folder = profile()
    keychain = signing_keychain()
    requested = requested if requested is not None else os.environ.get(IDENTITY_ENV)
    pin = None
    if requested is not None:
        listing = subprocess.check_output(
            [
                "/usr/bin/security",
                "find-identity",
                "-v",
                "-p",
                "codesigning",
                str(keychain),
            ],
            text=True,
        )
        pin = developer_pin(requested, listing)
    if folder.exists():
        current = (folder / "certificate").read_text().strip()
        if not re.fullmatch("[0-9a-f]{40}", current) or pin and current != pin:
            raise ValueError(
                "Signing identity differs from the configured certificate."
            )
        if (folder / "local.der").exists():
            _verify_provider(folder, current)
        return current
    if setup:
        folder.parent.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
            staging = Path(tmp)
            if pin is None:
                pin = _local_identity(staging, keychain)
            (staging / "certificate").write_text(pin)
            (staging / "keychain").write_text(str(keychain.resolve()))
            staging.rename(folder)
    return pin


def sign(binary: Path, pin: str | None) -> None:
    folder = profile()
    if pin is None:
        subprocess.run(
            [CODESIGN, "-f", "-s", "-", "--identifier", IDENTIFIER, binary], check=True
        )
        print(
            f"Ad-hoc build. Keychain may prompt again after upgrades. Run {MIGRATION}.",
            file=sys.stderr,
        )
        return
    if (folder / "local.der").exists():
        subprocess.run(
            [
                folder / "sign",
                signing_keychain(),
                folder / "local.der",
                binary,
            ],
            check=True,
        )
    else:
        subprocess.run(
            [
                CODESIGN,
                "-f",
                "-s",
                pin,
                "--keychain",
                signing_keychain(),
                "--identifier",
                IDENTIFIER,
                "-r",
                "=designated => " + requirement(pin),
                binary,
            ],
            check=True,
        )
        subprocess.run(
            [
                CODESIGN,
                "--verify",
                "-R=anchor apple generic and "
                "certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
                binary,
            ],
            check=True,
        )
    if inspect(binary).get("certificate") != pin:
        raise ValueError("The staged broker failed signing identity verification.")


def install(source: Path, target: Path, pin: str | None) -> None:
    """Sign a copy and publish it by rename so running daemons see a new inode."""
    if source.name != BINARY or target.name != BINARY or not source.is_file():
        raise ValueError(f"Expected a built {BINARY} executable.")
    if target.is_symlink():
        raise ValueError("Use the real broker path, not a symlink.")
    if target.exists():
        current = inspect(target)
        if current.get("certificate") == pin and pin and source == target:
            return
        if current["state"] == "certificate" and current["certificate"] != pin:
            raise ValueError("Refusing to replace a different signing certificate.")
        if current["state"] == "unverified" and source != target:
            raise ValueError("Could not verify the installed broker. Check its signature first.")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / BINARY
        shutil.copyfile(source, staged)
        staged.chmod(0o755)
        sign(staged, pin)
        os.replace(staged, target)


def run(
    binary: Path | None,
    *,
    setup: bool = False,
    requested: str | None = None,
    destination: Path | None = None,
    build: bool = False,
) -> int:
    try:
        if sys.platform != "darwin":
            raise ValueError("Native Keychain signing requires macOS.")
        source = (binary or installed_binary()).expanduser().resolve()
        if source.name != BINARY or not source.is_file():
            raise ValueError(f"Install {BINARY} first or specify --binary PATH.")
        if setup and not requested and IDENTITY_ENV not in os.environ and not profile().exists():
            if b"agent-autofill-keychain" not in source.read_bytes():
                raise ValueError("Build or install the current broker before setting up local signing.")
        pin = identity(setup=setup, requested=requested)
        if not pin and not build:
            raise ValueError(f"Run {MIGRATION} first.")
        target = destination or source
        install(source, target, pin)
        if setup:
            if (profile() / "local.der").exists():
                print("The macOS vault prompt will name agent-autofill-keychain.")
            print(
                f"Signed {target} with {pin}. For first consent run "
                f"{shlex.quote(str(target))} authorize-keychain."
            )
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Broker signing failed. {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--setup-signing", action="store_true")
    args = parser.parse_args()
    sys.exit(
        run(
            args.binary,
            setup=args.setup_signing,
            destination=install_path() if args.install else None,
            build=True,
        )
    )
