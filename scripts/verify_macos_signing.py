#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Opt-in macOS integration test. Build and exercise real brokers in a disposable home."""

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SECURITY = "/usr/bin/security"
BINARY = "agent-autofill-rs"


def verify_isolation(env, keychain):
    for command in (["default-keychain"], ["list-keychains", "-d", "user"]):
        output = subprocess.check_output([SECURITY, *command], text=True, env=env)
        if output.strip().strip('"') != str(keychain):
            raise RuntimeError("Expected only the disposable Keychain")


def daemon_read(binary, env):
    home = Path(env["HOME"])
    sock = home / ".local/state/agent-autofill/broker.sock"
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "list_sources", "arguments": {}}})
    with subprocess.Popen([binary, "daemon", "run"], env=env, stdin=subprocess.DEVNULL) as daemon:
        try:
            deadline = time.monotonic() + 10
            while not sock.exists() and daemon.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            health = subprocess.check_output([binary, "daemon", "health"], env=env, timeout=5)
            if json.loads(health)["pid"] != daemon.pid:
                raise RuntimeError("Expected the newly started daemon")
            reply = subprocess.check_output([binary, "serve", "--service", "signing-test"],
                                            input=request + "\n", text=True, env=env, timeout=15)
            result = json.loads(reply)["result"]
            if result.get("isError") or json.loads(result["content"][0]["text"]) != []:
                raise RuntimeError("Daemon could not open the synthetic vault")
            return daemon.pid
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)
            sock.unlink(missing_ok=True)


def reject_unrelated(home, env, keychain, service, provider):
    # Exercise the provider's own audit-token check independently of the Rust caller.
    caller, peer = socket.socketpair()
    with caller, peer:
        caller.sendall(b"R")
        rejection = subprocess.run([provider], env=env, stdin=peer, timeout=5)
        if rejection.returncode != 1:
            raise RuntimeError("An unrelated caller reached the Keychain client")

    # Ask macOS directly, never through the application's error mapping.
    unrelated = home / "unrelated"
    source = r"""
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    SecKeychainRef keychain;
    if (SecKeychainSetUserInteractionAllowed(false) ||
        SecKeychainOpen(argv[1], &keychain)) return 1;
    UInt32 size;
    void *data;
    OSStatus rc = SecKeychainFindGenericPassword(keychain, strlen(argv[2]), argv[2],
                                                8, "vault:v1", &size, &data, NULL);
    if (!rc) SecKeychainItemFreeContent(NULL, data);
    printf("%d", (int)rc);
    return 0;
}
"""
    subprocess.run(["/usr/bin/clang", "-Wno-deprecated-declarations", "-framework", "Security",
                    "-x", "c", "-", "-o", unrelated], input=source, env=env, text=True, check=True)
    subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", "-i", "org.example.unrelated",
                    unrelated], env=env, check=True)
    status = int(subprocess.check_output([unrelated, keychain, service], env=env, timeout=5))
    if status != -25293:
        raise RuntimeError(f"Expected macOS access denial, got {status}")
    return status


def exercise(home, env, keychain):
    # A unique service keeps even an incorrectly routed read away from real vault items.
    project = home / "build"
    for file in ("rust/Cargo.toml", "rust/Cargo.lock", "agent_autofill/otp_aliases.json",
                 "agent_autofill/form_site_overrides.json", "agent_autofill/signing.py",
                 "scripts/build-rust.sh"):
        (project / file).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / file, project / file)
    shutil.copytree(ROOT / "rust/src", project / "rust/src")
    service = "signing-test-" + secrets.token_hex(12)
    backend = project / "rust/src/keychain.rs"
    text = backend.read_text()
    declaration = 'pub const DEFAULT_SERVICE: &str = "agent-autofill";'
    if text.count(declaration) != 1:
        raise RuntimeError("Synthetic Keychain service was not isolated")
    backend.write_text(text.replace(declaration, declaration.replace("agent-autofill", service)))
    package = project / "agent_autofill"
    for file in (ROOT / "agent_autofill").glob("*.py"):
        shutil.copyfile(file, package / file.name)
    shutil.copytree(ROOT / "agent_autofill/bundle/macos", package / "bundle/macos")
    provider_src = package / "bundle/macos/keychain.m"
    provider_text = provider_src.read_text()
    if provider_text.count('@"agent-autofill"') != 1:
        raise RuntimeError("Synthetic vault client service was not isolated")
    provider_src.write_text(provider_text.replace('@"agent-autofill"', f'@"{service}"'))
    provider = home / ".agent-autofill/signing/agent-autofill-keychain"
    binary = home / ".local/bin" / BINARY
    builds = []
    for number in range(1, 4):
        for name in ("rust/Cargo.toml", "rust/Cargo.lock"):
            path = project / name
            path.write_text(re.sub(r'(name = "agent-autofill-rs"\nversion = ")[^"]+',
                                   rf"\g<1>0.0.{number}", path.read_text(), count=1))
        options = ["--setup-signing"] if number == 1 else []
        subprocess.run([project / "scripts/build-rust.sh", "--install", *options], env=env, check=True,
                       stdout=sys.stderr)
        if number == 1:
            subprocess.run([sys.executable, "-c", "from agent_autofill.cli_parser import main; "
                            "raise SystemExit(main(['setup-signing']))"], cwd=project, env=env,
                           check=True, stdout=sys.stderr)
        display = subprocess.run(["/usr/bin/codesign", "-d", "-r-", "--verbose=4", binary],
                                 check=True, text=True, capture_output=True)
        details = display.stdout + display.stderr
        dr = re.search(r'^designated => (identifier "com\.lifanbuilds\.agent-autofill-rs" and '
                       r'certificate leaf = H"[a-fA-F0-9]{40}")$', details, re.M)[1]
        cdhash = re.search(r"^CDHash=([a-f0-9]{40})$", details, re.M)[1]
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + dr, binary], check=True)
        verify_isolation(env, keychain)
        if number == 1:
            # Let the signed broker create the item with macOS's normal creator ACL.
            daemon_read(binary, env)
        subprocess.run([binary, "check-keychain"], env=env, check=True, stdout=sys.stderr, timeout=15)
        pid = daemon_read(binary, env)
        builds.append({"cdhash": cdhash, "requirement": dr, "daemon": pid, "fresh": True})
    if len({b["requirement"] for b in builds}) != 1 or len({b["cdhash"] for b in builds}) != 3:
        raise RuntimeError("Expected three distinct builds with the same requirement")
    status = reject_unrelated(home, env, keychain, service, provider)
    return {"builds": builds, "unrelated": status, "provider_rejected_peer": True}


def main():
    if sys.platform != "darwin":
        raise SystemExit("This test requires macOS.")
    with tempfile.TemporaryDirectory(prefix="aas.", dir="/private/tmp") as tmp:
        home = Path(tmp)
        keychain = home / "Library/Keychains/login.keychain-db"
        keychain.parent.mkdir(parents=True, mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_AUTOFILL_")}
        env.update(HOME=tmp, USERPROFILE=tmp, CFFIXED_USER_HOME=tmp, XDG_DATA_HOME=tmp,
                   CARGO_HOME=str(Path.home() / ".cargo"), RUSTUP_HOME=str(Path.home() / ".rustup"),
                   CARGO_TARGET_DIR=str(home / "target"), AGENT_AUTOFILL_BIN_DIR=str(home / ".local/bin"),
                   AGENT_AUTOFILL_CODESIGN_KEYCHAIN=str(keychain), DISABLE_AUTOUPDATER="1")
        if subprocess.run([SECURITY, "create-keychain", "-p", secrets.token_hex(32), keychain],
                          env=env).returncode:
            raise RuntimeError("Could not create the disposable Keychain")
        try:
            verify_isolation(env, keychain)
            # Rust release builds can outlast the default five-minute lock timeout.
            subprocess.run([SECURITY, "set-keychain-settings", "-lut", "3600", keychain],
                           env=env, check=True)
            result = exercise(home, env, keychain)
        finally:
            subprocess.run([SECURITY, "delete-keychain", keychain], env=env, check=True)
    if home.exists():
        raise RuntimeError("Disposable directory remains")
    print(json.dumps({**result, "cleaned": True}))


if __name__ == "__main__":
    main()
