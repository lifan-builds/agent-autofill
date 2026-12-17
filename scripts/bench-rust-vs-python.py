#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Compare fresh processes from the active Python venv and this checkout's release build."""

from __future__ import annotations

import json
import statistics
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

from agent_autofill import ATTRIBUTION, __version__
from agent_autofill.catalog import core_tools

ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = ROOT / "rust" / "target" / "release" / "agent-autofill-rs"


def cases(scripts: Path, rust: Path):
    cli = scripts / "agent-autofill"
    server = scripts / "agent-autofill-server"
    yield "CLI --help", [cli, "--help"], [rust, "--help"], None
    yield "CLI --version", [cli, "--version"], [rust, "--version"], None
    service = ["--service", "benchmark"]
    for label, command, count in [
        ("agent-autofill-server", [server], 0),
        ("agent-autofill-server", [server], 50),
        ("agent-autofill serve", [cli, "serve"], 0),
    ]:
        data = "".join(
            json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": {}}) + "\n"
            for i, method in enumerate(["initialize", "tools/list"] + ["ping"] * count, 1)
        )
        scenario = f"{label}: MCP init + tools/list"
        if count:
            scenario += f" + {count} pings"
        yield scenario, [*command, *service], [rust, "serve", *service], data


def validate(cmd, data, output):
    name = Path(cmd[0]).name
    if data is None:
        if cmd[-1] == "--help":
            valid = output.startswith(f"usage: {name} ") and "serve" in output
        else:
            valid = output.startswith(f"{name} {__version__}\n{ATTRIBUTION}\nLicense: AGPL-3.0-only")
        if not valid:
            raise ValueError(f"Unexpected {name} {cmd[-1]} output")
        return

    replies = [json.loads(line) for line in output.splitlines()]
    if len(replies) != data.count("\n"):
        raise ValueError(f"Wrong {name} response count")
    for i, frame in enumerate(replies, 1):
        if (not isinstance(frame, dict) or frame.get("jsonrpc") != "2.0"
                or type(frame.get("id")) is not int or frame["id"] != i
                or "error" in frame or not isinstance(frame.get("result"), dict)):
            raise ValueError(f"Invalid {name} response at position {i}")
        result = frame["result"]
        if i == 1:
            if (result.get("protocolVersion") != "2025-06-18"
                    or result.get("serverInfo") != {
                        "name": "agent-autofill", "title": ATTRIBUTION, "version": __version__,
                    } or result.get("capabilities") != {
                        key: {"listChanged": False} for key in ("tools", "resources", "prompts")
                    }):
                raise ValueError(f"Wrong {name} initialize result")
        elif result != ({"tools": core_tools()} if i == 2 else {}):
            raise ValueError(f"Wrong {name} result at position {i}")


def measure(cmd, data):
    start = time.perf_counter_ns()
    proc = subprocess.run(cmd, input=data, capture_output=True, text=True, cwd=ROOT, check=True)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    validate(cmd, data, proc.stdout)
    return elapsed


def main() -> None:
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Run with the Python venv containing the package console scripts.")
    scripts = Path(sysconfig.get_path("scripts"))
    print(f"Binary: {RUST_BIN.name} ({RUST_BIN.stat().st_size / (1024 * 1024):.2f} MiB)")
    print("Fresh processes, launch through exit (ms). First run separate from 15 later runs.")
    for label, py, rs, data in cases(scripts, RUST_BIN):
        samples: dict[str, list[float]] = {"Python": [], "Rust": []}
        commands = [("Python", py), ("Rust", rs)]
        for _ in range(16):
            for runtime, cmd in commands:
                samples[runtime].append(measure(cmd, data))
            commands.reverse()
        print(label)
        for runtime, (first, *later) in samples.items():
            print(f"  {runtime}: first {first:.3f}, median {statistics.median(later):.3f}, "
                  f"range {min(later):.3f}–{max(later):.3f}")
        python_ms, rust_ms = samples["Python"], samples["Rust"]
        print(f"  Python/Rust: first {python_ms[0] / rust_ms[0]:.2f}x, "
              f"later medians {statistics.median(python_ms[1:]) / statistics.median(rust_ms[1:]):.2f}x")


if __name__ == "__main__":
    main()
