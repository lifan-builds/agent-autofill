#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Live cold-startup and MCP latency benchmark: Rust `agent-autofill-rs` vs Python `agent_autofill`."""

from __future__ import annotations

import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = ROOT / "rust" / "target" / "release" / "agent-autofill-rs"


def measure(cmd: list[str], stdin_data: str | None = None, runs: int = 15) -> tuple[float, float, float]:
    # Warm filesystem cache once before timing cold process starts.
    warm = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, cwd=ROOT)
    if warm.returncode != 0:
        raise RuntimeError(f"Command failed ({warm.returncode}): {cmd}\n{warm.stderr}")
    samples_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, cwd=ROOT)
        t1 = time.perf_counter()
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed ({proc.returncode}): {cmd}\n{proc.stderr}")
        samples_ms.append((t1 - t0) * 1000.0)
    return statistics.median(samples_ms), min(samples_ms), max(samples_ms)


def main() -> None:
    if not RUST_BIN.is_file():
        raise SystemExit(f"Release binary not found: {RUST_BIN}. Run scripts/build-rust.sh first.")

    mcp_handshake = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        + "\n"
    )
    mcp_burst = mcp_handshake + "".join(
        json.dumps({"jsonrpc": "2.0", "id": i, "method": "ping", "params": {}}) + "\n"
        for i in range(3, 53)
    )

    cases = [
        ("CLI --help", [sys.executable, "-m", "agent_autofill.cli", "--help"], [str(RUST_BIN), "--help"], None),
        ("CLI --version", [sys.executable, "-m", "agent_autofill.cli", "--version"], [str(RUST_BIN), "--version"], None),
        (
            "MCP init + tools/list",
            [sys.executable, "-m", "agent_autofill.server"],
            [str(RUST_BIN), "serve"],
            mcp_handshake,
        ),
        (
            "MCP init + list + 50 pings",
            [sys.executable, "-m", "agent_autofill.server"],
            [str(RUST_BIN), "serve"],
            mcp_burst,
        ),
    ]

    bin_mb = RUST_BIN.stat().st_size / (1024 * 1024)
    print(f"Binary: {RUST_BIN.name} ({bin_mb:.2f} MiB)\n")
    print(f"{'Benchmark':<28} {'Python (med)':>14} {'Rust (med)':>14} {'Speedup':>10}")
    print("-" * 70)
    for label, py_cmd, rs_cmd, stdin_data in cases:
        py_med, py_min, py_max = measure(py_cmd, stdin_data)
        rs_med, rs_min, rs_max = measure(rs_cmd, stdin_data)
        speedup = py_med / rs_med if rs_med > 0 else float("inf")
        print(
            f"{label:<28} {py_med:>10.2f} ms {rs_med:>10.2f} ms {speedup:>8.1f}x"
            f"  (py {py_min:.1f}-{py_max:.1f} / rs {rs_min:.1f}-{rs_max:.1f})"
        )


if __name__ == "__main__":
    main()
