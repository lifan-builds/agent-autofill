# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
import runpy
from pathlib import Path

import pytest

from agent_autofill import ATTRIBUTION, __version__
from agent_autofill.catalog import core_tools

bench = runpy.run_path(str(Path(__file__).parents[2] / "scripts/bench-rust-vs-python.py"))


def test_benchmark_uses_console_scripts_and_rejects_successful_noops(tmp_path):
    cases = list(bench["cases"](tmp_path, tmp_path / "agent-autofill-rs"))
    assert [cmd for _, cmd, _, _ in cases] == [
        [tmp_path / "agent-autofill", "--help"],
        [tmp_path / "agent-autofill", "--version"],
        [tmp_path / "agent-autofill-server"],
        [tmp_path / "agent-autofill-server"],
    ]
    for _, py, rust, data in cases:
        for cmd in (py, rust):
            for output in ("", "unrelated output"):
                with pytest.raises(ValueError):
                    bench["validate"](cmd, data, output)


@pytest.mark.parametrize("index, count", [(2, 2), (3, 52)])
def test_benchmark_checks_every_ordered_response(tmp_path, index, count):
    _, cmd, _, data = list(bench["cases"](tmp_path, tmp_path / "agent-autofill-rs"))[index]
    results = [
        {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "agent-autofill", "title": ATTRIBUTION, "version": __version__},
            "capabilities": {
                key: {"listChanged": False} for key in ("tools", "resources", "prompts")
            },
        },
        {"tools": core_tools()},
    ] + [{}] * (count - 2)
    frames = [{"jsonrpc": "2.0", "id": i, "result": r} for i, r in enumerate(results, 1)]

    def check(rows):
        bench["validate"](cmd, data, "\n".join(map(json.dumps, rows)))

    check(frames)
    for invalid in (
        frames[:-1], frames + frames[:1], frames[::-1],
        [frames[0] | {"id": True}, *frames[1:]],
        [frames[0] | {"result": {}}, *frames[1:]],
        [frames[0], frames[1] | {"result": {"tools": []}}, *frames[2:]],
        [*frames[:-1], frames[-1] | {"error": {}}],
        [*frames[:-1], frames[-1] | {"result": {"unexpected": 1}}],
    ):
        with pytest.raises(ValueError):
            check(invalid)
