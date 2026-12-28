# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import pytest

from agent_autofill import star_hint


@pytest.fixture(autouse=True)
def isolated_star_hint_marker(monkeypatch, tmp_path_factory):
    """Keep tests from consuming (or depending on) the real once-per-machine marker."""
    marker = tmp_path_factory.mktemp("star-hint") / star_hint.MARKER_NAME
    monkeypatch.setattr(star_hint, "marker_path", lambda: marker)
