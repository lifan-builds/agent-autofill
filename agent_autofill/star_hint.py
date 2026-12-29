# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""One-time, local-only reminder shown after the first verified success."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TextIO

STAR_URL = "https://github.com/lifan-builds/agent-autofill"
MARKER_NAME = "star-hint-v1"


def marker_path() -> Path:
    return Path.home() / ".agent-autofill" / MARKER_NAME


def note_verified_success(kind: str, stream: TextIO | None = None) -> bool:
    """Print a one-line Star hint to an interactive stderr on the first verified success.

    ``kind`` is ``login`` (a one-time handle was consumed by the paired browser
    fill) or ``otp`` (a one-time code was issued). Non-interactive callers, such
    as MCP stdio servers, CI, and piped CLI output, get nothing and do not
    consume the marker, so the hint waits for a human-visible terminal. The
    marker is created atomically before printing, so concurrent processes emit
    at most one hint and it never repeats once the marker exists. Only stderr is
    used: stdout carries CLI results and the MCP JSON-RPC stream.
    """

    if kind not in {"login", "otp"}:
        raise ValueError("success kind must be login or otp")
    target = stream if stream is not None else sys.stderr
    isatty = getattr(target, "isatty", None)
    if target is None or getattr(target, "closed", False) or not callable(isatty):
        return False
    try:
        if not isatty():
            return False
    except (OSError, ValueError):
        return False
    marker = marker_path()
    try:
        if marker.parent.is_symlink():
            return False
        marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if marker.parent.is_symlink():
            return False
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if os.name != "nt":
            flags |= os.O_NOFOLLOW
        os.close(os.open(marker, flags, 0o600))
        print(f"Star Agent Autofill on GitHub: {STAR_URL}", file=target)
    except (OSError, ValueError):
        return False
    return True
