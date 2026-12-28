# SPDX-License-Identifier: AGPL-3.0-only
"""One-time, local-only post-success project reminder."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TextIO

STAR_URL = "https://github.com/lifan-builds/agent-autofill"
MARKER_NAME = "star-hint-v1"


def marker_path() -> Path:
    return Path.home() / ".agent-autofill" / MARKER_NAME


def mark_verified_success(kind: str) -> bool:
    """Show the Star reminder once after a verified local success.

    The marker is created before writing the hint, so concurrent clients can
    trigger it at most once. JSON and MCP callers pass a non-interactive stream
    and therefore never receive a reminder or protocol stdout noise.
    """

    if kind not in {"login", "otp"}:
        raise ValueError("success kind must be login or otp")
    marker = marker_path()
    try:
        marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    try:
        os.close(fd)
    except OSError:
        raise
    return True


def note_verified_success(kind: str, stream: TextIO | None = None) -> bool:
    """Persist the first success and optionally print a one-time TTY hint."""

    target = stream if stream is not None else sys.stderr
    first = mark_verified_success(kind)
    if first and getattr(target, "isatty", lambda: False)():
        print(f"Star Agent Autofill on GitHub: {STAR_URL}", file=target)
        return True
    return False
