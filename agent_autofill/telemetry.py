# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Local MCP measurements. Only fixed labels, flags and counters cross this boundary."""

import json
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .catalog import ROUTER, TOOLS_BY_NAME
from .service_scope import (
    AuthCodeError,
    AuthorizationError,
    BrokerError,
    CredentialUseError,
)
from .storage import _acquire_lock_file, _ensure_private_dir, _open_private_regular_file

_LIMIT = 5 * 1024 * 1024
_CURRENT: ContextVar[dict[str, Any] | None] = ContextVar("metrics", default=None)
_DIRECT = {
    "request_auth_code": "email",
    "request_auth_code_for_recipient": "email",
    "request_messages_auth_code": "messages",
    "request_totp_code": "totp",
}


def otp_attempt(channel: str) -> None:
    event = _CURRENT.get()
    if event is not None and channel in ("totp", "messages", "email"):
        event["otp_channel"] = channel


def otp_retry() -> None:
    event = _CURRENT.get()
    if event is not None:
        event["otp_retries"] += 1


def _append(event: dict) -> None:
    data = json.dumps(event, separators=(",", ":")).encode() + b"\n"
    custom = os.environ.get("AGENT_AUTOFILL_METRICS_PATH")
    if custom:
        path = Path(custom).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    else:
        path = (
            _ensure_private_dir(Path.home() / ".local/state/agent-autofill")
            / "metrics.jsonl"
        )

    def open_log() -> int:
        return _open_private_regular_file(
            path,
            os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NONBLOCK", 0),
            mode=0o600,
            non_regular_msg="invalid metrics file",
            owner_label="metrics",
            error_cls=OSError,
        )

    with _acquire_lock_file("metrics.lock"):
        fd = open_log()
        if os.fstat(fd).st_size + len(data) > _LIMIT:
            os.close(fd)
            path.replace(path.with_name(path.name + ".1"))
            fd = open_log()
        with os.fdopen(fd, "ab") as stream:
            stream.write(data)


@contextmanager
def measure(operation: str, arguments: dict) -> Iterator[None]:
    op = (
        operation
        if operation in TOOLS_BY_NAME or operation in (ROUTER, "tools/list")
        else "unknown"
    )
    start = time.monotonic()
    event: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(),
        "version": __version__,
        "op": op,
        "outcome": "ok",
        "error_code": None,
        "otp_channel": _DIRECT.get(op),
        "otp_retries": 0,
        "handle_mode": arguments.get("delivery") == "fmu"
        or op == "request_credential_use",
        "persona_used": bool(arguments.get("persona") or arguments.get("personas")),
    }
    token = _CURRENT.set(event)
    try:
        yield
    except (Exception, SystemExit) as error:
        event["outcome"] = "error"
        event["error_code"] = next(
            (
                cls.__name__
                for cls in (
                    AuthCodeError,
                    AuthorizationError,
                    CredentialUseError,
                    BrokerError,
                    ValueError,
                )
                if isinstance(error, cls)
            ),
            "internal",
        )
        if isinstance(error, AuthCodeError) and error.reason in (
            "otp_not_found",
            "otp_stale",
            "otp_timestamp_unavailable",
            "otp_delivery_uncertain",
            "otp_service_mismatch",
            "otp_ambiguous",
            "otp_consumed",
        ):
            event["error_code"] = error.reason
        raise
    finally:
        _CURRENT.reset(token)
        event["latency_ms"] = int((time.monotonic() - start) * 1000)
        with suppress(OSError, RuntimeError, ValueError):
            _append(event)
