# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""One-use, exact-origin handoff to the local browser bridge."""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .service_scope import AuthCodeError, BrokerError, _normal_text, _normalize_origin


def validate_delivery(delivery: str, target: str | None, purpose: str | None) -> None:
    if delivery == "direct":
        return
    if delivery != "fmu":
        raise BrokerError("delivery must be direct or fmu")
    _normal_text(purpose, "purpose")
    if not _normalize_origin(target).startswith(("https://", "http://")):
        raise BrokerError("fmu requires a web origin")


def _verify_peer(peer: socket.socket) -> None:
    if sys.platform == "darwin":
        # LOCAL_PEERCRED returns struct xucred (version, effective UID, ...).
        cred = peer.getsockopt(0, 1, 80)
        uid = struct.unpack_from("=II", cred)[1]
    elif sys.platform.startswith("linux"):
        uid = struct.unpack(
            "=iII", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )[1]
    else:
        raise BrokerError("local peer verification is unavailable")
    if uid != os.geteuid():
        raise BrokerError("local peer rejected")


def _connect_local(peer: socket.socket) -> None:
    path = Path.home() / ".local/state/agent-autofill/broker.sock"
    peer.settimeout(3)
    try:
        peer.connect(str(path))
    except (FileNotFoundError, ConnectionRefusedError):
        binary = Path.home() / ".local/bin/agent-autofill-rs"
        subprocess.run(
            [
                str(binary) if binary.exists() else "agent-autofill-rs",
                "daemon",
                "ensure",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
        peer.connect(str(path))
    meta = path.lstat()
    if (
        not stat.S_ISSOCK(meta.st_mode)
        or meta.st_mode & 0o077
        or meta.st_uid != os.geteuid()
    ):
        raise BrokerError("invalid broker socket")
    _verify_peer(peer)


def _local_supports_stable_ax_replay(*, spawn: bool) -> bool:
    if os.name == "nt":
        return True
    path = Path.home() / ".local/state/agent-autofill/broker.sock"
    if not spawn:
        try:
            meta = path.lstat()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if (
            not stat.S_ISSOCK(meta.st_mode)
            or meta.st_mode & 0o077
            or meta.st_uid != os.geteuid()
        ):
            return False
    try:
        peer = socket.socket(socket.AF_UNIX)
    except OSError:
        return False
    with peer:
        try:
            if spawn:
                _connect_local(peer)
            else:
                peer.settimeout(3)
                try:
                    peer.connect(str(path))
                except (FileNotFoundError, ConnectionRefusedError):
                    return True
                _verify_peer(peer)
            peer.sendall(b"GET /v1/health HTTP/1.1\r\n\r\n")
            response = http.client.HTTPResponse(peer)
            response.begin()
            if response.status != 200:
                return False
            health = json.loads(response.read())
            return health.get("stable_ax_replay") is True
        except (OSError, subprocess.SubprocessError, http.client.HTTPException, ValueError, BrokerError):
            return False


def _issue_local(
    origin: str, values: dict[str, Any], claim: Callable[[], None] | None
) -> dict[str, Any]:
    try:
        peer = socket.socket(socket.AF_UNIX)
    except OSError:
        raise BrokerError("local broker unavailable") from None
    with peer:
        try:
            _connect_local(peer)
        except (OSError, subprocess.SubprocessError):
            raise BrokerError("local broker unavailable") from None
        data = json.dumps({"target_origin": origin, "values": values}).encode()
        if claim:
            claim()
        try:
            peer.sendall(
                f"POST /v1/issue-local HTTP/1.1\r\nContent-Length: {len(data)}\r\n\r\n".encode()
                + data
            )
            response = http.client.HTTPResponse(peer)
            response.begin()
            if response.status == 200:
                result = json.loads(response.read())
                handle = result["handle"]
                if isinstance(handle, str) and re.fullmatch(r"afh_v1_[0-9a-f]{64}", handle):
                    return {"handle": handle, "fields": list(values), "expires_in": 60}
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            pass
    if claim:
        raise AuthCodeError(
            "otp_delivery_uncertain",
            "The local broker did not confirm delivery. This code remains consumed",
            "Check the current verification state before requesting another code",
        )
    raise BrokerError("local broker unavailable")


class Handles:
    """Persistent MCP sessions share the native queue. Embedded brokers own their queue."""

    def __init__(self, shared: bool = False) -> None:
        self.shared = shared
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[str, float, bytearray]] = {}

    def supports_stable_ax_replay(self, *, delivery: str) -> bool:
        if not self.shared:
            return True
        return _local_supports_stable_ax_replay(spawn=(delivery == "fmu"))

    def issue(
        self, target: str, values: dict[str, Any], *, claim: Callable[[], None] | None = None
    ) -> dict[str, Any]:
        origin = _normalize_origin(target)
        if self.shared:
            return _issue_local(origin, values, claim)
        if claim:
            claim()
        handle = "afh_v1_" + secrets.token_urlsafe(32)
        with self._lock:
            now = time.monotonic()
            for key, (_, expiry, data) in list(self._pending.items()):
                if now >= expiry:
                    data[:] = bytes(len(data))
                    del self._pending[key]
            self._pending[handle] = (
                origin,
                now + 60,
                bytearray(json.dumps(values), "utf8"),
            )
        return {"handle": handle, "fields": list(values), "expires_in": 60}

    def redeem(
        self, handle: str, target_origin: str, document_origin: str
    ) -> dict[str, Any]:
        with self._lock:
            entry = self._pending.get(handle)
            if not entry:
                raise BrokerError("handle_consumed")
            origin, expiry, data = entry
            if target_origin != origin or document_origin != origin:
                raise BrokerError("origin_mismatch")
            del self._pending[handle]
            try:
                if time.monotonic() >= expiry:
                    raise BrokerError("handle_expired")
                return json.loads(data)
            finally:
                data[:] = bytes(len(data))
