# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""RFC 6238. Only a live request waits for the next time step."""

import base64
import binascii
import hmac
import time
from urllib.parse import parse_qsl, urlsplit

from .service_scope import BrokerError


def parse_totp(uri: str) -> tuple[bytes, str, int, int]:
    try:
        url = urlsplit(uri)
        pairs = parse_qsl(url.query, keep_blank_values=True)
        params = dict(pairs)
        if (
            url.scheme != "otpauth"
            or url.netloc != "totp"
            or not url.path.strip("/")
            or url.fragment
            or len(params) != len(pairs)
        ):
            raise ValueError
        algorithm = params.get("algorithm", "SHA1").lower()
        digits = int(params.get("digits", "6"))
        period = int(params.get("period", "30"))
        if (
            algorithm not in {"sha1", "sha256", "sha512"}
            or digits not in (6, 7, 8)
            or period not in (30, 60)
        ):
            raise ValueError
        secret = params["secret"].upper()
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        if not key or base64.b32encode(key).decode().rstrip("=") != secret.rstrip("="):
            raise ValueError
        return key, algorithm, digits, period
    except (KeyError, ValueError, binascii.Error):
        raise BrokerError("invalid TOTP configuration") from None


def generate_totp(uri: str, *, timestamp: float | None = None) -> str:
    key, algorithm, digits, period = parse_totp(uri)
    if timestamp is None:
        timestamp = time.time()
        remaining = period - timestamp % period
        if remaining <= 3:
            time.sleep(remaining)
            timestamp = time.time()
    counter = (int(timestamp) // period).to_bytes(8, "big")
    mac = hmac.digest(key, counter, algorithm)
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)
