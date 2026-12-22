# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Safe Chrome cold-start and Password Manager import helpers.

Structured profile data is read without mutation. Password Manager imports
require explicit approval, use the macOS Chrome Safe Storage key, and seal
decrypted values immediately in the broker; plaintext passwords never enter
metadata listings, audits, or diagnostics.
"""

import csv
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .models import now_iso
from .service import Broker, BrokerError, _normalize_origin
from .service_scope import _registrable_domain


class ChromeImportError(RuntimeError):
    def __init__(self, message: str, *, reason: str = "chrome_import_error"):
        self.reason = reason
        super().__init__(message)


_CHROME_SAFE_STORAGE_SERVICE = "Chrome Safe Storage"
_CHROME_SAFE_STORAGE_ACCOUNT = "Chrome"
_CHROME_PASSWORD_PREFIXES = (b"v10", b"v11")


def default_profile(root: str | Path | None = None) -> Path:
    """Resolve Chrome's single supported profile: ``Default``.

    ``root`` may be either the Chrome user-data directory or an explicit
    ``Default`` directory.  A named secondary profile is rejected instead of
    being silently used.  This keeps onboarding deterministic and prevents a
    profile containing another person's data from being imported by accident.
    """

    if root is not None:
        candidate = Path(root).expanduser()
        if candidate.name == "Default":
            profile = candidate
        else:
            if candidate.name.startswith("Profile "):
                raise ChromeImportError(
                    "Only Chrome's Default profile is supported; select the Default profile"
                )
            profile = candidate / "Default"
    elif platform.system() == "Darwin":
        profile = Path.home() / "Library/Application Support/Google/Chrome/Default"
    elif platform.system() == "Windows":
        profile = Path.home() / "AppData/Local/Google/Chrome/User Data/Default"
    else:
        profile = Path.home() / ".config/google-chrome/Default"
        if not profile.is_dir():
            profile = Path.home() / ".config/chromium/Default"
    if not profile.is_dir():
        raise ChromeImportError(
            "Chrome Default profile was not found; open Chrome once and retry"
        )
    return profile


def _require_default_profile(profile_dir: str | Path) -> Path:
    """Validate an explicit profile path before touching any Chrome data."""

    profile = Path(profile_dir).expanduser()
    if not (profile.name == "Default" or re.fullmatch(r"Profile \d+", profile.name)):
        raise ChromeImportError(
            "Only Chrome's Default or numbered Profile directories are supported; select Default or Profile N"
        )
    if not profile.is_dir():
        raise ChromeImportError(f"Chrome Default profile directory not found: {profile}")
    return profile


def _opaque_hash_id(*parts: str) -> str:
    digest = hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:24]
    return "_".join(digest[index : index + 4] for index in range(0, 24, 4))


def _credential_name(hostname: str) -> str:
    return hostname if not re.search(r"\d{8,}", hostname) else "Chrome login"


def discover_profiles(root: str | Path | None = None) -> list[Path]:
    if root:
        bases = [Path(root)]
    elif platform.system() == "Darwin":
        bases = [Path.home() / "Library/Application Support/Google/Chrome"]
    elif platform.system() == "Windows":
        bases = [Path.home() / "AppData/Local/Google/Chrome/User Data"]
    else:
        bases = [
            Path.home() / ".config/google-chrome",
            Path.home() / ".config/chromium",
        ]
    for base in bases:
        if base.exists():
            profiles = [
                p
                for p in base.iterdir()
                if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))
            ]
            return sorted(profiles, key=lambda p: (p.name != "Default", p.name))
    return []


def _snapshot(path: Path):
    if not path.exists():
        raise ChromeImportError(f"Chrome data file not found: {path}")
    with tempfile.NamedTemporaryFile(
        prefix="agent-autofill-chrome-", suffix=".db", delete=False
    ) as tmp:
        snapshot = Path(tmp.name)
    try:
        shutil.copy2(path, snapshot)
    except OSError:
        snapshot.unlink(missing_ok=True)
        raise
    return snapshot


def _columns(db, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"pragma table_info({table})")}


def read_autofill(profile_dir: str | Path) -> list[dict]:
    profile_dir = _require_default_profile(profile_dir)
    data_path = profile_dir / "Web Data"
    if not data_path.exists():
        return []
    snapshot = _snapshot(data_path)
    db = None
    try:
        db = sqlite3.connect(snapshot)
        if "autofill" not in {
            r[0]
            for r in db.execute("select name from sqlite_master where type='table'")
        }:
            return []
        cols = _columns(db, "autofill")
        if not {"name", "value"}.issubset(cols):
            return []
        count = "count" if "count" in cols else "1"
        return [
            {"name": row[0], "value": row[1], "count": row[2]}
            for row in db.execute(
                f"select name,value,{count} from autofill where value is not null and value != ''"
            )
        ]
    finally:
        try:
            if db is not None:
                db.close()
        finally:
            snapshot.unlink(missing_ok=True)


def read_login_metadata(profile_dir: str | Path) -> list[dict]:
    profile_dir = _require_default_profile(profile_dir)
    data_path = profile_dir / "Login Data"
    if not data_path.exists():
        return []
    snapshot = _snapshot(data_path)
    db = None
    try:
        db = sqlite3.connect(snapshot)
        tables = {
            r[0]
            for r in db.execute("select name from sqlite_master where type='table'")
        }
        if "logins" not in tables:
            return []
        cols = _columns(db, "logins")
        selected = [
            c
            for c in ("origin_url", "action_url", "username_value", "date_last_used")
            if c in cols
        ]
        if not selected:
            return []
        query = "select " + ",".join(selected) + " from logins"
        return [
            dict(zip(selected, row))
            | {"has_encrypted_password": "password_value" in cols}
            for row in db.execute(query)
        ]
    finally:
        try:
            if db is not None:
                db.close()
        finally:
            snapshot.unlink(missing_ok=True)


_CHROME_SAFE_STORAGE_TIMEOUT_SECONDS = 60.0


def _macos_safe_storage_password(timeout: float | None = None) -> str:
    """Read Chrome's encryption secret from the macOS credential store."""

    effective_timeout = (
        _CHROME_SAFE_STORAGE_TIMEOUT_SECONDS if timeout is None else float(timeout)
    )
    if platform.system() == "Darwin":
        try:
            result = subprocess.run(
                [
                    "security",
                    "find-generic-password",
                    "-s",
                    _CHROME_SAFE_STORAGE_SERVICE,
                    "-a",
                    _CHROME_SAFE_STORAGE_ACCOUNT,
                    "-w",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise ChromeImportError(
                f"Timed out after {int(effective_timeout)}s waiting for macOS Keychain "
                "approval for Chrome Safe Storage; no passwords were imported. "
                "Retry when ready to respond to the prompt.",
                reason="keychain_timeout",
            ) from exc
        except OSError as exc:
            raise ChromeImportError(
                "Chrome Safe Storage is unavailable; unlock macOS Keychain and retry",
                reason="keychain_unavailable",
            ) from exc
        value = result.stdout.rstrip("\r\n") if result.returncode == 0 else ""
        if value:
            return value
        stderr_lower = (result.stderr or "").lower()
        if (
            result.returncode == 128
            or "user canceled" in stderr_lower
            or "user cancelled" in stderr_lower
            or "-128" in stderr_lower
        ):
            raise ChromeImportError(
                "Chrome Safe Storage Keychain request was cancelled (OSStatus -128); "
                "no passwords were imported. Retry when ready.",
                reason="keychain_cancelled",
            )
        if result.returncode == 44 or "could not be found" in stderr_lower:
            raise ChromeImportError(
                "Chrome Safe Storage Keychain item was not found; open Chrome once "
                "or verify your login Keychain and retry.",
                reason="keychain_item_not_found",
            )
        raise ChromeImportError(
            "Chrome Safe Storage is unavailable; unlock macOS Keychain and retry",
            reason="keychain_unavailable",
        )

    try:
        import keyring

        keychain_value = keyring.get_password(
            _CHROME_SAFE_STORAGE_SERVICE, _CHROME_SAFE_STORAGE_ACCOUNT
        )
    except Exception as exc:
        raise ChromeImportError(
            "Chrome Safe Storage is unavailable; unlock macOS Keychain and retry",
            reason="keychain_unavailable",
        ) from exc
    if not isinstance(keychain_value, str) or not keychain_value:
        raise ChromeImportError(
            "Chrome Safe Storage is unavailable; unlock macOS Keychain and retry",
            reason="keychain_unavailable",
        )
    return keychain_value


def _macos_chrome_key(safe_storage_password: str) -> bytes:
    """Derive the legacy macOS Chrome Login Data AES key."""

    if not isinstance(safe_storage_password, str) or not safe_storage_password:
        raise ChromeImportError("Chrome Safe Storage returned an invalid key")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=16,
        salt=b"saltysalt",
        iterations=1003,
    )
    return kdf.derive(safe_storage_password.encode("utf-8"))


def _decrypt_macos_password(value: object, key: bytes) -> str:
    """Decrypt a supported Chrome v10/v11 Login Data password value."""

    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, bytes) and value.startswith(b"v20"):
        raise ChromeImportError(
            "Chrome v20 / Passkey password encryption is unsupported (fail-closed); "
            "no plaintext was written",
            reason="unsupported_encryption",
        )
    if not isinstance(value, bytes) or not value.startswith(_CHROME_PASSWORD_PREFIXES):
        raise ChromeImportError(
            "Chrome password encryption is unsupported (fail-closed); "
            "export passwords from Chrome and retry",
            reason="unsupported_encryption",
        )
    ciphertext = value[3:]
    if not ciphertext or len(ciphertext) % 16:
        raise ChromeImportError("Chrome password data is malformed")
    try:
        decryptor = Cipher(
            algorithms.AES(key), modes.CBC(b" " * 16)
        ).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
        result = plaintext.decode("utf-8")
    except Exception as exc:
        raise ChromeImportError(
            "Chrome password data could not be decrypted with Safe Storage"
        ) from exc
    if not result:
        raise ChromeImportError("Chrome password data is empty")
    return result


def _profile_source_id(profile_dir: str | Path) -> str:
    digest = hashlib.sha256(
        ("chrome-profile\0" + str(Path(profile_dir).resolve())).encode("utf-8")
    ).hexdigest()[:24]
    return "chrome_profile_" + "_".join(digest[i : i + 4] for i in range(0, 24, 4))


def _read_chrome_passwords(
    profile_dir: str | Path, safe_storage_password: str | None = None
) -> list[dict]:
    """Read and decrypt Chrome passwords into short-lived process memory.

    The caller must write each result immediately to the encrypted broker. The
    returned dictionaries are never suitable for metadata listings or audit
    rows because they contain a plaintext password.
    """

    profile_path = _require_default_profile(profile_dir)
    data_paths = [
        profile_path / "Login Data",
        profile_path / "Login Data For Account",
    ]
    data_paths = [path for path in data_paths if path.exists()]
    if not data_paths:
        return []
    key = _macos_chrome_key(
        safe_storage_password
        if safe_storage_password is not None
        else _macos_safe_storage_password()
    )
    result = []
    source_profile_id = _profile_source_id(profile_dir)
    for data_path in data_paths:
        snapshot = _snapshot(data_path)
        db: sqlite3.Connection | None = None
        try:
            db = sqlite3.connect(snapshot)
            tables = {
                row[0]
                for row in db.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
            if "logins" not in tables:
                continue
            columns = _columns(db, "logins")
            required = {"origin_url", "username_value", "password_value"}
            if not required.issubset(columns):
                raise ChromeImportError(
                    "Chrome Login Data schema is unsupported; export passwords from Chrome and retry"
                )
            rows = db.execute(
                "select origin_url, username_value, password_value from logins "
                "where origin_url is not null and origin_url != '' "
                "and password_value is not null and length(password_value) > 3"
            ).fetchall()
            for origin_url, username, encrypted in rows:
                if not isinstance(origin_url, str) or not origin_url.strip():
                    continue
                try:
                    parsed = urlparse(origin_url)
                    hostname = parsed.hostname
                    _ = parsed.port
                except ValueError:
                    continue
                if parsed.scheme not in {"http", "https"} or not hostname:
                    continue
                result.append(
                    {
                        "origin": origin_url,
                        "hostname": hostname.lower(),
                        "username": username if isinstance(username, str) else "",
                        "password": _decrypt_macos_password(encrypted, key),
                        "source_profile_id": source_profile_id,
                    }
                )
        except ChromeImportError:
            raise
        except (sqlite3.Error, OSError) as exc:
            raise ChromeImportError(
                "Chrome Login Data could not be read; close Chrome and retry"
            ) from exc
        finally:
            if db is not None:
                db.close()
            snapshot.unlink(missing_ok=True)
    return result


def import_chrome_password_manager(
    profile_dir: str | Path,
    broker: Broker,
    *,
    approved: bool = False,
    safe_storage_password: str | None = None,
) -> int:
    """Import Chrome Password Manager entries after explicit local approval.

    Passwords are decrypted only in memory, then sealed by ``Broker``. The
    broker exposes them later only through its existing authenticated,
    origin/purpose-scoped credential operations.
    """

    result = sync_chrome_password_manager(
        profile_dir,
        broker,
        approved=approved,
        safe_storage_password=safe_storage_password,
    )
    return result["added"] + result["updated"]


def _chrome_credential_id(item: dict) -> str:
    return _opaque_hash_id(item["origin"], item["username"])


def _revision_time(item: dict) -> str:
    """Normalize export timestamps and Chrome microseconds since 1601 to UTC."""
    value = item.get("date_last_used") or item.get("updated_at")
    if not value:
        return ""
    if isinstance(value, (int, float)) or str(value).isdecimal():
        n = float(value)
        if n > 10**16:
            stamp = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=n)
        else:
            stamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=n / 1000 if n > 10**11 else n)
    else:
        stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp.astimezone(UTC).isoformat(timespec="microseconds")


def _account_scope(item: dict) -> tuple:
    parsed = urlparse(item["origin"])
    host = parsed.hostname or ""
    user = item["username"].strip()
    if "@" in user:
        user = user.casefold()
    return parsed.scheme, _registrable_domain(host) or host, parsed.port, user


def _deduplicate_logins(items: list[dict]) -> dict[str, dict]:
    """Prefer the latest exact account revision. Never merge different sibling secrets."""
    revisions: dict[str, dict] = {}
    for item in items:
        key = _chrome_credential_id(item)
        stamp = _revision_time(item)
        if stamp:
            item = dict(item, date_last_used=stamp)
        prior = revisions.get(key)
        if prior:
            prior_stamp = prior.get("date_last_used") or ""
            if prior_stamp > stamp:
                continue
            if prior_stamp == stamp and any(prior.get(k) != item.get(k) for k in ("password", "totp_uri")):
                raise ChromeImportError("Conflicting login revisions need distinct dates")
        revisions[key] = item

    groups: dict[tuple, list[dict]] = {}
    for item in revisions.values():
        group = (*_account_scope(item), item["password"], item.get("totp_uri"))
        groups.setdefault(group, []).append(item)

    result: dict[str, dict] = {}
    for siblings in groups.values():
        # Prefer a shorter (usually apex) origin for equally recent copies.
        siblings.sort(key=lambda row: (len(row["origin"]), row["origin"]))
        winner = max(siblings, key=_revision_time)
        if len(siblings) > 1:
            links = dict.fromkeys(
                origin for row in siblings
                for origin in (row["origin"], *row.get("linked_origins", []))
            )
            links.pop(winner["origin"])
            winner = dict(winner, linked_origins=list(links))
        result[_chrome_credential_id(winner)] = winner
    return result


def _chrome_password_plan(profile_dir: str | Path, broker: Broker, items: list[dict]) -> dict:
    source_profile_id = _profile_source_id(profile_dir)
    source_by_id = _deduplicate_logins(items)
    existing = {}
    siblings: dict[tuple, list[dict]] = {}
    for metadata in _iter_all_credential_metadata(broker):
        provenance = metadata.get("provenance", {})
        if provenance.get("source") != "chrome-password-manager":
            continue
        if provenance.get("source_profile_id") == source_profile_id:
            existing[metadata["credential_id"]] = metadata
        elif metadata["credential_id"] not in source_by_id:
            siblings.setdefault(_account_scope(metadata), []).append(metadata)
    # A previously synced profile owns its record and grants. Retain that ID
    # when another profile exports an identical login on a sibling host.
    for key, row in list(source_by_id.items()):
        for other in siblings.get(_account_scope(row), []):
            other_key = other["credential_id"]
            if other_key == key:
                continue
            prior = broker.store.get("credential", other_key)
            if prior and prior.get("password") == row["password"]:
                del source_by_id[key]
                break
    added = []
    updated = []
    unchanged = []
    for credential_id, item in source_by_id.items():
        stored = broker.store.get("credential", credential_id)
        if stored is None:
            added.append(credential_id)
            continue
        password = stored.get("password", "")
        saved_time = _revision_time({"date_last_used": stored.get("date_last_used")})
        stamp = _revision_time(item)
        if saved_time > stamp:
            unchanged.append(credential_id)
        elif (stamp == saved_time
              and set(item.get("linked_origins", ())) <= set(stored.get("linked_origins", ()))
              and isinstance(password, str) and hmac.compare_digest(
            password.encode("utf-8"), item["password"].encode("utf-8")
        )):
            unchanged.append(credential_id)
        else:
            updated.append(credential_id)
    stale = sorted(set(existing) - set(source_by_id))
    return {
        "source_profile_id": source_profile_id,
        "source_by_id": source_by_id,
        "processed_count": len(items),
        "unique_count": len(source_by_id),
        "added": added,
        "updated": updated,
        "unchanged": unchanged,
        "stale": stale,
    }


def preview_chrome_password_manager(
    profile_dir: str | Path,
    broker: Broker,
    *,
    safe_storage_password: str | None = None,
) -> dict:
    """Return a value-free Chrome credential reconciliation preview."""

    items = _read_chrome_passwords(profile_dir, safe_storage_password)
    plan = _chrome_password_plan(profile_dir, broker, items)
    source_by_id = plan["source_by_id"]
    existing_by_id = {}
    for metadata in _iter_all_credential_metadata(broker):
        provenance = metadata.get("provenance")
        if not isinstance(provenance, dict):
            continue
        if (
            provenance.get("source") == "chrome-password-manager"
            and provenance.get("source_profile_id") == plan["source_profile_id"]
        ):
            existing_by_id[metadata["credential_id"]] = metadata

    def metadata_for(credential_id: str) -> dict:
        item = source_by_id.get(credential_id) or existing_by_id.get(credential_id)
        if not item:
            return {"credential_id": credential_id}
        return {
            "credential_id": credential_id,
            "name": item.get("name")
            or _credential_name(item.get("hostname", "Chrome login")),
            "origin": item.get("origin", ""),
            "username": item.get("username", ""),
        }

    return {
        "status": "preview",
        "processed_count": plan["processed_count"],
        "unique_count": plan["unique_count"],
        "add_count": len(plan["added"]),
        "update_count": len(plan["updated"]),
        "unchanged_count": len(plan["unchanged"]),
        "stale_count": len(plan["stale"]),
        "added": [metadata_for(credential_id) for credential_id in plan["added"]],
        "updated": [
            metadata_for(credential_id) for credential_id in plan["updated"]
        ],
        "unchanged": [
            metadata_for(credential_id) for credential_id in plan["unchanged"]
        ],
        "stale": [metadata_for(credential_id) for credential_id in plan["stale"]],
    }


def sync_chrome_password_manager(
    profile_dir: str | Path,
    broker: Broker,
    *,
    approved: bool = False,
    remove_stale: bool = False,
    safe_storage_password: str | None = None,
) -> dict:
    """Reconcile Chrome credentials after explicit approval.

    Stale records are reported by default and removed only when the caller
    separately opts into ``remove_stale``.
    """

    if not approved:
        raise ChromeImportError(
            "Chrome Password Manager sync requires explicit approval"
        )
    items = _read_chrome_passwords(profile_dir, safe_storage_password)
    plan = _chrome_password_plan(profile_dir, broker, items)
    source_profile_id = plan["source_profile_id"]
    source_by_id = plan["source_by_id"]
    for credential_id in plan["added"] + plan["updated"]:
        item = source_by_id[credential_id]
        broker.put_credential(
            credential_id,
            _credential_name(item["hostname"]),
            item["origin"],
            item["username"],
            item["password"],
            allowed_origins=[item["origin"]],
            date_last_used=item.get("date_last_used"),
            linked_origins=item.get("linked_origins"),
            provenance={
                "source": "chrome-password-manager",
                "source_profile_id": source_profile_id,
            },
        )
    removed = 0
    if remove_stale:
        for credential_id in plan["stale"]:
            broker.delete_record("credential", credential_id)
            removed += 1
    return {
        "status": "complete",
        "processed_count": plan["processed_count"],
        "unique_count": plan["unique_count"],
        "added": len(plan["added"]),
        "updated": len(plan["updated"]),
        "unchanged": len(plan["unchanged"]),
        "stale": len(plan["stale"]),
        "removed": removed,
    }


def _detect_card_network(digits: str) -> str | None:
    if digits.startswith("4"):
        return "Visa"
    if len(digits) >= 2 and (
        "51" <= digits[:2] <= "55"
        or (len(digits) >= 4 and "2221" <= digits[:4] <= "2720")
    ):
        return "Mastercard"
    if digits.startswith(("34", "37")):
        return "American Express"
    if digits.startswith(("6011", "65")) or (
        len(digits) >= 3 and "644" <= digits[:3] <= "649"
    ):
        return "Discover"
    return None


def _chrome_card_record_id(source_profile_id: str, guid: str) -> str:
    return "chrome_card_" + _opaque_hash_id(source_profile_id, guid)


def _read_chrome_payment_cards(
    profile_dir: str | Path,
    safe_storage_password: str | None = None,
) -> tuple[list[dict], list[dict]]:
    """Read local encrypted Chrome cards in memory plus masked cloud-card metadata."""

    profile_path = _require_default_profile(profile_dir)
    data_path = profile_path / "Web Data"
    if not data_path.exists():
        return ([], [])
    snapshot = _snapshot(data_path)
    db: sqlite3.Connection | None = None
    local_cards: list[dict] = []
    masked_cloud_cards: list[dict] = []
    source_profile_id = _profile_source_id(profile_dir)
    try:
        db = sqlite3.connect(snapshot)
        tables = {
            row[0]
            for row in db.execute(
                "select name from sqlite_master where type='table'"
            )
        }
        cvc_by_guid: dict[str, bytes] = {}
        if "local_stored_cvc" in tables:
            cvc_cols = _columns(db, "local_stored_cvc")
            if {"guid", "value_encrypted"}.issubset(cvc_cols):
                for guid, enc_cvc in db.execute(
                    "select guid, value_encrypted from local_stored_cvc "
                    "where guid is not null and value_encrypted is not null"
                ).fetchall():
                    if isinstance(guid, str) and isinstance(
                        enc_cvc, (bytes, memoryview)
                    ):
                        cvc_by_guid[guid] = (
                            enc_cvc.tobytes()
                            if isinstance(enc_cvc, memoryview)
                            else enc_cvc
                        )

        postal_by_guid: dict[str, str] = {}
        if "address_type_tokens" in tables:
            at_cols = _columns(db, "address_type_tokens")
            if {"guid", "type", "value"}.issubset(at_cols):
                for addr_guid, raw_postal in db.execute(
                    "select guid, value from address_type_tokens "
                    "where type = 35 and guid is not null and value is not null"
                ).fetchall():
                    if (
                        isinstance(addr_guid, str)
                        and isinstance(raw_postal, str)
                        and addr_guid.strip()
                        and raw_postal.strip()
                    ):
                        postal_by_guid[addr_guid.strip()] = raw_postal.strip()

        if "credit_cards" in tables:
            cols = _columns(db, "credit_cards")
            required = {
                "guid",
                "name_on_card",
                "expiration_month",
                "expiration_year",
                "card_number_encrypted",
            }
            if required.issubset(cols):
                nick_expr = "nickname" if "nickname" in cols else "''"
                bill_expr = (
                    "billing_address_id" if "billing_address_id" in cols else "''"
                )
                rows = db.execute(
                    f"select guid, name_on_card, expiration_month, expiration_year, "
                    f"card_number_encrypted, {nick_expr}, {bill_expr} from credit_cards "
                    f"where card_number_encrypted is not null "
                    f"and length(card_number_encrypted) > 3"
                ).fetchall()
                if rows:
                    key = _macos_chrome_key(
                        safe_storage_password
                        if safe_storage_password is not None
                        else _macos_safe_storage_password()
                    )
                    for (
                        guid,
                        name_on_card,
                        exp_month,
                        exp_year,
                        enc_number,
                        nickname,
                        billing_addr_id,
                    ) in rows:
                        if not isinstance(guid, str) or not guid.strip():
                            continue
                        raw_pan = _decrypt_macos_password(enc_number, key)
                        digits = re.sub(r"[\s-]+", "", raw_pan)
                        if not re.fullmatch(r"\d{12,19}", digits):
                            continue
                        month_int = int(exp_month) if exp_month is not None else 0
                        year_int = int(exp_year) if exp_year is not None else 0
                        if not (1 <= month_int <= 12 and 2000 <= year_int <= 2199):
                            continue
                        month_str = f"{month_int:02d}"
                        year_str = f"{year_int:04d}"
                        cvc_str: str | None = None
                        if guid in cvc_by_guid and len(cvc_by_guid[guid]) > 3:
                            decrypted_cvc = _decrypt_macos_password(
                                cvc_by_guid[guid], key
                            ).strip()
                            if re.fullmatch(r"\d{3,4}", decrypted_cvc):
                                cvc_str = decrypted_cvc
                        clean_nick = (
                            nickname.strip()
                            if isinstance(nickname, str) and nickname.strip()
                            else None
                        )
                        billing_postal_code = (
                            postal_by_guid.get(billing_addr_id.strip())
                            if isinstance(billing_addr_id, str)
                            and billing_addr_id.strip()
                            else None
                        )
                        network = _detect_card_network(digits)
                        display_name = clean_nick or (
                            f"{network or 'Card'} ending in {digits[-4:]}"
                        )
                        local_cards.append(
                            {
                                "record_id": _chrome_card_record_id(
                                    source_profile_id, guid
                                ),
                                "guid": guid,
                                "display_name": display_name,
                                "nickname": clean_nick,
                                "cardholder_name": (
                                    name_on_card.strip()
                                    if isinstance(name_on_card, str)
                                    and name_on_card.strip()
                                    else None
                                ),
                                "billing_postal_code": billing_postal_code,
                                "card_number": digits,
                                "last4": digits[-4:],
                                "expiration_month": month_str,
                                "expiration_year": year_str,
                                "security_code": cvc_str,
                                "network": network,
                                "source_profile_id": source_profile_id,
                            }
                        )

        if "masked_credit_cards" in tables:
            mcols = _columns(db, "masked_credit_cards")
            if {"last_four", "exp_month", "exp_year"}.issubset(mcols):
                net_col = "network" if "network" in mcols else "''"
                nick_col = "nickname" if "nickname" in mcols else "''"
                issuer_col = "card_issuer_id" if "card_issuer_id" in mcols else "''"
                bank_col = "bank_name" if "bank_name" in mcols else "''"
                prod_col = (
                    "product_description" if "product_description" in mcols else "''"
                )
                for last4, em, ey, net, nick, issuer, bank_name, prod_desc in db.execute(
                    f"select last_four, exp_month, exp_year, {net_col}, "
                    f"{nick_col}, {issuer_col}, {bank_col}, {prod_col} "
                    f"from masked_credit_cards"
                ).fetchall():
                    if not isinstance(last4, str) or not re.fullmatch(
                        r"\d{4}", last4.strip()
                    ):
                        continue
                    clean_nick_m = (
                        nick.strip()
                        if isinstance(nick, str) and nick.strip()
                        else (
                            prod_desc.strip()
                            if isinstance(prod_desc, str) and prod_desc.strip()
                            else None
                        )
                    )
                    clean_issuer_m = (
                        bank_name.strip()
                        if isinstance(bank_name, str) and bank_name.strip()
                        else (
                            issuer.strip()
                            if isinstance(issuer, str) and issuer.strip()
                            else None
                        )
                    )
                    masked_cloud_cards.append(
                        {
                            "last4": last4.strip(),
                            "expiration_month": (
                                f"{int(em):02d}"
                                if em is not None and 1 <= int(em) <= 12
                                else None
                            ),
                            "expiration_year": (
                                f"{int(ey):04d}"
                                if ey is not None and 2000 <= int(ey) <= 2199
                                else None
                            ),
                            "network": (
                                net.strip()
                                if isinstance(net, str) and net.strip()
                                else None
                            ),
                            "nickname": clean_nick_m,
                            "issuer": clean_issuer_m,
                            "importable": False,
                            "reason": "Google Pay cloud-synced card stores only masked metadata locally; add once via agent-autofill payment-card-add",
                        }
                    )
    except ChromeImportError:
        raise
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise ChromeImportError(
            "Chrome Web Data could not be read; close Chrome and retry"
        ) from exc
    finally:
        if db is not None:
            db.close()
        snapshot.unlink(missing_ok=True)
    return (local_cards, masked_cloud_cards)


def preview_chrome_payment_cards(
    profile_dir: str | Path,
    broker: Broker,
    *,
    safe_storage_password: str | None = None,
) -> dict:
    """Return a value-free preview of local Chrome payment cards and cloud-masked cards."""

    local_cards, masked_cloud_cards = _read_chrome_payment_cards(
        profile_dir, safe_storage_password
    )
    added = []
    updated = []
    unchanged = []
    for item in local_cards:
        rid = item["record_id"]
        summary = {
            "record_id": rid,
            "display_name": item["display_name"],
            "nickname": item["nickname"],
            "network": item["network"],
            "last4": item["last4"],
            "expiration_month": item["expiration_month"],
            "expiration_year": item["expiration_year"],
            "has_security_code": bool(item["security_code"]),
            "has_billing_postal_code": bool(item.get("billing_postal_code")),
        }
        stored = broker.store.get("financial", rid)
        if stored is None:
            added.append(summary)
            continue
        stored_values = stored.get("values") if isinstance(stored, dict) else {}
        if not isinstance(stored_values, dict):
            stored_values = {}
        same_pan = hmac.compare_digest(
            str(stored_values.get("card_number", "")).encode("utf-8"),
            item["card_number"].encode("utf-8"),
        )
        same_exp = (
            stored_values.get("expiration_month") == item["expiration_month"]
            and stored_values.get("expiration_year") == item["expiration_year"]
        )
        same_cvc = (
            item["security_code"] is None
            or stored_values.get("security_code") == item["security_code"]
        )
        same_postal = (
            not item.get("billing_postal_code")
            or stored_values.get("billing_postal_code")
            == item["billing_postal_code"]
        )
        if same_pan and same_exp and same_cvc and same_postal:
            unchanged.append(summary)
        else:
            updated.append(summary)
    return {
        "status": "preview",
        "local_card_count": len(local_cards),
        "add_count": len(added),
        "update_count": len(updated),
        "unchanged_count": len(unchanged),
        "added": added,
        "updated": updated,
        "unchanged": unchanged,
        "masked_cloud_card_count": len(masked_cloud_cards),
        "masked_cloud_cards": masked_cloud_cards,
    }


def _clean_card_meta_arg(value: str | None, label: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if re.search(r"\d{8,}", cleaned):
        raise ChromeImportError(f"{label} must not contain raw account numbers")
    return cleaned


def sync_chrome_payment_cards(
    profile_dir: str | Path,
    broker: Broker,
    *,
    approved: bool = False,
    record_ids: list[str] | None = None,
    default_record_id: str | None = None,
    set_default: bool = False,
    hint: str | None = None,
    institution: str | None = None,
    display_name: str | None = None,
    safe_storage_password: str | None = None,
) -> dict:
    """Import approved local Chrome payment cards directly into the encrypted vault."""

    if not approved:
        raise ChromeImportError(
            "Chrome payment card sync requires explicit approval"
        )
    clean_hint = _clean_card_meta_arg(hint, "card hint")
    clean_institution = _clean_card_meta_arg(institution, "card institution")
    clean_display_name = _clean_card_meta_arg(display_name, "card display name")
    clean_default_selector = (
        default_record_id.strip()
        if isinstance(default_record_id, str) and default_record_id.strip()
        else None
    )

    local_cards, masked_cloud_cards = _read_chrome_payment_cards(
        profile_dir, safe_storage_password
    )
    selected_ids = set(record_ids) if record_ids is not None else None
    selected_cards = [
        item
        for item in local_cards
        if selected_ids is None or item["record_id"] in selected_ids
    ]
    if selected_ids is not None:
        found_ids = {item["record_id"] for item in selected_cards}
        if selected_ids - found_ids:
            raise ChromeImportError(
                "Requested --record-id was not found in local Chrome payment cards"
            )

    default_target_rid: str | None = None
    if clean_default_selector is not None:
        selector_cf = clean_default_selector.casefold()
        matched_cards = [
            item
            for item in selected_cards
            if item["record_id"] == clean_default_selector
            or (
                item["nickname"] is not None
                and item["nickname"].casefold() == selector_cf
            )
            or (
                bool(re.fullmatch(r"\d{4}", clean_default_selector))
                and item["last4"] == clean_default_selector
            )
        ]
        if not matched_cards:
            raise ChromeImportError(
                "No imported Chrome payment card matched --default-card; "
                "use --default --hint <alias> for a single local card or pass --record-id from --preview"
            )
        if len(matched_cards) > 1:
            raise ChromeImportError(
                "Multiple Chrome payment cards matched --default-card; specify --record-id from --preview"
            )
        default_target_rid = matched_cards[0]["record_id"]
    elif set_default:
        if not selected_cards:
            raise ChromeImportError(
                "No local Chrome payment cards found to mark as default"
            )
        if len(selected_cards) > 1:
            raise ChromeImportError(
                "Multiple local Chrome payment cards found; pass --record-id or --default-card to choose the default card"
            )
        default_target_rid = selected_cards[0]["record_id"]

    override_target_rid: str | None = default_target_rid
    if (
        clean_hint is not None
        or clean_institution is not None
        or clean_display_name is not None
    ) and override_target_rid is None:
        if len(selected_cards) == 1:
            override_target_rid = selected_cards[0]["record_id"]
        elif len(selected_cards) > 1:
            raise ChromeImportError(
                "Multiple local Chrome payment cards found; pass --record-id or --default-card when setting --hint, --institution, or --display-name"
            )

    added_count = 0
    updated_count = 0
    unchanged_count = 0

    for item in selected_cards:
        rid = item["record_id"]
        stored = broker.store.get("financial", rid)
        mark_default = rid == default_target_rid
        apply_overrides = rid == override_target_rid
        if stored is not None and isinstance(stored, dict):
            stored_defaults = broker._financial_defaults(rid, stored)
            preserve_default = mark_default or bool(stored_defaults.get("is_default"))
            preserve_origins = list(stored_defaults.get("allowed_origins", []))
            preserve_purposes = list(stored_defaults.get("allowed_purposes", []))
            existing_hints = dict(stored_defaults.get("matching_hints", {}))
            stored_values = dict(stored_defaults.get("values", {}))
            existing_display_name = str(
                stored_defaults.get("display_name") or item["display_name"]
            )
        else:
            preserve_default = mark_default
            preserve_origins = []
            preserve_purposes = []
            existing_hints = {}
            stored_values = {}
            existing_display_name = item["display_name"]

        values = dict(stored_values)
        values["card_number"] = item["card_number"]
        values["expiration_month"] = item["expiration_month"]
        values["expiration_year"] = item["expiration_year"]
        if item["security_code"]:
            values["security_code"] = item["security_code"]
        if item["cardholder_name"]:
            values["cardholder_name"] = item["cardholder_name"]
        if item.get("billing_postal_code"):
            values["billing_postal_code"] = item["billing_postal_code"]

        hints: dict[str, str] = {}
        for hk in ("hint", "aliases", "institution", "nickname", "network"):
            if existing_hints.get(hk):
                hints[hk] = existing_hints[hk]
        if item["network"]:
            hints["network"] = item["network"]
        if item["nickname"]:
            hints["nickname"] = item["nickname"]
            hints.setdefault("hint", item["nickname"])
        if apply_overrides:
            if clean_hint is not None:
                hints["hint"] = clean_hint
            if clean_institution is not None:
                hints["institution"] = clean_institution
        effective_display_name = (
            clean_display_name
            if (apply_overrides and clean_display_name is not None)
            else existing_display_name
        )

        if stored is not None:
            same_vals = (
                hmac.compare_digest(
                    str(stored_values.get("card_number", "")).encode("utf-8"),
                    item["card_number"].encode("utf-8"),
                )
                and stored_values.get("expiration_month") == item["expiration_month"]
                and stored_values.get("expiration_year") == item["expiration_year"]
                and (
                    not item["security_code"]
                    or stored_values.get("security_code") == item["security_code"]
                )
                and (
                    not item.get("billing_postal_code")
                    or stored_values.get("billing_postal_code")
                    == item["billing_postal_code"]
                )
                and bool(stored.get("is_default")) == preserve_default
                and existing_display_name == effective_display_name
                and existing_hints == hints
            )
            if same_vals:
                unchanged_count += 1
                continue
            updated_count += 1
        else:
            added_count += 1

        broker.put_financial_record(
            record_id=rid,
            kind="payment_card",
            display_name=effective_display_name,
            values=values,
            matching_hints=hints or None,
            allowed_origins=preserve_origins,
            allowed_purposes=preserve_purposes,
            provenance={
                "source": "chrome-payment-cards",
                "source_profile_id": item["source_profile_id"],
            },
            is_default=preserve_default,
        )

    return {
        "status": "complete",
        "local_card_count": len(local_cards),
        "added": added_count,
        "updated": updated_count,
        "unchanged": unchanged_count,
        "masked_cloud_card_count": len(masked_cloud_cards),
    }


_ChromeImportRow = tuple[str, str, dict[str, Any]]


def _autofill_rows(profile_dir: str | Path) -> list[_ChromeImportRow]:
    rows = []
    for item in read_autofill(profile_dir):
        # Keep the historical identifier stable.  Only hashes that happen to
        # contain a long digit run need chunking for the broker's financial
        # number guard.
        digest = hashlib.sha256(item["name"].encode()).hexdigest()[:20]
        suffix = digest if not re.search(r"\d{8,}", digest) else _opaque_hash_id(item["name"])
        field_id = "autofill:" + suffix
        entry = {
            "field_id": field_id,
            "category": "chrome-autofill",
            "display_name": item["name"],
            "value": item["value"],
            "sensitivity": "sensitive",
        }
        rows.append(("profile", field_id, entry))
    return rows


def _login_metadata_rows(profile_dir: str | Path) -> list[_ChromeImportRow]:
    rows = []
    for item in read_login_metadata(profile_dir):
        key = hashlib.sha256(
            (item.get("origin_url") or item.get("action_url") or "").encode()
        ).hexdigest()[:20]
        rows.append(("chrome-login-metadata", key, item))
    return rows


def _password_csv_rows(csv_path: str | Path) -> list[_ChromeImportRow]:
    path = Path(csv_path)
    if not path.exists():
        raise ChromeImportError(f"password CSV not found: {path}")
    rows = []
    with path.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            url = (row.get("url") or row.get("URL") or "").strip()
            username = (row.get("username") or row.get("Username") or "").strip()
            password = row.get("password") or row.get("Password") or ""
            name = (row.get("name") or row.get("Name") or url).strip()
            if not url or not password:
                continue
            ident = _opaque_hash_id(url, username)
            entry = {
                "credential_id": ident,
                "name": name,
                "origin": url,
                "username": username,
                "password": password,
                "note": row.get("note", ""),
            }
            rows.append(("credential", ident, entry))
    return rows


def _store_import_rows(broker: Broker, rows: list[_ChromeImportRow]) -> int:
    records = []
    for namespace, key, entry in rows:
        if namespace == "profile":
            entry = broker._prepare_profile_record(entry)
        elif namespace == "credential":
            entry = broker._prepare_credential_record(entry)
            existing = broker.store.get(namespace, key)
            if existing:
                existing = broker._credential_defaults(key, existing)
                entry["created_at"] = existing.get("created_at", entry["created_at"])
        records.append((namespace, key, entry))
    if records:
        broker.store.put_many(records)
    return len(records)


def import_autofill(profile_dir: str | Path, broker: Broker) -> int:
    return _store_import_rows(broker, _autofill_rows(profile_dir))


def import_login_metadata(profile_dir: str | Path, broker: Broker) -> int:
    return _store_import_rows(broker, _login_metadata_rows(profile_dir))


def import_password_csv(csv_path: str | Path, broker: Broker) -> int:
    return _store_import_rows(broker, _password_csv_rows(csv_path))


def _import_row_label(row: _ChromeImportRow) -> str:
    namespace, key, entry = row
    if namespace == "profile":
        return f"Autofill field {json.dumps(entry['display_name'])}"
    url = entry.get("origin") or entry.get("origin_url") or entry.get("action_url")
    try:
        site = _normalize_origin(url)
    except (BrokerError, ValueError):
        site = "unknown site"
    kind = "CSV credential" if namespace == "credential" else "Login metadata"
    return f"{kind} {json.dumps(site)} ({key})"


def _normalize_chrome_host(url_or_origin: str) -> str:
    text = (url_or_origin or "").strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else f"https://{text}")
    host = (parsed.hostname or "").strip().lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def _read_chrome_login_ciphertexts(profile_dir: str | Path) -> dict[tuple[str, str], set[bytes]]:
    """Group supported encrypted passwords by login across both Chrome stores."""

    profile_path = _require_default_profile(profile_dir)
    db_candidates = [
        profile_path / "Login Data",
        profile_path / "Login Data For Account",
    ]
    existing_dbs = [path for path in db_candidates if path.is_file()]
    logins: dict[tuple[str, str], set[bytes]] = {}
    if not existing_dbs:
        return logins

    with tempfile.TemporaryDirectory(prefix="agent-autofill-chrome-keys-") as tmp:
        tmp_dir = Path(tmp)
        for index, db_path in enumerate(existing_dbs):
            copy_path = tmp_dir / f"login_data_{index}.db"
            try:
                shutil.copy2(db_path, copy_path)
                for suffix in ("-wal", "-shm"):
                    sidecar = Path(f"{db_path}{suffix}")
                    if sidecar.is_file():
                        shutil.copy2(sidecar, Path(f"{copy_path}{suffix}"))
                conn = sqlite3.connect(f"file:{copy_path}?mode=ro", uri=True)
                try:
                    cols = {
                        row[1]
                        for row in conn.execute("pragma table_info(logins)").fetchall()
                    }
                    if not {"origin_url", "username_value"}.issubset(cols):
                        continue
                    password_column = "password_value" if "password_value" in cols else "null"
                    query = (
                        f"select origin_url, username_value, {password_column} from logins "
                        "where origin_url is not null and origin_url != ''"
                    )
                    if "blacklisted_by_user" in cols:
                        query += " and (blacklisted_by_user is null or blacklisted_by_user = 0)"
                    for origin_url, username_value, encrypted in conn.execute(query):
                        host = _normalize_chrome_host(str(origin_url or ""))
                        username = str(username_value or "").strip().casefold()
                        if not host:
                            continue
                        ciphertexts = logins.setdefault((host, username), set())
                        if isinstance(encrypted, bytes) and encrypted.startswith(_CHROME_PASSWORD_PREFIXES):
                            ciphertext = encrypted[3:]
                            if ciphertext and len(ciphertext) % 16 == 0:
                                ciphertexts.add(ciphertext)
                finally:
                    conn.close()
            except (OSError, sqlite3.Error) as exc:
                raise ChromeImportError(
                    "Chrome Login Data could not be read; close Chrome and retry"
                ) from exc
    return logins


def _chrome_password_matches(password: str, key: bytes, ciphertexts: set[bytes]) -> bool:
    """Compare macOS v10/v11 ciphertext without decrypting Chrome's passwords."""
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(password.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).encryptor()
    expected = encryptor.update(padded) + encryptor.finalize()
    return any(hmac.compare_digest(expected, ciphertext) for ciphertext in ciphertexts)


def _iter_all_credential_metadata(broker: Broker) -> list[dict[str, Any]]:
    """Page through every credential in the vault without hitting the 100-row MCP page cap."""

    all_items: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = broker.list_credentials(limit=100, offset=offset)
        if not page:
            break
        all_items.extend(page)
        if len(page) < 100:
            break
        offset += len(page)
    return all_items


def chrome_password_sync_status(
    profile_dir: str | Path,
    broker: Broker,
    *,
    update_vault: bool = True,
) -> dict[str, Any]:
    """Compare Agent Autofill credentials against Chrome Password Manager without exposing secrets."""

    profile_path = _require_default_profile(profile_dir)
    chrome_logins = _read_chrome_login_ciphertexts(profile_path)
    synced: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    @cache
    def comparison_key() -> bytes | None:
        try:
            return _macos_chrome_key(_macos_safe_storage_password())
        except ChromeImportError:
            return None

    rows = broker.store.db.execute(
        "select key, value from kv where namespace='credential' order by key"
    ).fetchall()
    for row in rows:
        cid = row["key"]
        stored = broker.store._open(row["value"])
        credential = broker._credential_defaults(cid, stored)
        host = _normalize_chrome_host(str(credential["origin"] or ""))
        username = str(credential["username"] or "").strip().casefold()
        current_status = credential["chrome_sync_status"]
        summary = {
            "credential_id": cid,
            "name": credential["name"],
            "origin": credential["origin"],
            "username": credential["username"],
            "chrome_sync_status": current_status,
        }
        if current_status == "skipped":
            skipped.append(summary)
            continue
        ciphertexts = chrome_logins.get((host, username))
        password = credential["password"]
        in_chrome = False
        if ciphertexts and isinstance(password, str) and password and (key := comparison_key()) is not None:
            in_chrome = _chrome_password_matches(password, key, ciphertexts)
        desired_status = "synced" if in_chrome else "pending"
        if update_vault and current_status != desired_status:
            updated = broker.store.update_if(
                "credential", cid,
                lambda current: current == stored,
                lambda current: {**current, "chrome_sync_status": desired_status, "updated_at": now_iso()},
            )
            if not updated:
                raise ChromeImportError("Vault credential changed during Chrome verification; retry")
        summary["chrome_sync_status"] = desired_status
        if in_chrome:
            synced.append(summary)
        else:
            pending.append(summary)

    return {
        "status": "ok",
        "profile": str(profile_path),
        "chrome_entry_count": len(chrome_logins),
        "synced_count": len(synced),
        "pending_count": len(pending),
        "skipped_count": len(skipped),
        "pending": pending,
        "synced": synced,
        "skipped": skipped,
        "next_action": (
            "Run 'agent-autofill chrome passwords-export --confirm-export' to generate a "
            "0600 Chrome Password Manager CSV for pending credentials, import it at "
            "chrome://password-manager/settings, delete the CSV, and re-run "
            "'agent-autofill chrome passwords-status'."
            if pending
            else "All tracked Agent Autofill credentials are present in Chrome Password Manager."
        ),
    }


def export_chrome_password_csv(
    profile_dir: str | Path,
    broker: Broker,
    *,
    output_path: str | Path | None = None,
    credential_ids: list[str] | None = None,
    pending_only: bool = True,
    approved: bool = False,
) -> dict[str, Any]:
    """Export selected or unsynced vault credentials to an owner-only Chrome import CSV.

    Never prints plaintext passwords to stdout, logs, or return payloads.
    """

    if not approved:
        raise ChromeImportError(
            "Refusing Chrome password export without explicit approval"
        )
    profile_path = _require_default_profile(profile_dir)

    selected_ids: list[str] = []
    if credential_ids:
        seen: set[str] = set()
        for raw_id in credential_ids:
            cid = str(raw_id or "").strip()
            if not cid or cid in seen:
                continue
            if broker.store.get("credential", cid) is None:
                raise ChromeImportError(f"credential not found: {cid}")
            seen.add(cid)
            selected_ids.append(cid)
    elif pending_only:
        status = chrome_password_sync_status(profile_path, broker, update_vault=True)
        selected_ids = [item["credential_id"] for item in status["pending"]]
    else:
        selected_ids = [
            item["credential_id"]
            for item in _iter_all_credential_metadata(broker)
            if item.get("chrome_sync_status") != "skipped"
        ]

    if not selected_ids:
        return {
            "status": "noop",
            "exported_count": 0,
            "credential_ids": [],
            "csv_path": None,
            "import_url": "chrome://password-manager/settings",
            "next_action": "No credentials needed export; Chrome Password Manager is up to date.",
        }

    if output_path is not None:
        target = Path(output_path).expanduser()
        if target.is_symlink():
            raise ChromeImportError(f"Refusing to write through symlink: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    else:
        target = (
            Path(tempfile.gettempdir())
            / f"agent-autofill-chrome-passwords-{secrets.token_hex(6)}.csv"
        )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    if os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(str(target), flags, 0o600)
    try:
        fchmod = getattr(os, "fchmod", None)
        if os.name != "nt" and fchmod is not None:
            fchmod(fd, 0o600)
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as handle:
            fd = -1
            writer = csv.writer(handle)
            writer.writerow(["name", "url", "username", "password", "note"])
            for cid in selected_ids:
                raw = broker.store.get("credential", cid)
                if raw is None:
                    continue
                record = broker._credential_defaults(cid, raw)
                writer.writerow(
                    [
                        record.get("name", cid),
                        record.get("origin", ""),
                        record.get("username", ""),
                        record.get("password", ""),
                        record.get("note", ""),
                    ]
                )
    finally:
        if fd >= 0:
            os.close(fd)

    broker.store.apply_changes(
        [],
        [],
        audits=[
            (
                "local-admin",
                "chrome.passwords_export",
                ",".join(selected_ids[:10]),
                now_iso(),
                {
                    "exported_count": len(selected_ids),
                    "credential_ids": selected_ids,
                    "pending_only": pending_only,
                },
            )
        ],
    )
    return {
        "status": "exported",
        "exported_count": len(selected_ids),
        "credential_ids": selected_ids,
        "csv_path": str(target),
        "import_url": "chrome://password-manager/settings",
        "next_action": (
            f"Open chrome://password-manager/settings -> Import passwords -> select {target}, "
            "delete the temporary CSV file once Chrome confirms import, then run "
            "'agent-autofill chrome passwords-status' to verify synced."
        ),
    }


def cold_start(
    profile_dir: str | Path,
    broker: Broker,
    password_csv: str | Path | None = None,
    *,
    review: Callable[[list[str]], list[int]] | None = None,
) -> dict:
    rows = _autofill_rows(profile_dir) + _login_metadata_rows(profile_dir)
    if password_csv is not None:
        rows.extend(_password_csv_rows(password_csv))
    if review is not None:
        selected = review([_import_row_label(row) for row in rows])
        rows = [rows[index] for index in selected]
    _store_import_rows(broker, rows)
    return {
        "autofill_fields": sum(namespace == "profile" for namespace, _, _ in rows),
        "login_metadata": sum(namespace == "chrome-login-metadata" for namespace, _, _ in rows),
        "passwords": sum(namespace == "credential" for namespace, _, _ in rows),
    }
