# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import base64
import ctypes
import errno
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
import threading
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

fcntl: Any
try:
    import fcntl as _fcntl

    fcntl = _fcntl
except ImportError:  # pragma: no cover - Windows uses msvcrt.
    fcntl = None

msvcrt: Any
if sys.platform == "win32":
    import msvcrt as _msvcrt

    msvcrt = _msvcrt
else:
    msvcrt = None

_posix_getuid: Callable[[], int] | None
_posix_fchmod: Callable[[int, int], None] | None
if sys.platform != "win32":
    _O_NOFOLLOW = os.O_NOFOLLOW
    _O_DIRECTORY = os.O_DIRECTORY
    _O_CLOEXEC = os.O_CLOEXEC
    _posix_getuid = os.getuid
    _posix_fchmod = os.fchmod
else:  # pragma: no cover - Windows lacks POSIX open flags and fchmod/getuid.
    _O_NOFOLLOW = 0
    _O_DIRECTORY = 0
    _O_CLOEXEC = 0
    _posix_getuid = None
    _posix_fchmod = None


def _check_private_fd_owner_and_mode(
    fd: int,
    st: os.stat_result,
    mode: int,
    *,
    label: str,
    error_cls: type[Exception],
) -> None:
    if _posix_getuid is not None and st.st_uid != _posix_getuid():
        raise error_cls(f"{label} is not owned by the current user")
    if os.name != "nt" and _posix_fchmod is not None and stat.S_IMODE(st.st_mode) & 0o077:
        _posix_fchmod(fd, mode)


def _open_private_regular_file(
    path: Path,
    flags: int,
    *,
    mode: int | None,
    non_regular_msg: str,
    owner_label: str,
    error_cls: type[Exception],
) -> int:
    if not _O_NOFOLLOW and path.is_symlink():
        raise OSError(errno.ELOOP, "refusing to follow symlink", str(path))
    open_flags = flags | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(path, open_flags) if mode is None else os.open(path, open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise error_cls(non_regular_msg)
        _check_private_fd_owner_and_mode(
            fd, st, 0o600, label=owner_label, error_cls=error_cls
        )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-owned 0700 directory without following symlinks."""

    path = path.expanduser()
    if path.is_symlink():
        raise RuntimeError("private application directory must not be a symlink")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
    if os.name == "nt":
        # Windows CRT os.open() cannot open directory handles (raises PermissionError);
        # lstat verifies the directory without following symlinks.
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError("private application directory must not be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError("private application directory is not a directory")
        return path
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_DIRECTORY | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError("private application directory is not a directory")
        _check_private_fd_owner_and_mode(
            fd, st, 0o700, label="private application directory", error_cls=RuntimeError
        )
    finally:
        os.close(fd)
    return path


def _vault_lock_dir() -> Path:
    app_dir = _ensure_private_dir(Path.home() / ".agent-autofill")
    return _ensure_private_dir(app_dir / "locks")


@contextmanager
def _acquire_lock_file(filename: str):
    """Acquire a private user-owned 0600 file lock without following symlinks."""

    lock_dir = _vault_lock_dir()
    lock_path = lock_dir / filename
    fd = _open_private_regular_file(
        lock_path,
        os.O_RDWR | os.O_CREAT,
        mode=0o600,
        non_regular_msg="vault lock path is not a regular file",
        owner_label="vault lock file",
        error_cls=RuntimeError,
    )
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        elif msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            raise RuntimeError("vault file locking is unavailable on this platform")
    finally:
        os.close(fd)


def _prepare_private_sqlite_file(db_path: Path) -> None:
    """Pre-create or validate a user-owned 0600 SQLite file before sqlite3.connect."""

    db_path.parent.mkdir(parents=True, exist_ok=True)
    fd = _open_private_regular_file(
        db_path,
        os.O_RDWR | os.O_CREAT,
        mode=0o600,
        non_regular_msg="database path must be a regular file",
        owner_label="database file",
        error_cls=ValueError,
    )
    os.close(fd)


def _tighten_existing_private_file(path: Path) -> None:
    """Validate and tighten an existing SQLite sidecar file without following symlinks."""

    try:
        fd = _open_private_regular_file(
            path,
            os.O_RDONLY,
            mode=None,
            non_regular_msg="database sidecar path must be a regular file",
            owner_label="database sidecar file",
            error_cls=ValueError,
        )
    except FileNotFoundError:
        return
    os.close(fd)


def _looks_encrypted_audit(value: object) -> bool:
    return isinstance(value, str) and bool(value) and not value.lstrip().startswith("{")


def _macos_default_keychain_status() -> int:
    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security.SecKeychainCopyDefault.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    security.SecKeychainCopyDefault.restype = ctypes.c_int32
    security.SecKeychainGetStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    security.SecKeychainGetStatus.restype = ctypes.c_int32
    core.CFRelease.argtypes = [ctypes.c_void_p]
    core.CFRelease.restype = None

    keychain = ctypes.c_void_p()
    status = int(security.SecKeychainCopyDefault(ctypes.byref(keychain)))
    if status != 0:
        return status
    try:
        return int(security.SecKeychainGetStatus(keychain, ctypes.byref(ctypes.c_uint32())))
    finally:
        core.CFRelease(keychain)


_KEYCHAIN_INTERACTION_LOCK = threading.Lock()


def _macos_get_keychain_user_interaction() -> tuple[int, bool]:
    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    security.SecKeychainGetUserInteractionAllowed.argtypes = [ctypes.POINTER(ctypes.c_uint8)]
    security.SecKeychainGetUserInteractionAllowed.restype = ctypes.c_int32
    allowed = ctypes.c_uint8(1)
    status = int(security.SecKeychainGetUserInteractionAllowed(ctypes.byref(allowed)))
    return status, bool(allowed.value)


def _macos_set_keychain_user_interaction(allowed: bool) -> int:
    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    security.SecKeychainSetUserInteractionAllowed.argtypes = [ctypes.c_uint8]
    security.SecKeychainSetUserInteractionAllowed.restype = ctypes.c_int32
    return int(security.SecKeychainSetUserInteractionAllowed(ctypes.c_uint8(1 if allowed else 0)))


@contextmanager
def macos_keychain_non_interactive():
    """Disable macOS Keychain UI dialogs for the duration of an unattended call.

    Mirrors Rust ``MacOsKeychain::disable_user_interaction``: preserves an
    existing non-interactive restriction instead of re-enabling prompts on exit,
    and is a no-op outside macOS.
    """

    if sys.platform != "darwin":
        yield
        return
    with _KEYCHAIN_INTERACTION_LOCK:
        status, was_allowed = _macos_get_keychain_user_interaction()
        if status != 0:
            raise CredentialStoreError(
                OSError(status, "macOS Keychain interaction query failed")
            )
        changed = False
        if was_allowed:
            set_status = _macos_set_keychain_user_interaction(False)
            if set_status != 0:
                raise CredentialStoreError(
                    OSError(set_status, "macOS Keychain non-interactive guard failed")
                )
            changed = True
        try:
            yield
        finally:
            if changed:
                _macos_set_keychain_user_interaction(True)


def _credential_store_error_message() -> str:
    """Return safe recovery guidance for an unavailable OS credential store."""

    if sys.platform == "darwin":
        return (
            "OS credential store unavailable: unlock the macOS login Keychain "
            "and run Agent Autofill in a host process with Keychain access; "
            "do not move secrets into files or environment variables"
        )
    return (
        "OS credential store unavailable: configure or unlock the operating-system "
        "credential store, then run Agent Autofill again"
    )


class CredentialStoreError(RuntimeError):
    """Safe OS failure category; never include a backend's secret-bearing text."""

    def __init__(self, error: Exception):
        self.code = "credential_store_unavailable"
        self.os_status = None
        self.next_action = _credential_store_error_message()
        message = self.next_action
        current: BaseException | None = error
        seen = set()
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            status = next((arg for arg in current.args if type(arg) is int), None)
            if sys.platform == "darwin" and status in {-25293, -25308, -128, -25307, -25294}:
                self.os_status = status
                break
            current = current.__cause__ or current.__context__
        if self.os_status == -25293:
            self.code = "keychain_auth_failed"
            message = "macOS Keychain authentication failed (OSStatus -25293) for this process"
            self.next_action = (
                "Run `agent-autofill doctor` in an interactive Terminal using the same "
                "installation. Check the agent-autofill vault item's Access Control and "
                "the Python executable's signing identity. This error alone does not "
                "mean the Keychain is locked or the executable is unsigned. If Apple's "
                "`security show-keychain-info ~/Library/Keychains/login.keychain-db` "
                "also fails, see the macOS authentication recovery steps in troubleshooting."
            )
        elif self.os_status in {-25307, -25294}:
            self.code = "keychain_not_found"
            message = f"No default macOS login Keychain was found (OSStatus {self.os_status}) for this process"
            self.next_action = (
                "Run Agent Autofill with the logged-in user's HOME and macOS login Keychain available "
                "(avoid isolated or empty HOME directories when opening a Keychain-backed vault)."
            )
        elif self.os_status == -25308:
            self.code = "keychain_interaction_unavailable"
            message = "macOS Keychain interaction is unavailable (OSStatus -25308)"
            self.next_action = (
                "Unlock the login Keychain and run `agent-autofill doctor` from an "
                "interactive logged-in macOS session where a permission prompt can appear."
            )
        elif self.os_status == -128:
            self.code = "keychain_request_cancelled"
            message = "The macOS Keychain request was cancelled (OSStatus -128)"
            self.next_action = "Retry when ready to respond to the macOS Keychain prompt."
        super().__init__(message if message == self.next_action else f"{message}. {self.next_action}")


_SECRET_AUDIT_KEY_PARTS = {
    "access",
    "account_number",
    "auth_code",
    "body",
    "card_number",
    "code",
    "cookie",
    "credential_handle",
    "cvc",
    "cvv",
    "handle",
    "number",
    "otp",
    "password",
    "raw",
    "refresh",
    "routing_number",
    "secret",
    "security_code",
    "session",
    "token",
    "value",
    "values",
}


def _is_secret_audit_key(key: object) -> bool:
    """Return whether an audit metadata key can carry private material."""

    if not isinstance(key, str):
        return False
    normalized = key.replace("-", "_")
    normalized = re.sub(
        r"(?<=[a-z0-9])(?=[A-Z])", "_", normalized
    ).lower()
    parts = {part for part in normalized.split("_") if part}
    return (
        normalized in _SECRET_AUDIT_KEY_PARTS
        or bool(parts & _SECRET_AUDIT_KEY_PARTS)
        or "credential_handle" in normalized
        or "access_token" in normalized
        or "refresh_token" in normalized
    )


def _redact_audit(value: Any) -> Any:
    """Recursively remove secret-bearing keys from audit metadata.

    Audits are intentionally assembled from metadata-only values by the
    broker.  This recursive filter is a second defensive boundary for future
    callers and prevents a nested payload from becoming a logging escape
    hatch.
    """

    if isinstance(value, dict):
        return {
            key: _redact_audit(item)
            for key, item in value.items()
            if isinstance(key, str) and not _is_secret_audit_key(key)
        }
    if isinstance(value, list):
        return [_redact_audit(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_audit(item) for item in value]
    return value


class KeyProvider:
    def load(self, name: str) -> bytes | None:
        return None

    def load_or_create(self, name: str) -> bytes:
        raise NotImplementedError


class KeyringProvider(KeyProvider):
    """Use one OS credential-store vault for the database and connectors.

    Older releases created one Keychain item per database path and connector
    secret.  The current format keeps those values in one versioned Keychain
    item and caches it for the lifetime of the process.  Legacy items are read
    only when needed, copied into the vault, and removed after the copy is
    durable.  Connector credentials therefore remain OS-store-backed while a
    normal broker process needs only one Keychain access.
    """

    _VAULT_ACCOUNT = "vault:v1"
    _VAULT_VERSION = 1

    def __init__(self, service: str = "agent-autofill", backend=None):
        self.service = service
        self._backend = backend
        self._vault: dict | None = None

    @contextmanager
    def _vault_lock(self):
        """Serialize vault read-modify-write operations across local processes."""

        lock_name = hashlib.sha256(self.service.encode("utf-8")).hexdigest()[:24]
        with _acquire_lock_file(f"keyring-{lock_name}.lock"):
            yield

    def _keyring(self):
        if self._backend is not None:
            return self._backend
        import keyring

        if sys.platform == "darwin" and type(keyring.get_keyring()).__module__.startswith("keyring.backends.macOS"):
            status = _macos_default_keychain_status()
            if status != 0:
                raise CredentialStoreError(OSError(status, "macOS default Keychain unavailable"))
        return keyring

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode("ascii")

    @staticmethod
    def _decode(value: object, label: str) -> bytes:
        if not isinstance(value, str):
            raise RuntimeError(f"Keychain vault contains an invalid {label}")  # noqa: TRY004 - vault corruption boundary
        try:
            decoded = base64.urlsafe_b64decode(value.encode("ascii"))
        except Exception as exc:
            raise RuntimeError(f"Keychain vault contains an invalid {label}") from exc
        if not decoded:
            raise RuntimeError(f"Keychain vault contains an empty {label}")
        return decoded

    def _empty_vault(self) -> dict:
        return {"version": self._VAULT_VERSION, "database_keys": {}, "secrets": {}}

    @staticmethod
    def _copy_vault(vault: dict) -> dict:
        """Copy the small mutable sections before attempting a Keychain write.

        A failed ``set_password`` must not leave the in-memory cache claiming
        that a value was persisted.  Keeping this copy explicit also avoids
        retaining references to dictionaries returned by a test backend.
        """

        return {
            "version": vault["version"],
            "database_keys": dict(vault["database_keys"]),
            "secrets": dict(vault["secrets"]),
        }

    def _load_vault(self, *, force: bool = False) -> dict:
        if self._vault is not None and not force:
            return self._vault
        try:
            serialized = self._keyring().get_password(
                self.service, self._VAULT_ACCOUNT
            )
        except CredentialStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact arbitrary keyring backend errors
            raise CredentialStoreError(exc) from None
        if serialized is None:
            vault = self._empty_vault()
        elif not isinstance(serialized, str) or not serialized:
            raise RuntimeError("Keychain vault format is unsupported")
        else:
            try:
                vault = json.loads(serialized)
            except ValueError as exc:
                raise RuntimeError("Keychain vault format is unsupported") from exc
            if (
                not isinstance(vault, dict)
                or vault.get("version") != self._VAULT_VERSION
                or not isinstance(vault.get("database_keys"), dict)
                or not isinstance(vault.get("secrets"), dict)
            ):
                raise RuntimeError("Keychain vault format is unsupported")
        self._vault = vault
        return vault

    def _persist_vault(self, vault: dict) -> None:
        serialized = json.dumps(vault, separators=(",", ":"), sort_keys=True)
        try:
            self._keyring().set_password(
                self.service, self._VAULT_ACCOUNT, serialized
            )
        except CredentialStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact arbitrary keyring backend errors
            raise CredentialStoreError(exc) from None
        self._vault = vault

    def _legacy_get(self, name: str) -> bytes | None:
        if name == self._VAULT_ACCOUNT:
            return None
        try:
            value = self._keyring().get_password(self.service, name)
        except CredentialStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact arbitrary keyring backend errors
            raise CredentialStoreError(exc) from None
        return self._decode(value, "legacy secret") if value else None

    def _legacy_delete(self, name: str) -> None:
        if name == self._VAULT_ACCOUNT:
            return
        try:
            self._keyring().delete_password(self.service, name)
        except CredentialStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact arbitrary keyring backend errors
            message = str(exc).lower()
            if (
                isinstance(exc, (KeyError, LookupError))
                or "not found" in message
                or "no password" in message
                or "does not exist" in message
                or "no such" in message
            ):
                return
            raise CredentialStoreError(exc) from None

    def load(self, name: str) -> bytes | None:
        vault = self._load_vault(force=True)
        encoded = vault["database_keys"].get(name)
        raw = self._decode(encoded, "database key") if encoded else self._legacy_get(name)
        if raw and len(raw) >= 16:
            return raw
        return None

    def load_existing(self, name: str) -> bytes:
        """Read a database key without creating or migrating any credentials."""
        raw = self.load(name)
        if raw is None:
            raise RuntimeError("existing database key unavailable")
        return raw

    def load_or_create(self, name: str) -> bytes:
        try:
            with self._vault_lock():
                vault = self._load_vault(force=True)
                encoded = vault["database_keys"].get(name)
                if encoded:
                    raw = self._decode(encoded, "database key")
                    if len(raw) < 16:
                        raise RuntimeError("Keychain vault contains an invalid database key")
                    return raw

                legacy = self._legacy_get(name)
                raw = legacy or secrets.token_bytes(32)
                updated = self._copy_vault(vault)
                updated["database_keys"][name] = self._encode(raw)
                self._persist_vault(updated)
                if legacy is not None:
                    self._legacy_delete(name)
                return raw
        except (OSError, RuntimeError):
            raise
        except Exception as exc:  # noqa: BLE001 - redact unexpected keyring backend errors
            raise CredentialStoreError(exc) from None

    def get_secret(self, name: str) -> bytes | None:
        vault = self._load_vault()
        encoded = vault["secrets"].get(name)
        if encoded:
            return self._decode(encoded, "connector secret")
        with self._vault_lock():
            vault = self._load_vault(force=True)
            encoded = vault["secrets"].get(name)
            if encoded:
                return self._decode(encoded, "connector secret")
            legacy = self._legacy_get(name)
            if legacy is None:
                return None
            updated = self._copy_vault(vault)
            updated["secrets"][name] = self._encode(legacy)
            self._persist_vault(updated)
            self._legacy_delete(name)
            return legacy

    def set_secret(self, name: str, value: bytes) -> None:
        if not isinstance(value, bytes) or not value:
            raise RuntimeError("connector secret must be nonempty bytes")
        with self._vault_lock():
            vault = self._load_vault(force=True)
            updated = self._copy_vault(vault)
            updated["secrets"][name] = self._encode(value)
            self._persist_vault(updated)
            self._legacy_delete(name)

    def delete_secret(self, name: str) -> None:
        with self._vault_lock():
            vault = self._load_vault(force=True)
            if name in vault["secrets"]:
                updated = self._copy_vault(vault)
                del updated["secrets"][name]
                self._persist_vault(updated)
            self._legacy_delete(name)

    def migrate_legacy(self, names: Iterable[str]) -> int:
        """Migrate known connector accounts without returning their values."""

        migrated = 0
        for name in names:
            before = self._load_vault()["secrets"].get(name)
            if self.get_secret(name) is not None and before is None:
                migrated += 1
        return migrated


class Store:
    """SQLite store with application-level authenticated encryption for values.

    The key is supplied by the caller (normally a Keychain secret). This avoids
    persisting connector credentials in the database or returning them to agents.
    """

    def __init__(
        self,
        path: str | Path = ":memory:",
        key: bytes | None = None,
        key_provider: KeyProvider | None = None,
        key_name: str = "default",
    ):
        db_path = (
            ":memory:" if str(path) == ":memory:" else str(Path(path).expanduser())
        )
        if db_path != ":memory:":
            _prepare_private_sqlite_file(Path(db_path))
            for suffix in ("-wal", "-shm"):
                _tighten_existing_private_file(Path(f"{db_path}{suffix}"))
        self._path = Path(db_path).absolute() if db_path != ":memory:" else None
        self._identity = self._path.stat() if self._path else None
        self.db = sqlite3.connect(db_path, timeout=10, check_same_thread=False)
        try:
            self.db.execute("pragma busy_timeout=10000")
            if db_path != ":memory:":
                self.db.execute("pragma journal_mode=wal")
                for suffix in ("-wal", "-shm"):
                    _tighten_existing_private_file(Path(f"{db_path}{suffix}"))
            self.db.row_factory = sqlite3.Row
            self.db.executescript("""
            create table if not exists kv (namespace text, key text, value text not null, primary key(namespace,key));
            create table if not exists audit (id integer primary key, agent_id text, operation text, resource text, created_at text, metadata text);
            create table if not exists store_meta (key text primary key, value text not null);
            """)

            meta_row = self.db.execute(
                "select value from store_meta where key='key_check'"
            ).fetchone()
            kv_row = self.db.execute("select value from kv limit 1").fetchone()
            audit_row = self.db.execute(
                "select metadata from audit where metadata is not null limit 1"
            ).fetchone()
            encrypted_audit_row = (
                audit_row
                if audit_row is not None and _looks_encrypted_audit(audit_row["metadata"])
                else None
            )
            has_existing_data = (
                meta_row is not None
                or kv_row is not None
                or encrypted_audit_row is not None
            )

            if not key and key_provider is not None:
                if not has_existing_data:
                    key = key_provider.load_or_create(key_name)
                else:
                    load = getattr(key_provider, "load", None)
                    if load is not None:
                        key = load(key_name)
                    elif hasattr(key_provider, "load_existing"):
                        try:
                            key = key_provider.load_existing(key_name)
                        except Exception as exc:
                            raise ValueError("existing database key unavailable") from exc
                    else:
                        key = None
                    if not key:
                        raise ValueError("existing database key unavailable")
            elif not key:
                if has_existing_data:
                    raise ValueError("existing database key unavailable")
                key = secrets.token_bytes(32)

            self.cipher = Fernet(base64.urlsafe_b64encode(key[:32].ljust(32, b"0")))
            if meta_row is not None:
                self._decrypt(meta_row["value"])
            if kv_row is not None:
                self._decrypt(kv_row["value"])
            if encrypted_audit_row is not None:
                self._decrypt(encrypted_audit_row["metadata"])
            if meta_row is None:
                self.db.execute(
                    "insert or ignore into store_meta(key, value) values ('key_check', ?)",
                    (self._seal({"version": 1}),),
                )
                self.db.commit()
            # Older releases used the plaintext OTP in the ``otp-used`` key.  The
            # current broker stores only a non-secret hash in ``otp-consumed``;
            # remove legacy keys as soon as a compatible store is opened so a code
            # cannot remain in SQLite identifiers indefinitely.
            self.purge_legacy_otp_markers()
        except Exception:
            self.db.close()
            raise

    def revision(self) -> tuple[int, ...]:
        """Count local writes and commits from other connections, including WAL mode."""
        revision = (self.db.total_changes, self.db.execute("pragma data_version").fetchone()[0])
        if self._path and self._identity:
            current = self._path.stat()
            if not os.path.samestat(current, self._identity):
                raise ValueError("form_fingerprint_miss: reopen the replaced store and send full field metadata")
            return (*revision, current.st_mtime_ns, current.st_size)
        return revision

    def _seal(self, value: Any) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return self.cipher.encrypt(raw).decode()

    def count(self, namespace: str) -> int:
        """Count saved records without decrypting their values."""
        return self.db.execute(
            "select count(*) from kv where namespace=?", (namespace,)
        ).fetchone()[0]

    def _open(self, envelope: str) -> Any:
        return json.loads(self._decrypt(envelope))

    def _decrypt(self, envelope: str) -> bytes:
        try:
            return self.cipher.decrypt(envelope.encode())
        except InvalidToken as exc:
            raise ValueError("store integrity check failed") from exc

    def put(self, namespace: str, key: str, value: Any) -> None:
        self.db.execute(
            "insert or replace into kv values (?,?,?)",
            (namespace, key, self._seal(value)),
        )
        self.db.commit()

    def put_many(self, records: Iterable[tuple[str, str, Any]]) -> None:
        """Persist a small group of values atomically.

        Connector replacement writes the connection and its source metadata as
        one logical operation.  Keeping this transaction primitive here avoids
        callers having to own SQLite encryption details or leave half-written
        configurations behind when a write fails.
        """

        self.apply_changes(records, [])

    def apply_changes(
        self,
        records: Iterable[tuple[str, str, Any]],
        deletes: Iterable[tuple[str, str]],
        audits: Iterable[tuple[str, str, str, str, dict[str, Any]]] | None = None,
        *,
        expected: Iterable[tuple[str, str, Any]] = (),
        cascade_field_references: bool = False,
    ) -> None:
        """Apply encrypted puts and deletes in one SQLite transaction.

        Values are sealed before the transaction starts.  This means a bad
        value cannot leave an earlier item from the same batch committed, and
        a database failure rolls back both puts and deletes together.  Optional
        audit rows are sealed and inserted in the same transaction so a failed
        audit write cannot leave a caller-visible mutation without its audit.
        """

        sealed = [
            (namespace, key, self._seal(value))
            for namespace, key, value in records
        ]
        delete_keys = list(deletes)
        sealed_audits = [
            (
                agent_id,
                operation,
                resource,
                created_at,
                self._seal(_redact_audit(metadata)),
            )
            for agent_id, operation, resource, created_at, metadata in (audits or [])
        ]
        try:
            self.db.execute("begin immediate")
            for namespace, key, value in expected:
                if self.get(namespace, key) != value:
                    raise ValueError("record changed; review the current revision")
            if cascade_field_references:
                forgotten = {key for namespace, key in delete_keys if namespace == "profile"}
                dependents = []
                for namespace in ("context", "context-history", "form-mapping"):
                    for row in self.db.execute("select key,value from kv where namespace=?", (namespace,)):
                        dependents.append((namespace, row["key"], self._open(row["value"])))
                removed_bundles = {item["id"] for namespace, _, item in dependents
                                   if namespace == "context" and item.get("kind") == "bundle"
                                   and forgotten.intersection(item.get("field_ids", []))}
                for namespace, key, item in dependents:
                    if (forgotten.intersection(item.get("field_ids", []))
                            or removed_bundles.intersection(item.get("bundle_versions", {}))):
                        delete_keys.append((namespace, key))
            if sealed:
                self.db.executemany(
                    "insert or replace into kv values (?,?,?)", sealed
                )
            if delete_keys:
                self.db.executemany(
                    "delete from kv where namespace=? and key=?", delete_keys
                )
            if sealed_audits:
                self.db.executemany(
                    "insert into audit(agent_id,operation,resource,created_at,metadata) values(?,?,?,?,?)",
                    sealed_audits,
                )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def put_if_absent(self, namespace: str, key: str, value: Any) -> bool:
        """Insert one value only when its namespace/key is unused.

        SQLite's primary key makes this safe when more than one broker process
        tries to consume the same one-time marker at once.  A failed insert is
        a normal "already present" result; other database failures still
        propagate to the caller.
        """

        sealed = self._seal(value)
        try:
            self.db.execute(
                "insert into kv values (?,?,?)", (namespace, key, sealed)
            )
            self.db.commit()
        except sqlite3.IntegrityError:
            self.db.rollback()
            return False
        except Exception:
            self.db.rollback()
            raise
        return True

    def update_if(
        self,
        namespace: str,
        key: str,
        predicate,
        update,
    ) -> bool:
        """Update one sealed value while holding SQLite's write lock."""

        try:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "select value from kv where namespace=? and key=?",
                (namespace, key),
            ).fetchone()
            if row is None:
                self.db.rollback()
                return False
            current = self._open(row["value"])
            if not predicate(current):
                self.db.rollback()
                return False
            updated = update(current)
            self.db.execute(
                "update kv set value=? where namespace=? and key=?",
                (self._seal(updated), namespace, key),
            )
            self.db.commit()
            return True
        except Exception:
            self.db.rollback()
            raise

    def get(self, namespace: str, key: str) -> Any | None:
        row = self.db.execute(
            "select value from kv where namespace=? and key=?", (namespace, key)
        ).fetchone()
        return None if row is None else self._open(row["value"])

    def delete(self, namespace: str, key: str) -> None:
        self.db.execute(
            "delete from kv where namespace=? and key=?", (namespace, key)
        )
        self.db.commit()

    def purge_legacy_otp_markers(self) -> None:
        """Remove pre-hash OTP markers whose keys contained the code."""

        self.db.execute("delete from kv where namespace='otp-used'")
        self.db.commit()

    def audit(
        self,
        agent_id: str,
        operation: str,
        resource: str,
        created_at: str,
        metadata: dict[str, Any],
    ) -> None:
        safe = _redact_audit(metadata)
        self.db.execute(
            "insert into audit(agent_id,operation,resource,created_at,metadata) values(?,?,?,?,?)",
            (agent_id, operation, resource, created_at, self._seal(safe)),
        )
        self.db.commit()

    def audits(self) -> list[dict[str, Any]]:
        result = []
        for row in self.db.execute("select * from audit order by id"):
            item = dict(row)
            try:
                item["metadata"] = self._open(item["metadata"])
            except (ValueError, json.JSONDecodeError):
                item["metadata"] = json.loads(item["metadata"])
            result.append(item)
        return result
