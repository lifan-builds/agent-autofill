# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import base64
import binascii
import ctypes
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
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


_MACOS_SECURITY_BIN = "/usr/bin/security"
_MACOS_SECURITY_INTERACTIVE_MAX_LINE = 4094
_MACOS_CHUNK_ENCODED_LEN = 3600
_MACOS_CHUNK_STORAGE_TAG = "chunked-v1"
_MACOS_CHUNK_ENCODING_TAG = "base64url"
_MACOS_K_SEC_UNLOCK_STATE_STATUS = 1
_MACOS_K_SEC_WRITE_PERM_STATUS = 4
_MACOS_K_CF_STRING_ENCODING_UTF8 = 0x08000100


def _macos_chunk_account(base_account: str, gen: str, index: int) -> str:
    return f"{base_account}:c:{gen}:{index}"


def _macos_parse_chunk_manifest(raw: str) -> dict[str, Any] | None:
    if not raw.startswith("{") or _MACOS_CHUNK_STORAGE_TAG not in raw:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    chunks = parsed.get("chunks")
    gen = parsed.get("gen")
    sha256 = parsed.get("sha256")
    if (
        parsed.get("storage") != _MACOS_CHUNK_STORAGE_TAG
        or parsed.get("encoding") != _MACOS_CHUNK_ENCODING_TAG
        or not isinstance(chunks, int)
        or not (1 <= chunks <= 256)
        or not isinstance(gen, str)
        or not (1 <= len(gen) <= 32)
        or not all(c in "0123456789abcdefABCDEF" for c in gen)
        or not isinstance(sha256, str)
        or len(sha256) != 64
        or not all(c in "0123456789abcdefABCDEF" for c in sha256)
    ):
        return None
    return parsed


def _macos_split_payload_into_chunks(payload: str, gen: str) -> tuple[dict[str, Any], list[str]]:
    raw = payload.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    chunks = [
        encoded[i : i + _MACOS_CHUNK_ENCODED_LEN]
        for i in range(0, len(encoded), _MACOS_CHUNK_ENCODED_LEN)
    ]
    manifest = {
        "chunks": len(chunks),
        "encoding": _MACOS_CHUNK_ENCODING_TAG,
        "gen": gen,
        "sha256": digest,
        "storage": _MACOS_CHUNK_STORAGE_TAG,
    }
    return manifest, chunks


def _macos_reassemble_chunks(manifest: dict[str, Any], chunks: list[str]) -> str:
    if len(chunks) != manifest["chunks"]:
        raise CredentialStoreError(OSError(-25293, "macOS Keychain chunk count mismatch"))
    joined = "".join(chunks)
    pad = "=" * ((4 - len(joined) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode((joined + pad).encode("ascii"))
    except ValueError as exc:
        raise CredentialStoreError(OSError(-25293, "macOS Keychain chunk decode failed")) from exc
    if hashlib.sha256(decoded).hexdigest().lower() != str(manifest["sha256"]).lower():
        raise CredentialStoreError(OSError(-25293, "macOS Keychain chunk integrity check failed"))
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CredentialStoreError(OSError(-25293, "macOS Keychain chunk UTF-8 decode failed")) from exc


def _macos_escape_security_arg(value: str) -> str:
    if any(ch in value for ch in ("\x00", "\n", "\r")):
        raise OSError(-50, "invalid Keychain parameter")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _macos_build_security_add_line(
    *,
    update: bool,
    service: str,
    account: str,
    password: str,
    keychain_path: str,
) -> str:
    svc = _macos_escape_security_arg(service)
    acct = _macos_escape_security_arg(account)
    kc = _macos_escape_security_arg(keychain_path)
    flag = " -U" if update else ""
    hex_value = password.encode("utf-8").hex()
    hex_line = f"add-generic-password{flag} -s {svc} -a {acct} -X {hex_value} {kc}\n"
    if len(hex_line.encode("utf-8")) <= _MACOS_SECURITY_INTERACTIVE_MAX_LINE:
        return hex_line
    raw_bytes = password.encode("utf-8")
    if all(0x20 <= b <= 0x7E for b in raw_bytes):
        escaped = _macos_escape_security_arg(password)
        text_line = f"add-generic-password{flag} -s {svc} -a {acct} -w {escaped} {kc}\n"
        if len(text_line.encode("utf-8")) <= _MACOS_SECURITY_INTERACTIVE_MAX_LINE:
            return text_line
    raise OSError(-50, "Keychain vault payload exceeds security -i line buffer")


def _macos_decode_security_output(raw: bytes) -> str:
    trimmed = raw.rstrip(b"\r\n")
    text = trimmed.decode("utf-8")
    if text and len(text) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in text):
        try:
            decoded = bytes.fromhex(text)
            if any(b < 0x20 or b > 0x7E for b in decoded):
                return decoded.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            pass
    return text


def _macos_trusted_app_matches_security(blob: bytes) -> bool:
    target = _MACOS_SECURITY_BIN.encode("ascii")
    return blob == target or (target + b"\x00") in blob or blob.endswith(target)


def _macos_partition_plist_allows_apple_tool(desc: str) -> bool:
    trimmed = desc.strip()
    if trimmed.startswith(("<?xml", "<plist")):
        xml = trimmed
    elif trimmed and len(trimmed) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in trimmed):
        try:
            xml = bytes.fromhex(trimmed).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
    else:
        return False
    return "<string>apple-tool:</string>" in xml


def _macos_default_keychain_info() -> tuple[int, str, int]:
    """Return ``(status, keychain_path, status_flags)`` without prompting."""

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security.SecKeychainCopyDefault.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    security.SecKeychainCopyDefault.restype = ctypes.c_int32
    security.SecKeychainGetStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    security.SecKeychainGetStatus.restype = ctypes.c_int32
    security.SecKeychainGetPath.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_char_p,
    ]
    security.SecKeychainGetPath.restype = ctypes.c_int32
    core.CFRelease.argtypes = [ctypes.c_void_p]
    core.CFRelease.restype = None

    keychain = ctypes.c_void_p()
    status = int(security.SecKeychainCopyDefault(ctypes.byref(keychain)))
    if status != 0 or not keychain.value:
        return (status if status != 0 else -25307), "", 0
    try:
        flags = ctypes.c_uint32(0)
        st_flags = int(security.SecKeychainGetStatus(keychain, ctypes.byref(flags)))
        if st_flags != 0:
            return st_flags, "", 0
        buf = ctypes.create_string_buffer(4096)
        buf_len = ctypes.c_uint32(len(buf))
        st_path = int(security.SecKeychainGetPath(keychain, ctypes.byref(buf_len), buf))
        if st_path != 0:
            return st_path, "", int(flags.value)
        raw_path = buf.raw[: min(int(buf_len.value), len(buf))].split(b"\x00", 1)[0]
        return 0, raw_path.decode("utf-8"), int(flags.value)
    finally:
        core.CFRelease(keychain)


def _macos_inspect_item_access(service: str, account: str) -> tuple[int, bool, bool]:
    """Return ``(status, item_exists, security_tool_allowed)`` without reading secrets or prompting."""

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security.SecKeychainCopyDefault.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    security.SecKeychainCopyDefault.restype = ctypes.c_int32
    security.SecKeychainFindGenericPassword.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecKeychainFindGenericPassword.restype = ctypes.c_int32
    security.SecKeychainItemCopyAccess.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecKeychainItemCopyAccess.restype = ctypes.c_int32
    security.SecAccessCopyACLList.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecAccessCopyACLList.restype = ctypes.c_int32
    security.SecACLCopyAuthorizations.argtypes = [ctypes.c_void_p]
    security.SecACLCopyAuthorizations.restype = ctypes.c_void_p
    security.SecACLCopyContents.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    security.SecACLCopyContents.restype = ctypes.c_int32
    security.SecTrustedApplicationCopyData.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    security.SecTrustedApplicationCopyData.restype = ctypes.c_int32
    core.CFRelease.argtypes = [ctypes.c_void_p]
    core.CFRelease.restype = None
    core.CFArrayGetCount.argtypes = [ctypes.c_void_p]
    core.CFArrayGetCount.restype = ctypes.c_long
    core.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
    core.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
    core.CFDataGetLength.argtypes = [ctypes.c_void_p]
    core.CFDataGetLength.restype = ctypes.c_long
    core.CFDataGetBytePtr.argtypes = [ctypes.c_void_p]
    core.CFDataGetBytePtr.restype = ctypes.c_void_p
    core.CFStringGetLength.argtypes = [ctypes.c_void_p]
    core.CFStringGetLength.restype = ctypes.c_long
    core.CFStringGetMaximumSizeForEncoding.argtypes = [ctypes.c_long, ctypes.c_uint32]
    core.CFStringGetMaximumSizeForEncoding.restype = ctypes.c_long
    core.CFStringGetCString.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_long,
        ctypes.c_uint32,
    ]
    core.CFStringGetCString.restype = ctypes.c_bool

    def cfstr(ref: int | None) -> str | None:
        if not ref:
            return None
        length = int(core.CFStringGetLength(ref))
        max_size = int(core.CFStringGetMaximumSizeForEncoding(length, _MACOS_K_CF_STRING_ENCODING_UTF8))
        if max_size < 0:
            return None
        buf = ctypes.create_string_buffer(max_size + 1)
        if core.CFStringGetCString(ref, buf, max_size + 1, _MACOS_K_CF_STRING_ENCODING_UTF8):
            return buf.value.decode("utf-8", "replace")
        return None

    keychain = ctypes.c_void_p()
    st = int(security.SecKeychainCopyDefault(ctypes.byref(keychain)))
    if st != 0 or not keychain.value:
        return (st if st != 0 else -25307), False, False
    try:
        svc_b = service.encode("utf-8")
        acct_b = account.encode("utf-8")
        item = ctypes.c_void_p()
        st_find = int(
            security.SecKeychainFindGenericPassword(
                keychain, len(svc_b), svc_b, len(acct_b), acct_b, None, None, ctypes.byref(item)
            )
        )
        if st_find == -25300:
            return 0, False, False
        if st_find != 0 or not item.value:
            return (st_find if st_find != 0 else -25293), False, False
        try:
            access = ctypes.c_void_p()
            if int(security.SecKeychainItemCopyAccess(item, ctypes.byref(access))) != 0 or not access.value:
                return 0, True, False
            try:
                acls = ctypes.c_void_p()
                if int(security.SecAccessCopyACLList(access, ctypes.byref(acls))) != 0 or not acls.value:
                    return 0, True, False
                try:
                    decrypt_ok = False
                    has_partition = False
                    partition_ok = False
                    for idx in range(int(core.CFArrayGetCount(acls))):
                        acl = core.CFArrayGetValueAtIndex(acls, idx)
                        if not acl:
                            continue
                        auths = security.SecACLCopyAuthorizations(acl)
                        if not auths:
                            continue
                        try:
                            auth_names = {
                                name
                                for j in range(int(core.CFArrayGetCount(auths)))
                                if (name := cfstr(core.CFArrayGetValueAtIndex(auths, j)))
                            }
                        finally:
                            core.CFRelease(auths)
                        is_decrypt = "ACLAuthorizationDecrypt" in auth_names
                        is_partition = "ACLAuthorizationPartitionID" in auth_names
                        if not is_decrypt and not is_partition:
                            continue
                        apps = ctypes.c_void_p()
                        desc = ctypes.c_void_p()
                        prompt = ctypes.c_uint32(0)
                        st_acl = int(
                            security.SecACLCopyContents(
                                acl, ctypes.byref(apps), ctypes.byref(desc), ctypes.byref(prompt)
                            )
                        )
                        try:
                            if st_acl != 0:
                                continue
                            if is_decrypt and prompt.value == 0:
                                if not apps.value:
                                    decrypt_ok = True
                                else:
                                    for j in range(int(core.CFArrayGetCount(apps))):
                                        ta = core.CFArrayGetValueAtIndex(apps, j)
                                        if not ta:
                                            continue
                                        data = ctypes.c_void_p()
                                        if (
                                            int(security.SecTrustedApplicationCopyData(ta, ctypes.byref(data))) == 0
                                            and data.value
                                        ):
                                            try:
                                                ln = int(core.CFDataGetLength(data))
                                                ptr = core.CFDataGetBytePtr(data)
                                                if ln > 0 and ptr:
                                                    blob = ctypes.string_at(ptr, ln)
                                                    if _macos_trusted_app_matches_security(blob):
                                                        decrypt_ok = True
                                                        break
                                            finally:
                                                core.CFRelease(data)
                            if is_partition:
                                has_partition = True
                                desc_str = cfstr(desc.value)
                                if desc_str and _macos_partition_plist_allows_apple_tool(desc_str):
                                    partition_ok = True
                        finally:
                            if apps.value:
                                core.CFRelease(apps)
                            if desc.value:
                                core.CFRelease(desc)
                    return 0, True, decrypt_ok and (not has_partition or partition_ok)
                finally:
                    core.CFRelease(acls)
            finally:
                core.CFRelease(access)
        finally:
            core.CFRelease(item)
    finally:
        core.CFRelease(keychain)


def _macos_security_env() -> dict[str, str]:
    return {
        key: os.environ[key]
        for key in ("HOME", "USER", "LOGNAME", "TMPDIR", "CFFIXED_USER_HOME")
        if key in os.environ
    }


def _macos_map_security_exit_code(code: int) -> int:
    return {44: -25300, 36: -25293, 50: -25308, 128: -128}.get(code, -25293)


class _MacOsSecurityKeychain:
    """Upgrade-proof macOS Keychain backend using Apple-signed `/usr/bin/security`."""

    def __init__(self, legacy_keyring: Any, *, allow_migrate: bool = True):
        self._legacy = legacy_keyring
        self._allow_migrate = allow_migrate

    @staticmethod
    def _security_read_raw(service: str, account: str, keychain_path: str) -> str | None:
        proc = subprocess.run(
            [
                _MACOS_SECURITY_BIN,
                "find-generic-password",
                "-s",
                service,
                "-a",
                account,
                "-w",
                keychain_path,
            ],
            env=_macos_security_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode != 0:
            mapped = _macos_map_security_exit_code(proc.returncode)
            if mapped == -25300:
                return None
            raise CredentialStoreError(OSError(mapped, "macOS Keychain read failed"))
        return _macos_decode_security_output(proc.stdout)

    @classmethod
    def _security_read_chunks(
        cls,
        service: str,
        base_account: str,
        manifest: dict[str, Any],
        keychain_path: str,
        *,
        interactive: bool,
    ) -> str:
        svc = _macos_escape_security_arg(service)
        kc = _macos_escape_security_arg(keychain_path)
        lines: list[str] = []
        for idx in range(manifest["chunks"]):
            acct_name = _macos_chunk_account(base_account, manifest["gen"], idx)
            if not interactive:
                st_item, exists, allowed = _macos_inspect_item_access(service, acct_name)
                if st_item != 0:
                    raise CredentialStoreError(OSError(st_item, "macOS Keychain lookup failed"))
                if not exists:
                    raise CredentialStoreError(OSError(-25300, "macOS Keychain chunk missing"))
                if not allowed:
                    raise CredentialStoreError(OSError(-25293, "macOS Keychain chunk access denied"))
            acct = _macos_escape_security_arg(acct_name)
            lines.append(f"find-generic-password -s {svc} -a {acct} -w {kc}\n")
        proc = subprocess.run(
            [_MACOS_SECURITY_BIN, "-i"],
            input="".join(lines).encode("utf-8"),
            env=_macos_security_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0 or proc.stderr:
            raise CredentialStoreError(
                OSError(_macos_map_security_exit_code(proc.returncode), "macOS Keychain chunk read failed")
            )
        chunks = [
            _macos_decode_security_output(line)
            for line in proc.stdout.splitlines()
            if line
        ]
        return _macos_reassemble_chunks(manifest, chunks)

    @classmethod
    def _security_read(
        cls,
        service: str,
        account: str,
        keychain_path: str,
        *,
        interactive: bool,
    ) -> str | None:
        raw = cls._security_read_raw(service, account, keychain_path)
        if raw is None:
            return None
        manifest = _macos_parse_chunk_manifest(raw)
        if manifest is not None:
            return cls._security_read_chunks(
                service, account, manifest, keychain_path, interactive=interactive
            )
        return raw

    @staticmethod
    def _run_security_batch(script: str) -> None:
        proc = subprocess.run(
            [_MACOS_SECURITY_BIN, "-i"],
            input=script.encode("utf-8"),
            env=_macos_security_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0 or proc.stderr:
            raise CredentialStoreError(
                OSError(_macos_map_security_exit_code(proc.returncode), "macOS Keychain write failed")
            )

    @classmethod
    def _cleanup_old_chunks(
        cls,
        service: str,
        base_account: str,
        old_manifest: dict[str, Any],
        keychain_path: str,
    ) -> None:
        try:
            svc = _macos_escape_security_arg(service)
            kc = _macos_escape_security_arg(keychain_path)
            lines = [
                f"delete-generic-password -s {svc} -a {_macos_escape_security_arg(_macos_chunk_account(base_account, old_manifest['gen'], idx))} {kc}\n"
                for idx in range(old_manifest["chunks"])
            ]
            subprocess.run(
                [_MACOS_SECURITY_BIN, "-i"],
                input="".join(lines).encode("utf-8"),
                env=_macos_security_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            pass

    @classmethod
    def _security_write(
        cls,
        service: str,
        account: str,
        password: str,
        keychain_path: str,
        *,
        replace_legacy: bool,
    ) -> None:
        previous_manifest: dict[str, Any] | None = None
        if not replace_legacy:
            try:
                existing = cls._security_read_raw(service, account, keychain_path)
                if existing is not None:
                    previous_manifest = _macos_parse_chunk_manifest(existing)
            except CredentialStoreError:
                previous_manifest = None

        single_line: str | None = None
        try:
            single_line = _macos_build_security_add_line(
                update=not replace_legacy,
                service=service,
                account=account,
                password=password,
                keychain_path=keychain_path,
            )
        except OSError:
            single_line = None

        if single_line is not None:
            if replace_legacy:
                del_proc = subprocess.run(
                    [
                        _MACOS_SECURITY_BIN,
                        "delete-generic-password",
                        "-s",
                        service,
                        "-a",
                        account,
                        keychain_path,
                    ],
                    env=_macos_security_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if del_proc.returncode not in {0, 44}:
                    raise CredentialStoreError(
                        OSError(_macos_map_security_exit_code(del_proc.returncode), "macOS Keychain delete failed")
                    )
            cls._run_security_batch(single_line)
            if previous_manifest is not None:
                cls._cleanup_old_chunks(service, account, previous_manifest, keychain_path)
            return

        gen = secrets.token_hex(6)
        manifest, chunks = _macos_split_payload_into_chunks(password, gen)
        chunk_lines = [
            _macos_build_security_add_line(
                update=True,
                service=service,
                account=_macos_chunk_account(account, gen, idx),
                password=chunk,
                keychain_path=keychain_path,
            )
            for idx, chunk in enumerate(chunks)
        ]
        cls._run_security_batch("".join(chunk_lines))

        manifest_json = json.dumps(manifest, separators=(",", ":"), sort_keys=True)
        manifest_line = _macos_build_security_add_line(
            update=not replace_legacy,
            service=service,
            account=account,
            password=manifest_json,
            keychain_path=keychain_path,
        )
        if replace_legacy:
            del_proc = subprocess.run(
                [
                    _MACOS_SECURITY_BIN,
                    "delete-generic-password",
                    "-s",
                    service,
                    "-a",
                    account,
                    keychain_path,
                ],
                env=_macos_security_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if del_proc.returncode not in {0, 44}:
                cls._cleanup_old_chunks(service, account, manifest, keychain_path)
                raise CredentialStoreError(
                    OSError(_macos_map_security_exit_code(del_proc.returncode), "macOS Keychain delete failed")
                )
        try:
            cls._run_security_batch(manifest_line)
        except CredentialStoreError:
            cls._cleanup_old_chunks(service, account, manifest, keychain_path)
            raise
        if previous_manifest is not None:
            cls._cleanup_old_chunks(service, account, previous_manifest, keychain_path)

    def _migrate_legacy_item(self, service: str, account: str, secret: str, keychain_path: str) -> None:
        lock_name = hashlib.sha256(f"{service}\0{account}".encode()).hexdigest()[:24]
        try:
            with _acquire_lock_file(f"keychain-migrate-{lock_name}.lock"):
                st, exists, allowed = _macos_inspect_item_access(service, account)
                if st == 0 and exists and allowed:
                    return
                try:
                    self._security_write(service, account, secret, keychain_path, replace_legacy=True)
                except (OSError, CredentialStoreError):
                    self._legacy.set_password(service, account, secret)
        except (OSError, RuntimeError):
            pass

    def get_password(self, service: str, account: str) -> str | None:
        st, kc_path, flags = _macos_default_keychain_info()
        if st != 0:
            raise CredentialStoreError(OSError(st, "macOS default Keychain unavailable"))
        st_ui, interactive = _macos_get_keychain_user_interaction()
        if st_ui != 0:
            raise CredentialStoreError(OSError(st_ui, "macOS Keychain interaction query failed"))
        if not interactive and not (flags & _MACOS_K_SEC_UNLOCK_STATE_STATUS):
            raise CredentialStoreError(OSError(-25308, "macOS Keychain is locked"))
        st_item, exists, allowed = _macos_inspect_item_access(service, account)
        if st_item != 0:
            raise CredentialStoreError(OSError(st_item, "macOS Keychain lookup failed"))
        if not exists:
            return None
        if allowed:
            return self._security_read(service, account, kc_path, interactive=interactive)
        # Legacy cdhash-partitioned item: try non-interactive read via current interpreter first,
        # then migrate in-place to `/usr/bin/security` (`apple-tool:`) ownership.
        try:
            with macos_keychain_non_interactive():
                legacy_secret = self._legacy.get_password(service, account)
        except Exception:  # noqa: BLE001 - fall through to interactive/error path safely
            legacy_secret = None
        if isinstance(legacy_secret, str):
            if self._allow_migrate and (flags & _MACOS_K_SEC_WRITE_PERM_STATUS):
                self._migrate_legacy_item(service, account, legacy_secret, kc_path)
            return legacy_secret
        if not interactive:
            raise CredentialStoreError(OSError(-25293, "macOS Keychain authentication failed"))
        secret = self._security_read(service, account, kc_path, interactive=True)
        if isinstance(secret, str) and self._allow_migrate and (flags & _MACOS_K_SEC_WRITE_PERM_STATUS):
            self._migrate_legacy_item(service, account, secret, kc_path)
        return secret

    def set_password(self, service: str, account: str, password: str) -> None:
        st, kc_path, flags = _macos_default_keychain_info()
        if st != 0:
            raise CredentialStoreError(OSError(st, "macOS default Keychain unavailable"))
        st_ui, interactive = _macos_get_keychain_user_interaction()
        if st_ui != 0:
            raise CredentialStoreError(OSError(st_ui, "macOS Keychain interaction query failed"))
        if not interactive and not (flags & _MACOS_K_SEC_UNLOCK_STATE_STATUS):
            raise CredentialStoreError(OSError(-25308, "macOS Keychain is locked"))
        st_item, exists, allowed = _macos_inspect_item_access(service, account)
        if st_item != 0:
            raise CredentialStoreError(OSError(st_item, "macOS Keychain lookup failed"))
        self._security_write(
            service,
            account,
            password,
            kc_path,
            replace_legacy=exists and not allowed,
        )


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


_KEYCHAIN_INTERACTION_LOCK = threading.RLock()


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
    """Keep database keys and connector secrets in one versioned OS credential-store item."""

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
            if os.path.exists(_MACOS_SECURITY_BIN):
                return _MacOsSecurityKeychain(keyring)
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
        except (binascii.Error, UnicodeEncodeError):
            raise RuntimeError(f"Keychain vault contains an invalid {label}") from None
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

    def _load_vault(self) -> dict:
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

    def load(self, name: str) -> bytes | None:
        vault = self._vault
        if vault is None or name not in vault["database_keys"]:
            vault = self._load_vault()
        encoded = vault["database_keys"].get(name)
        raw = self._decode(encoded, "database key") if encoded else None
        if raw and len(raw) >= 16:
            return raw
        return None

    def load_existing(self, name: str) -> bytes:
        """Read a database key without creating any credentials."""
        raw = self.load(name)
        if raw is None:
            raise RuntimeError("existing database key unavailable")
        return raw

    def load_or_create(self, name: str) -> bytes:
        cached = self._vault
        if cached is not None and name in cached["database_keys"]:
            raw = self._decode(cached["database_keys"][name], "database key")
            if len(raw) < 16:
                raise RuntimeError("Keychain vault contains an invalid database key")
            return raw
        with self._vault_lock():
            vault = self._load_vault()
            encoded = vault["database_keys"].get(name)
            if encoded:
                raw = self._decode(encoded, "database key")
                if len(raw) < 16:
                    raise RuntimeError("Keychain vault contains an invalid database key")
                return raw

            raw = secrets.token_bytes(32)
            updated = self._copy_vault(vault)
            updated["database_keys"][name] = self._encode(raw)
            self._persist_vault(updated)
            return raw

    def get_secret(self, name: str) -> bytes | None:
        vault = self._vault
        if vault is None or name not in vault["secrets"]:
            # Another process may have added this connector.
            vault = self._load_vault()
        encoded = vault["secrets"].get(name)
        return self._decode(encoded, "connector secret") if encoded is not None else None

    def set_secret(self, name: str, value: bytes) -> None:
        if not isinstance(value, bytes) or not value:
            raise RuntimeError("connector secret must be nonempty bytes")
        with self._vault_lock():
            vault = self._load_vault()
            updated = self._copy_vault(vault)
            updated["secrets"][name] = self._encode(value)
            self._persist_vault(updated)

    def delete_secret(self, name: str) -> None:
        with self._vault_lock():
            vault = self._load_vault()
            if name in vault["secrets"]:
                updated = self._copy_vault(vault)
                del updated["secrets"][name]
                self._persist_vault(updated)


def _sqlite_file_fingerprint(path: Path) -> tuple[int, int, int]:
    info = path.stat()
    return (info.st_ino, info.st_size, info.st_mtime_ns)


def _is_closed_wal_sqlite(path: Path) -> bool:
    """Return True only when a SQLite file uses WAL mode and has no -wal/-shm sidecars."""
    if Path(f"{path}-wal").exists() or Path(f"{path}-shm").exists():
        return False
    try:
        with path.open("rb") as handle:
            header = handle.read(20)
    except OSError:
        return False
    return (
        len(header) >= 20
        and header[:16] == b"SQLite format 3\x00"
        and header[18:20] == b"\x02\x02"
    )


def sqlite_immutable_snapshot_stale(path: Path, before: tuple[int, int, int]) -> bool:
    """Detect whether a closed WAL database gained sidecars or mutated during an immutable read."""
    if Path(f"{path}-wal").exists() or Path(f"{path}-shm").exists():
        return True
    try:
        return _sqlite_file_fingerprint(path) != before
    except OSError:
        return True


def open_sqlite_readonly(
    path: Path, *, timeout: float = 10.0, allow_immutable: bool = True
) -> tuple[sqlite3.Connection, tuple[int, int, int] | None]:
    """Open SQLite read-only without creating -wal/-shm sidecars on closed WAL files.

    Active WAL databases (where -wal or -shm already exists) open with plain mode=ro
    so committed uncheckpointed WAL frames remain visible.
    """
    use_immutable = allow_immutable and _is_closed_wal_sqlite(path)
    before = _sqlite_file_fingerprint(path) if use_immutable else None
    uri = f"{path.as_uri()}?mode=ro&immutable=1" if use_immutable else f"{path.as_uri()}?mode=ro"
    db = sqlite3.connect(uri, uri=True, timeout=timeout)
    try:
        db.execute("pragma query_only=on")
    except Exception:
        db.close()
        raise
    if before is not None and sqlite_immutable_snapshot_stale(path, before):
        db.close()
        return open_sqlite_readonly(path, timeout=timeout, allow_immutable=False)
    return db, before


_LEGACY_AX_AUDIT_TRIGGER = """
create trigger if not exists block_legacy_ax_audit
before insert on audit
when new.operation = 'messages.otp'
  and exists (select 1 from store_meta where key = 'ax_stable_replay_v1:' || new.resource)
  and not exists (
    select 1 from store_meta
    where key = 'sms_audit_token:' || new.resource and value = new.created_at
  )
begin
  select raise(abort, 'legacy_ax_replay_unsupported');
end;
"""


def _parse_utc_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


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
        self._ro_immutable_before: tuple[int, int, int] | None = None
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

            self._init_cipher(key)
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
            self.db.execute(_LEGACY_AX_AUDIT_TRIGGER)
            self.db.commit()
            # Older releases used the plaintext OTP in the ``otp-used`` key.  The
            # current broker stores only a non-secret hash in ``otp-consumed``;
            # remove legacy keys as soon as a compatible store is opened so a code
            # cannot remain in SQLite identifiers indefinitely.
            self.purge_legacy_otp_markers()
        except Exception:
            self.db.close()
            raise

    @classmethod
    def open_readonly(
        cls, path: Path, key: bytes, *, allow_immutable: bool = True
    ) -> "Store":
        """Open existing state without setup, permission repair or legacy cleanup."""
        path = Path(path).expanduser().absolute()
        for file in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
            try:
                info = file.lstat()
            except FileNotFoundError:
                if file == path:
                    raise
                continue
            if not stat.S_ISREG(info.st_mode) or (
                _posix_getuid is not None and (info.st_uid != _posix_getuid() or info.st_mode & 0o077)
            ):
                raise PermissionError("unsafe store file")
        store = cls.__new__(cls)
        store._path = path
        store._identity = path.stat()
        store._init_cipher(key)
        store.db, store._ro_immutable_before = open_sqlite_readonly(
            path, timeout=10.0, allow_immutable=allow_immutable
        )
        try:
            store.db.row_factory = sqlite3.Row
            store.db.execute("pragma busy_timeout=10000")
        except Exception:
            store.db.close()
            raise
        return store

    def _init_cipher(self, key: bytes) -> None:
        raw_key = key[:32].ljust(32, b"0")
        self.cipher = Fernet(base64.urlsafe_b64encode(raw_key))
        self._ax_index_key = hmac.digest(raw_key, b"agent-autofill/ax-replay/v1", "sha256")

    def ax_replay_key(self, source: str, sender: str, body: str) -> str:
        """Bind identical previews across display label changes without a public code hash."""
        mac = hmac.new(self._ax_index_key, digestmod="sha256")
        for field in (source, sender, body):
            data = field.encode()
            mac.update(len(data).to_bytes(8, "big"))
            mac.update(data)
        return mac.hexdigest()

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
        with self.db:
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

    def sms_consumed_count(self, keys: set[str]) -> int:
        """Count replay alias keys already present without writing to SQLite."""
        ordered = sorted(keys)
        if not ordered:
            return 0
        present = 0
        for idx in range(0, len(ordered), 400):
            chunk = ordered[idx : idx + 400]
            placeholders = ",".join("?" for _ in chunk)
            present += int(
                self.db.execute(
                    f"select count(*) from kv where namespace='otp-consumed' and key in ({placeholders})",
                    chunk,
                ).fetchone()[0]
            )
        return present

    def has_legacy_ax_audit(
        self, source: str, conversation_id: str, cutoff: datetime
    ) -> bool:
        """Detect recent AX SMS audits written without stable replay protection."""
        rows = self.db.execute(
            "select created_at, metadata from audit "
            "where operation='messages.otp' and resource=? order by id desc",
            (source,),
        )
        for row in rows:
            audit_dt = _parse_utc_timestamp(row["created_at"])
            if audit_dt is not None and audit_dt < cutoff:
                continue
            raw_meta = row["metadata"]
            if not isinstance(raw_meta, str):
                continue
            try:
                meta = self._open(raw_meta)
            except (ValueError, json.JSONDecodeError):
                try:
                    meta = json.loads(raw_meta)
                except json.JSONDecodeError:
                    continue
            if not isinstance(meta, dict) or meta.get("ax_replay_v1") is True:
                continue
            msg_id = meta.get("message_id")
            if not isinstance(msg_id, str) or not msg_id.startswith("ax:"):
                continue
            row_conv = meta.get("conversation_id")
            if not isinstance(row_conv, str) or row_conv == conversation_id:
                return True
        return False

    def claim_and_audit_sms(
        self,
        keys: set[str],
        value: Any,
        *,
        agent_id: str,
        source: str,
        created_at: str,
        metadata: dict[str, Any],
        is_ax: bool,
        conversation_id: str,
        cutoff: datetime,
    ) -> str:
        """Atomically claim SMS replay aliases and record the messages.otp audit.

        Returns ``"claimed"``, ``"consumed"``, or ``"legacy_ax_isolated"``.
        For AX sources, enforces mutual exclusion against legacy readers that hash
        mutable display timestamps: rejects if a recent legacy AX audit already
        exists, and records ``ax_stable_replay_v1:<source>`` so subsequent legacy
        inserts into ``audit`` abort before delivery.
        """
        ordered = sorted(keys)
        if not ordered:
            return "consumed"
        sealed_keys = [(key, self._seal(value)) for key in ordered]
        audit_meta = dict(metadata)
        if is_ax:
            audit_meta["ax_replay_v1"] = True
        sealed_audit = self._seal(_redact_audit(audit_meta))
        with self.db:
            self.db.execute("begin immediate")
            if is_ax and self.has_legacy_ax_audit(source, conversation_id, cutoff):
                self.db.rollback()
                return "legacy_ax_isolated"
            inserted = sum(
                self.db.execute(
                    "insert into kv(namespace,key,value) values('otp-consumed',?,?) "
                    "on conflict(namespace,key) do nothing",
                    pair,
                ).rowcount
                for pair in sealed_keys
            )
            if inserted < len(ordered):
                return "consumed"
            if is_ax:
                self.db.execute(
                    "insert or replace into store_meta(key, value) values (?, '1')",
                    (f"ax_stable_replay_v1:{source}",),
                )
            token_key = f"sms_audit_token:{source}"
            self.db.execute(
                "insert or replace into store_meta(key, value) values (?, ?)",
                (token_key, created_at),
            )
            self.db.execute(
                "insert into audit(agent_id,operation,resource,created_at,metadata) values(?,?,?,?,?)",
                (agent_id, "messages.otp", source, created_at, sealed_audit),
            )
            self.db.execute("delete from store_meta where key=?", (token_key,))
        return "claimed"

    def claim_sms(self, keys: set[str], value: Any) -> bool:
        """Publish all replay aliases atomically, even when upgrading a prior claim.

        Only the writer that inserted every key may deliver. A legacy writer
        contending on the same locator participates in the same uniqueness check.
        """
        ordered = sorted(keys)
        if not ordered:
            return False
        sealed = [(key, self._seal(value)) for key in ordered]
        with self.db:
            self.db.execute("begin immediate")
            inserted = sum(
                self.db.execute(
                    "insert into kv(namespace,key,value) values('otp-consumed',?,?) "
                    "on conflict(namespace,key) do nothing",
                    pair,
                ).rowcount
                for pair in sealed
            )
        return inserted == len(ordered)

    def put_if_absent(self, namespace: str, key: str, value: Any) -> bool:
        """Insert one value only when its namespace/key is unused.

        SQLite's primary key makes this safe when more than one broker process
        tries to consume the same one-time marker at once.  A failed insert is
        a normal "already present" result; other database failures still
        propagate to the caller.
        """

        sealed = self._seal(value)
        try:
            with self.db:
                self.db.execute(
                    "insert into kv values (?,?,?)", (namespace, key, sealed)
                )
        except sqlite3.IntegrityError:
            return False
        return True

    def update_if(
        self,
        namespace: str,
        key: str,
        predicate,
        update,
    ) -> bool:
        """Update one sealed value while holding SQLite's write lock."""

        with self.db:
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
            return True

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
