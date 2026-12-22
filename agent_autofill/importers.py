# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Import only explicitly selected local exports into the shared encrypted store."""

import csv
import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

from .chrome import _deduplicate_logins, _opaque_hash_id, _revision_time
from .models import now_iso
from .service import Broker, BrokerError, _normalize_origin

FORMATS = ("1password", "bitwarden", "apple-passwords", "apple", "chrome")
_IDENTITY = {
    "firstName": "first_name",
    "middleName": "middle_name",
    "lastName": "last_name",
    "email": "email",
    "phone": "phone",
    "address1": "street",
    "address2": "address_line2",
    "city": "city",
    "state": "state",
    "postalCode": "postcode",
    "country": "country",
    "company": "company",
    "title": "title",
}


class ExportError(ValueError):
    """User-facing export errors never quote input or paths."""


def _login(
    name: str,
    urls: Iterable[str],
    user: str,
    password: str,
    otp: str | None,
    revision: str | int | None,
) -> dict:
    origins = list(
        dict.fromkeys(
            _normalize_origin(url)
            for url in urls
            if url and urlsplit(url).scheme in {"http", "https"}
        )
    )
    if not origins or not password:
        return {}
    entry: dict = {
        "name": name or origins[0],
        "origin": origins[0],
        "username": user or "",
        "password": password,
        "updated_at": revision,
    }
    if len(origins) > 1:
        entry["linked_origins"] = origins[1:]
    if otp:
        otp = otp.strip()
        if not otp.startswith("otpauth://"):
            otp = "otpauth://totp/Imported?secret=" + "".join(otp.split())
        entry["totp_uri"] = otp
    return entry


def _csv_rows(path: Path) -> Iterator[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        headings = {s.strip().lower() for s in reader.fieldnames or []}
        if "password" not in headings or not {"url", "website"} & headings:
            raise ExportError("Expected an export with URL and password columns")
        for raw in reader:
            row = {k.strip().lower(): v or "" for k, v in raw.items()}
            if row.get("archived", "").strip().lower() in ("true", "yes", "1"):
                yield {}
                continue
            yield _login(
                row.get("title") or row.get("name", ""),
                [row.get("url") or row.get("website", "")],
                row.get("username", ""),
                row["password"],
                row.get("otpauth") or row.get("one-time password") or row.get("totp"),
                row.get("date_last_used") or row.get("updated_at"),
            )


def _onepassword(document: dict | list) -> Iterator[dict]:
    if isinstance(document, list):
        items = document
    elif "accounts" in document:
        items = [
            item
            for account in document["accounts"]
            for vault in account["vaults"]
            for item in vault["items"]
        ]
    else:
        if (
            "items" not in document
            and not {"overview", "fields", "urls", "url"} & document.keys()
        ):
            raise ExportError("Expected a 1Password export")
        items = document["items"] if "items" in document else [document]
    for item in items:
        if item.get("trashed") or str(item.get("state", "active")).lower() != "active":
            yield {}
            continue
        overview = item.get("overview", item)
        details = item.get("details", item)
        urls = [overview.get("url")] + [
            u.get("url", u.get("href")) if isinstance(u, dict) else u
            for u in overview.get("urls", [])
        ]
        fields = {
            str(
                f.get("designation") or f.get("purpose") or f.get("type")
            ).lower(): f.get("value")
            for f in details.get("loginFields", details.get("fields", []))
        }
        for section in details.get("sections", []):
            for field in section.get("fields", []):
                value = field.get("value")
                if isinstance(value, dict) and "totp" in value:
                    fields["otp"] = value["totp"]
        yield _login(
            overview.get("title"),
            urls,
            fields.get("username") or details.get("username"),
            fields.get("password") or details.get("password"),
            fields.get("otp") or fields.get("totp") or details.get("totp"),
            item.get("updatedAt") or item.get("updated_at"),
        )


def _bitwarden(document: dict) -> Iterator[dict]:
    if document.get("encrypted"):
        raise ExportError("Select an unencrypted Bitwarden JSON export")
    for index, item in enumerate(document["items"]):
        if item.get("deletedDate"):
            yield {}
        elif item.get("type") == 1:
            login = item["login"]
            yield _login(
                item.get("name"),
                [uri.get("uri") for uri in login.get("uris") or []],
                login.get("username"),
                login.get("password"),
                login.get("totp"),
                item.get("revisionDate") or item.get("updated_at"),
            )
        elif item.get("type") == 4:
            identity = item["identity"]
            key = _opaque_hash_id(
                "bitwarden", item.get("id") or f"{index}:{item.get('name', '')}"
            )
            persona = item.get("persona") or identity.get("persona") or "bw_" + key
            for source, semantic in _IDENTITY.items():
                if identity.get(source):
                    yield {
                        "field_id": f"bw_{key}.{semantic}",
                        "category": "identity",
                        "display_name": semantic.replace("_", " "),
                        "persona": persona,
                        "value": identity[source],
                    }
        else:
            yield {}


def _read(path: Path, source: str) -> Iterator[dict]:
    if source in {"chrome", "apple"} or (
        source == "1password" and path.suffix.lower() == ".csv"
    ):
        yield from _csv_rows(path)
    elif source == "bitwarden":
        yield from _bitwarden(json.loads(path.read_text(encoding="utf-8-sig")))
    elif path.suffix.lower() == ".1pux":
        with ZipFile(path) as archive:
            yield from _onepassword(json.loads(archive.read("export.data")))
    else:
        yield from _onepassword(json.loads(path.read_text(encoding="utf-8-sig")))


def import_exports(
    source: str, paths: Iterable[str | Path], broker: Broker, *, confirmed: bool = False
) -> dict:
    """Validate the whole selection before writing any records or audit entries."""
    if source not in FORMATS:
        raise ExportError("Unknown export format")
    if source == "apple-passwords":
        source = "apple"
    counts = dict(
        added=0, updated=0, unchanged=0, skipped=0, duplicates=0, profile_fields=0
    )
    logins: list[dict] = []
    profiles: dict[str, dict] = {}
    records = []
    expected = []
    try:
        for path in paths:
            for entry in _read(Path(path), source):
                if not entry:
                    counts["skipped"] += 1
                elif "field_id" in entry:
                    profiles[entry["field_id"]] = entry
                else:
                    logins.append(entry)
        unique = _deduplicate_logins(logins)
        counts["duplicates"] = len(logins) - len(unique)
        counts["profile_fields"] = len(profiles)
        for namespace, entries in (("credential", unique), ("profile", profiles)):
            for key, entry in entries.items():
                prior = broker.store.get(namespace, key)
                entry["provenance"] = {"source": source + "-export"}
                if prior:
                    for field in (
                        "allowed_origins",
                        "allowed_purposes",
                        "note",
                        "sensitivity",
                    ):
                        if field in prior:
                            entry[field] = prior[field]
                if namespace == "credential":
                    entry["credential_id"] = key
                    saved_time = _revision_time(
                        {"date_last_used": (prior or {}).get("date_last_used")}
                    )
                    if saved_time > (entry.get("date_last_used") or ""):
                        counts["skipped"] += 1
                        continue
                    record = broker._prepare_credential_record(entry)
                    if prior:
                        record["created_at"] = prior["created_at"]
                else:
                    record = broker._prepare_profile_record(entry)
                if prior and all(
                    prior.get(k) == v for k, v in record.items() if k != "updated_at"
                ):
                    counts["unchanged"] += 1
                    continue
                counts["updated" if prior else "added"] += 1
                expected.append((namespace, key, prior))
                records.append((namespace, key, record))
    except ExportError:
        raise
    except (
        OSError,
        BadZipFile,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        OverflowError,
        RuntimeError,
        BrokerError,
        csv.Error,
    ):
        raise ExportError("Unreadable, invalid or conflicting export data") from None
    if confirmed is True and records:
        broker.store.apply_changes(
            records,
            [],
            expected=expected,
            audits=[("local-admin", "vault.import", source, now_iso(), counts)],
        )
    return {"status": "complete" if confirmed is True else "preview", **counts}


def import_1password(path: str | Path, broker: Broker) -> dict:
    return import_exports("1password", [path], broker, confirmed=True)


def import_bitwarden(path: str | Path, broker: Broker) -> dict:
    return import_exports("bitwarden", [path], broker, confirmed=True)
