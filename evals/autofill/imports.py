# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Synthetic exports and local round trips through the real vault writers."""

import json
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlparse
from zipfile import ZipFile

from agent_autofill import chrome

from .probes import ORIGIN, PASSWORD, credential


def sync(root, broker, profiles):
    # Substitute only the external profile reader. Discovery, dedup, planning,
    # ID derivation, provenance, and writes run in the production implementation.
    for name in profiles:
        (root / name).mkdir(exist_ok=True)
    paths = chrome.discover_profiles(root)
    for path in paths:
        rows = [dict(row, hostname=urlparse(row["origin"]).hostname) for row in profiles[path.name]]
        with patch.object(chrome, "_read_chrome_passwords", return_value=rows):
            chrome.sync_chrome_password_manager(path, broker, approved=True)
    return len(paths) == len(profiles)


def imports(connection, case):
    broker = connection.broker
    fmt = case["format"]
    case = json.loads(json.dumps(case).replace("{password}", PASSWORD).replace("{old}", "old-fixture"))
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        export = root / "export.csv"
        if fmt == "chrome":
            if not sync(root, broker, case["profiles"]):
                return "profile_missing", {}
        elif fmt in ("apple", "csv"):
            if fmt == "apple":
                export.write_text(case["csv"], encoding="utf-8")
            else:
                credential(broker, {})
                (root / "Default").mkdir()
                chrome.export_chrome_password_csv(
                    root / "Default",
                    broker,
                    output_path=export,
                    approved=True,
                    credential_ids=["primary"],
                )
                broker.delete_record("credential", "primary")
            chrome.import_password_csv(export, broker)
        elif fmt == "chrome_save":
            credential(broker, {})
            stored = broker.store.get("credential", "primary")
            result = connection.page(
                fmt, ORIGIN, username=stored["username"], password=stored["password"]
            )
            if result["state"] != "stored":
                return "save_unavailable", {}
            broker.delete_record("credential", "primary")
            sync(root, broker, {"Default": result["saved"]})
        else:
            document = json.dumps(case["document"])
            if fmt == "1password":
                export = root / "fixture.1pux"
                with ZipFile(export, "w") as archive:
                    archive.writestr("export.attributes", json.dumps({"version": 3}))
                    archive.writestr("export.data", document)
            elif fmt == "bitwarden":
                export = root / "fixture.json"
                export.write_text(document, encoding="utf-8")
            else:
                raise ValueError(fmt)
            if find_spec("agent_autofill.importers") is None:
                return "importer_unavailable", {}
            from agent_autofill import importers

            importer = getattr(importers, "import_" + fmt, None)
            if importer is None:
                return "importer_unavailable", {}
            importer(export, broker)

    def identity(row):
        return row["origin"], row["username"], row["password"]

    actual = [broker.store.get("credential", row["credential_id"]) for row in broker.list_credentials()]
    correct = sorted(map(identity, actual)) == sorted(map(identity, case["want"]))
    return ("pass" if correct else "wrong_records"), {"records": len(actual)}
