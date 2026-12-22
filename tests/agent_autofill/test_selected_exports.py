# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
import json
from zipfile import ZipFile

import pytest

from agent_autofill import chrome, cli, cli_parser, importers
from agent_autofill.service import CredentialUseError
from evals.autofill.probes import AGENT, ORIGIN, PASSWORD, RECIPIENT, vault

SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
URI = f"otpauth://totp/Synthetic?secret={SEED}"
SSO = "https://portal.test"


def assert_private(broker, result):
    summary = json.dumps([result, broker.store.audits()])
    for text in (PASSWORD, RECIPIENT, SEED, ORIGIN, SSO, "Fixture Name"):
        assert text not in summary


@pytest.mark.parametrize("extension", ["1pux", "json", "csv"])
def test_onepassword_preview_and_import(tmp_path, extension):
    b = vault().broker
    file = tmp_path / ("selected." + extension)
    item = {
        "overview": {
            "title": "Fixture Name",
            "url": ORIGIN,
            "urls": [{"url": ORIGIN + "/login"}, {"url": SSO + "/start"}],
        },
        "details": {
            "loginFields": [
                {"designation": "username", "value": RECIPIENT},
                {"designation": "password", "value": PASSWORD},
            ],
            "sections": [{"fields": [{"value": {"totp": URI}}]}],
        },
    }
    document = {
        "accounts": [{"vaults": [{"items": [item, dict(item, state="archived")]}]}]
    }
    if extension == "1pux":
        with ZipFile(file, "w") as archive:
            archive.writestr("export.data", json.dumps(document))
            archive.writestr("../ignored.txt", "unused")
    elif extension == "json":
        file.write_text(json.dumps(document))
    else:
        file.write_text(
            f"Title,Url,Username,Password,OTPAuth\nFixture Name,{ORIGIN},{RECIPIENT},{PASSWORD},{URI}\n"
        )
    preview = importers.import_exports("1password", [file], b)
    assert preview["added"] == 1 and preview["status"] == "preview"
    assert not b.list_credentials() and not b.store.audits()
    result = importers.import_1password(file, b)
    assert result == dict(preview, status="complete")
    assert_private(b, result)
    (meta,) = b.list_credentials()
    if extension != "csv":
        assert meta["linked_origins"] == [SSO] and meta["allowed_origins"] == [ORIGIN]
    assert meta["has_totp"] and SEED not in str(meta)
    assert b.store.get("credential", meta["credential_id"])["totp_uri"] == URI
    assert importers.import_1password(file, b)["unchanged"] == 1


def test_bitwarden_personas_linked_origins_and_atomic_validation(tmp_path):
    b = vault().broker
    path = tmp_path / "fixture.json"
    items = [
        {
            "name": "Fixture Name",
            "type": 4,
            "persona": "guardian",
            "identity": {"firstName": "Synthetic", "email": RECIPIENT},
        },
        {
            "name": "Fixture Name",
            "type": 1,
            "login": {
                "username": RECIPIENT,
                "password": PASSWORD,
                "totp": "bad-secret",
                "uris": [{"uri": ORIGIN}, {"uri": SSO}],
            },
        },
    ]
    for encrypted in (False, True):
        path.write_text(json.dumps({"encrypted": encrypted, "items": items}))
        with pytest.raises(importers.ExportError) as exc:
            importers.import_bitwarden(path, b)
        assert "bad-secret" not in str(exc.value)
        assert not b.store.db.execute(
            "select 1 from kv where namespace in ('profile','credential')"
        ).fetchall()
    items[1]["login"]["totp"] = SEED
    path.write_text(json.dumps({"encrypted": False, "items": items}))
    result = importers.import_bitwarden(path, b)
    assert result["added"] == 3 and result["profile_fields"] == 2
    assert_private(b, result)
    (meta,) = b.match_credentials(SSO)
    assert meta["has_totp"] and meta["linked_origins"] == [SSO]
    fields = b.request_profile_fields(
        AGENT, ["email"], ORIGIN, "intake", persona="guardian"
    )
    assert next(iter(fields.values()))["value"] == RECIPIENT


def test_selected_apple_csv_and_chrome_profiles_cli(tmp_path, monkeypatch, capsys):
    b = vault().broker
    monkeypatch.setattr(cli, "_broker", lambda _: b)
    apple = tmp_path / "apple.csv"
    apple.write_text(
        "Title,URL,Username,Password,Notes,OTPAuth\n"
        f"Clinic,{ORIGIN}/login,{RECIPIENT},{PASSWORD},,{URI}\n",
        encoding="utf-8-sig",
    )
    args = ["import", "apple", str(apple)]
    assert cli_parser.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["added"] == 1 and b.list_credentials() == []
    assert cli_parser.main(args + ["--confirm"]) == 0
    assert_private(b, json.loads(capsys.readouterr().out))
    assert b.list_credentials()[0]["has_totp"]
    a = tmp_path / "profile1.csv"
    z = tmp_path / "profile2.csv"
    header = "url,username,password,date_last_used\n"
    a.write_text(
        header
        + f"{ORIGIN},secondary,newer,20\nhttps://login.care.test,secondary,newer,20\n"
    )
    z.write_text(header + f"{ORIGIN},secondary,older,10\n{ORIGIN},third,newer,10\n")
    for paths in ([a, z], [z, a]):
        assert importers.import_exports("chrome", paths, b)["duplicates"] == 2
    assert cli_parser.main(["import", "chrome", str(a), str(z), "--confirm"]) == 0
    assert json.loads(capsys.readouterr().out)["added"] == 2
    assert importers.import_exports("chrome", [z], b, confirmed=True)["skipped"] == 1
    assert len(b.list_credentials()) == 3
    (second,) = b.match_credentials(ORIGIN, username_hint="secondary")
    assert b.store.get("credential", second["credential_id"])["password"] == "newer"
    assert second["linked_origins"] == ["https://login.care.test"]


def test_existing_credential_save_requires_exact_origin_and_boolean():
    b = vault().broker
    b.put_credential("fixture", "Fixture", ORIGIN, RECIPIENT, PASSWORD)
    for approval in [None, 1, False, "true"]:
        with pytest.raises(CredentialUseError, match="confirmed"):
            b.request_credential_use(
                AGENT,
                "fixture",
                ORIGIN,
                "save",
                fill_mode="chrome_save",
                confirmed=approval,
            )
    with pytest.raises(CredentialUseError):
        b.request_credential_use(
            AGENT,
            "fixture",
            "https://login.care.test",
            "save",
            fill_mode="chrome_save",
            confirmed=True,
        )
    result = b.request_credential_use(
        AGENT, "fixture", ORIGIN, "save", fill_mode="chrome_save", confirmed=True
    )
    assert PASSWORD not in str(result)
    assert_private(b, {})
    stored = b.consume_credential_handle(result["handle"], AGENT, ORIGIN)
    assert stored["password"] == PASSWORD and stored["fill_mode"] == "chrome_save"
    with pytest.raises(CredentialUseError):
        b.consume_credential_handle(result["handle"], AGENT, ORIGIN)


def test_sequential_profile_sync_preserves_recent_and_separate_logins(
    tmp_path, monkeypatch
):
    b = vault().broker
    rows = []
    monkeypatch.setattr(chrome, "_read_chrome_passwords", lambda *args: rows)
    for index, (host, user, value, stamp) in enumerate(
        [
            ("care.test", "sample", PASSWORD, 20),
            ("login.care.test", "sample", PASSWORD, 21),
            ("care.test", "sample", "previous", 10),
            ("login.care.test", "second", PASSWORD, 25),
            ("other.care.test", "sample", "different", 26),
        ]
    ):
        rows[:] = [
            dict(
                origin="https://" + host,
                hostname=host,
                username=user,
                password=value,
                updated_at=stamp,
            )
        ]
        chrome.sync_chrome_password_manager(
            tmp_path / f"Profile {index}", b, approved=True
        )
    assert len(b.list_credentials()) == 3
    stored = [
        b.store.get("credential", meta["credential_id"])
        for meta in b.list_credentials()
    ]
    assert sorted(r["password"] for r in stored) == sorted(
        [PASSWORD, PASSWORD, "different"]
    )


def test_ambiguous_conflicts_and_invalid_archives_are_value_free(tmp_path):
    b = vault().broker
    path = tmp_path / "selected.csv"
    path.write_text(
        "url,username,password\n" + f"{ORIGIN},sample,old\n{ORIGIN},sample,{PASSWORD}\n"
    )
    for fmt, selected in [("chrome", path), ("1password", path.with_suffix(".1pux"))]:
        with pytest.raises(importers.ExportError) as exc:
            importers.import_exports(fmt, [selected], b, confirmed=True)
        assert PASSWORD not in str(exc.value) and ORIGIN not in str(exc.value)
    assert not b.list_credentials()
