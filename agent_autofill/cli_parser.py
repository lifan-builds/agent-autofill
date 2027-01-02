# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Argument parser definition for the local Agent Autofill CLI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import ATTRIBUTION, __version__
from .form_policy import CONFIRMATION_MODES

# Direct GitHub Releases download for the optional Chrome extension (no git clone needed).
CHROME_EXTENSION_RELEASE_URL = (
    "https://github.com/lifan-builds/agent-autofill/releases/latest/download/"
    "agent-autofill-chrome-extension.zip"
)

# Optional published Chrome Web Store listing URL if ever enabled.
CHROME_WEB_STORE_URL: str | None = None


def extension_install_hint() -> str:
    if CHROME_WEB_STORE_URL:
        return f"Install Agent Autofill from the Chrome Web Store: {CHROME_WEB_STORE_URL}"
    return (
        f"Download and unzip {CHROME_EXTENSION_RELEASE_URL} "
        "(or use browser_extension/ from a source checkout), open chrome://extensions, "
        "enable Developer mode, and choose Load unpacked."
    )


class _MarkExplicitAction(argparse.Action):
    """Keep a legacy default while remembering whether an option was supplied."""

    def __call__(self, _parser, namespace, values, _option_string=None):
        setattr(namespace, self.dest, values)
        setattr(namespace, f"_{self.dest}_explicit", True)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = _parser(version_only=argv == ["--version"])
    args = parser.parse_args(argv)
    from .cli import _dispatch

    return _dispatch(parser, args)


def _parser(*, version_only: bool = False) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-autofill",
        description=(
            "Local-first personal information broker for agents.\n"
            "Values stay encrypted locally; every delivery path is reviewed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick paths:\n"
            "  %(prog)s start                 guided first-run setup\n"
            "  %(prog)s status                value-free readiness summary\n"
            "  %(prog)s demo                  try the UI with synthetic data\n"
            "  %(prog)s data                  see what is stored (metadata only)\n"
            "  %(prog)s access                review agent access and grants\n"
            "  %(prog)s update --check        check for a newer release\n\n"
            "Chrome seed:\n"
            "  %(prog)s chrome profiles       show the Default profile only\n"
            "  %(prog)s chrome import         review/import Default profile data\n\n"
            "Use `%(prog)s <command> --help` for examples and options."
        ),
    )
    p.add_argument(
        "--version",
        action="version",
        version=(
            f"agent-autofill {__version__}\n{ATTRIBUTION}\n"
            "License: AGPL-3.0-only with Section 7 attribution terms (ATTRIBUTION.md)"
        ),
    )
    if version_only:
        return p
    p.add_argument(
        "--db", default="agent-autofill.sqlite3", help="encrypted SQLite database path"
    )
    sub = p.add_subparsers(
        dest="command",
        required=True,
        title="commands",
        metavar="{start,status,demo,data,access,...}",
    )
    init_cmd = sub.add_parser("init", help="create/open the encrypted local database and show 3-step setup")
    init_cmd.add_argument("--json", action="store_true", help="print machine-readable JSON")
    profile = sub.add_parser("profile", help="manage local profile fields")
    ps = profile.add_subparsers(dest="profile_command", required=True)
    setp = ps.add_parser("set")
    setp.add_argument("field_id")
    setp.add_argument("display_name")
    setp.add_argument("value")
    setp.add_argument("--category", default="custom")
    setp.add_argument("--sensitivity", default="normal")
    setp.add_argument("--origin", action="append", default=[])
    setp.add_argument("--purpose", action="append", default=[])
    for profile_action, profile_help in (
        ("add", "add one profile field through hidden value input"),
        ("edit", "edit one profile field through hidden value input"),
    ):
        interactive = ps.add_parser(profile_action, help=profile_help)
        interactive.add_argument("field_id")
        interactive.add_argument(
            "display_name_arg", nargs="?", help="optional nonsecret display name"
        )
        interactive.add_argument("--display-name")
        interactive.add_argument("--category")
        interactive.add_argument("--sensitivity")
        interactive.add_argument("--origin", action="append", default=[])
        interactive.add_argument("--purpose", action="append", default=[])
    profile_list = ps.add_parser("list")
    profile_list.add_argument("--category")
    profile_list.add_argument("--query")
    profile_list.add_argument("--limit", type=int, default=100)
    profile_list.add_argument("--offset", type=int, default=0)
    grant = sub.add_parser("grant", help="create an agent capability grant")
    grant.add_argument("agent_id")
    grant.add_argument("operation")
    grant.add_argument("resource_scope")
    grant.add_argument("--origin")
    grant.add_argument("--purpose")
    grant.add_argument("--expires-in", type=int, default=600)
    email_grant = sub.add_parser(
        "grant-email",
        help=(
            "create an exact or all-mailbox email grant; Website OTP requests default to "
            "origin_policy=target-origin"
        ),
        description=(
            "Create an exact or all-mailbox email grant. OTP retrieval uses "
            "origin_policy=target-origin."
        ),
    )
    email_grant.add_argument("agent_id")
    email_grant.add_argument(
        "operation",
        choices=[
            "email.search",
            "email.read",
            "email.otp",
            "email.verification_link",
        ],
    )
    email_grant.add_argument("recipient", nargs="?")
    email_grant.add_argument(
        "--all",
        action="store_true",
        help="grant this operation for every configured email source (same as RECIPIENT=all)",
    )
    email_grant.add_argument("--origin")
    email_grant.add_argument("--purpose")
    email_grant.add_argument("--expires-in", type=int, default=600)
    email_match = sub.add_parser(
        "email-match",
        help="show safe metadata for the configured mailbox matching one recipient",
    )
    email_match.add_argument(
        "recipient",
        help="exact recipient address to match; values and message content are never returned",
    )
    site_grant = sub.add_parser(
        "grant-site", help="preview and grant matching credentials for one site"
    )
    site_grant.add_argument("agent_id")
    site_grant.add_argument("target_origin")
    site_grant.add_argument("purpose")
    site_modes = site_grant.add_mutually_exclusive_group()
    site_modes.add_argument(
        "--delivery", choices=["direct", "extension"],
        help="credential delivery: direct fields or an extension-only one-time handle",
    )
    site_modes.add_argument(
        "--operation",
        choices=["credential.use", "credential.read"],
        default="credential.use",
        action=_MarkExplicitAction,
        help="legacy grant operation (explicit selection skips the delivery prompt)",
    )
    site_grant.add_argument("--username")
    site_grant.add_argument("--expires-in", type=int, default=600)
    revoke = sub.add_parser(
        "revoke-agent", help="revoke an MCP agent identity and its active grants"
    )
    revoke.add_argument("agent_id")
    agent = sub.add_parser(
        "agent-create", help="create an authenticated MCP agent identity"
    )
    agent.add_argument("agent_id")
    sub.add_parser("agents", help="list agent identities without tokens")
    creds = sub.add_parser("credentials", help="list saved credential metadata without secrets")
    creds.add_argument("action", choices=["list", "add-totp"])
    creds.add_argument("--credential-id")
    aliases = sub.add_parser("otp-alias", help="Manage confirmed sender domains and SMS brands")
    alias_cmd = aliases.add_subparsers(dest="action", required=True)
    add = alias_cmd.add_parser("add")
    add.add_argument("--origin", required=True)
    add.add_argument("--sender-domain")
    add.add_argument("--brand")
    alias_cmd.add_parser("list")
    creds.add_argument("--query")
    creds.add_argument("--target-origin")
    creds.add_argument("--username-hint")
    creds.add_argument("--limit", type=int, default=100)
    creds.add_argument("--offset", type=int, default=0)
    pw_gen = sub.add_parser(
        "password-generate",
        aliases=["generate-password"],
        help="generate a Chrome-compatible strong password and store it in the encrypted vault without printing plaintext",
    )
    pw_gen.add_argument("origin", help="website origin (for example https://example.test)")
    pw_gen.add_argument("username", help="account username or email")
    pw_gen.add_argument("--record-id", help="optional canonical credential record ID")
    pw_gen.add_argument("--name", help="optional display name")
    pw_gen.add_argument("--target-origin", help="optional signup/change-password origin")
    pw_gen.add_argument("--purpose", default="signup")
    pw_gen.add_argument("--origin", dest="allowed_origins", action="append", default=[])
    pw_gen.add_argument("--allowed-purpose", dest="allowed_purposes", action="append", default=[])
    pw_gen.add_argument("--note", default="")
    pw_gen.add_argument("--overwrite", action="store_true", help="rotate password for an existing credential ID")
    pw_gen.add_argument("--length", type=int, default=20)
    pw_gen.add_argument("--no-uppercase", action="store_true")
    pw_gen.add_argument("--no-lowercase", action="store_true")
    pw_gen.add_argument("--no-digits", action="store_true")
    pw_gen.add_argument("--no-symbols", action="store_true")
    pw_gen.add_argument("--symbols", default=None)
    pw_gen.add_argument("--exclude-ambiguous", action="store_true")
    pw_gen.add_argument("--agent-id", help="optional active agent identity to bind a one-time extension fill handle")
    pw_gen.add_argument("--expires-in", type=int, default=120)
    pw_gen.add_argument(
        "--fill-mode",
        choices=["signup", "password_change", "login"],
        default=None,
    )
    pw_gen.add_argument("--no-chrome-dual-save", action="store_true")
    financial = sub.add_parser(
        "financial-records",
        aliases=["financial"],
        help="list approved payment and financial record metadata",
    )
    financial.add_argument("action", choices=["list"], nargs="?", default="list")
    financial.add_argument("--kind")
    financial.add_argument("--network")
    financial.add_argument("--last4")
    financial.add_argument("--card-suffix", help="match four or five ending digits without returning card values")
    financial.add_argument("--expiration-month")
    financial.add_argument("--expiration-year")
    financial.add_argument("--default", action="store_true", help="filter to default financial records")
    financial.add_argument("--query")
    financial.add_argument("--limit", type=int, default=100)
    financial.add_argument("--offset", type=int, default=0)
    card = sub.add_parser(
        "payment-card-add",
        help="review and store or replace one encrypted local payment card",
    )
    card.add_argument("record_id")
    card.add_argument("display_name")
    card.add_argument("--network")
    card.add_argument("--hint", help="safe alias or nickname hint (for example C1vx)")
    card.add_argument("--institution", help="safe card issuer hint (for example Capital One)")
    card.add_argument("--default", action="store_true", help="mark as default payment card")
    card.add_argument("--expiration-month")
    card.add_argument("--expiration-year")
    card.add_argument("--cardholder-name")
    card.add_argument("--billing-postal-code")
    card.add_argument("--origin", action="append", default=[])
    card.add_argument("--purpose", action="append", default=[])
    card_edit = sub.add_parser(
        "payment-card-edit",
        help="update payment-card scope, default flag, or safe hints without re-entering raw secrets",
    )
    card_edit.add_argument("record_id")
    card_edit.add_argument("--display-name")
    card_edit.add_argument("--network")
    card_edit.add_argument("--hint", help="safe alias or nickname hint (for example C1vx)")
    card_edit.add_argument("--institution", help="safe card issuer hint (for example Capital One)")
    default_group = card_edit.add_mutually_exclusive_group()
    default_group.add_argument("--default", action="store_true", help="mark as default payment card")
    default_group.add_argument("--no-default", action="store_true", help="unset default payment card")
    card_edit.add_argument("--origin", action="append", default=[])
    card_edit.add_argument("--clear-origins", action="store_true", help="allow all websites (allowed_origins=[])")
    card_edit.add_argument("--purpose", action="append", default=[])
    card_edit.add_argument("--clear-purposes", action="store_true", help="allow all purposes (allowed_purposes=[])")
    card_edit.add_argument("--yes", action="store_true", help="confirm metadata/scope update non-interactively")
    record_delete = sub.add_parser(
        "record-delete", help="delete one local profile, credential, or financial record"
    )
    record_delete.add_argument(
        "record_type", choices=["profile", "credential", "financial"]
    )
    record_delete.add_argument("record_id")
    policy = sub.add_parser(
        "policy", help="configure local acting-agent form submission policy"
    )
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    form_policy = policy_sub.add_parser(
        "form-submission",
        help="set or show the confirmation gate before an acting agent submits",
    )
    form_policy.add_argument(
        "--confirmation",
        choices=list(CONFIRMATION_MODES),
        help=(
            "always ask immediately before submit (default), or allow skipping "
            "that prompt for ordinary non-financial forms"
        ),
    )
    form_policy.add_argument("--json", action="store_true")
    email = sub.add_parser("email-add", help="configure a read-only IMAP account")
    email.add_argument("account_id")
    email.add_argument("host")
    email.add_argument("username")
    email.add_argument("--label")
    email.add_argument("--port", type=int, default=993)
    email.add_argument("--mailbox", default="INBOX")
    email.add_argument(
        "--oauth2",
        action="store_true",
        help="store an OAuth2 bearer token instead of an IMAP password",
    )
    gmail = sub.add_parser(
        "email-add-gmail", help="configure Gmail through a Google Desktop OAuth client"
    )
    gmail.add_argument("account_id")
    gmail.add_argument("username")
    gmail_client = gmail.add_mutually_exclusive_group()
    gmail_client.add_argument(
        "--client-secrets",
        help=(
            "path to a user-supplied Google Cloud Desktop client JSON "
            "(optional when reusing a saved Gmail source's OAuth client from Keychain)"
        ),
    )
    gmail_client.add_argument(
        "--client-from",
        metavar="SOURCE_ID",
        help="reuse the Google Desktop OAuth client stored in Keychain for a saved Gmail source",
    )
    gmail.add_argument("--label")
    gmail.add_argument("--mailbox", default="INBOX")
    reconnect = sub.add_parser(
        "email-reconnect-gmail",
        help="renew one saved Google email source using its client in Keychain",
    )
    reconnect.add_argument("account_id")
    email_test = sub.add_parser(
        "email-test", help="test a saved read-only IMAP account"
    )
    email_test.add_argument("account_id")
    thunderbird_test = sub.add_parser(
        "email-test-thunderbird",
        help="test all selected Thunderbird OAuth IMAP accounts read-only",
    )
    thunderbird_test.add_argument(
        "--profile",
        help="Thunderbird profile directory (defaults to the active macOS profile)",
    )
    thunderbird_test.add_argument(
        "--account-id",
        action="append",
        help="test one exact Thunderbird account ID; repeat for multiple accounts",
    )
    thunderbird_import = sub.add_parser(
        "email-import-thunderbird",
        help="import verified Thunderbird OAuth connectors into Keychain",
    )
    thunderbird_import.add_argument(
        "--profile",
        help="Thunderbird profile directory (defaults to the active macOS profile)",
    )
    thunderbird_import.add_argument(
        "--account-id",
        action="append",
        help="import one exact Thunderbird account ID; repeat for multiple accounts",
    )
    thunderbird_import.add_argument(
        "--confirm-import",
        action="store_true",
        help="required acknowledgement after reviewing the metadata-only proposal",
    )
    messages = sub.add_parser(
        "messages-add", help="configure local macOS Messages access (no Full Disk Access required)"
    )
    messages.add_argument("--source-id", default="messages")
    messages.add_argument("--database")
    messages.add_argument(
        "--backend",
        choices=("auto", "ax", "db"),
        default="auto",
        help="read-only backend: auto (faster-mac-use AX first, no Full Disk Access), ax, or db",
    )
    messages.add_argument("--label", default="Mac Messages")
    messages_test = sub.add_parser(
        "messages-test",
        help="verify read-only access to the configured macOS Messages source",
    )
    messages_test.add_argument("source_id", nargs="?", default="messages")
    preflight = sub.add_parser(
        "messages-preflight",
        help="check an existing service and precise Messages timing without requesting a code",
        description="Read a JSON object from stdin with source_id, sender, conversation_scope, "
                    "target_origin and purpose. Output is a value-free capability verdict only.",
    )
    preflight.add_argument("--service", required=True)
    sources = sub.add_parser("sources", help="list configured sources")
    sources.add_argument("--kind")
    sources.add_argument("--query")
    sources.add_argument("--limit", type=int, default=100)
    keychain = sub.add_parser(
        "keychain", help="check macOS Keychain readiness"
    )
    keychain.add_argument("action", choices=["check"])
    keychain.add_argument(
        "--json",
        action="store_true",
        help="print Keychain readiness metadata as JSON (used with `keychain check`)",
    )
    source_remove = sub.add_parser(
        "source-remove", help="disconnect a source and remove its local secret"
    )
    source_remove.add_argument("source_id")
    chrome = sub.add_parser("chrome", help="Chrome cold-start import")
    cs = chrome.add_subparsers(dest="chrome_command", required=True)
    cp = cs.add_parser("profiles")
    cp.add_argument("--root")
    ci = cs.add_parser("import")
    ci.add_argument(
        "--profile-dir",
        help="optional Chrome user-data root; only its Default profile is used",
    )
    ci.add_argument("--password-csv")
    ci.add_argument(
        "--allow-password-import",
        action="store_true",
        help="required acknowledgement for importing plaintext CSV secrets",
    )
    cpm = cs.add_parser(
        "password-manager",
        help="import Chrome Password Manager entries through macOS Keychain",
    )
    cpm.add_argument(
        "--profile-dir",
        help="optional Chrome user-data root; only its Default profile is used",
    )
    cpm.add_argument(
        "--confirm-import",
        action="store_true",
        help=(
            "required acknowledgement that approved Chrome credentials will be "
            "sealed in this local Agent Autofill database only"
        ),
    )
    cpm.add_argument(
        "--preview",
        action="store_true",
        help="show a value-free reconciliation preview without writing",
    )
    cpm.add_argument(
        "--remove-stale",
        action="store_true",
        help="remove credentials deleted from Chrome after approval",
    )
    cps = cs.add_parser(
        "passwords-status",
        help="check which Agent Autofill credentials are synced to or missing from Chrome Password Manager",
    )
    cps.add_argument(
        "--profile-dir",
        help="optional Chrome user-data root; only its Default profile is used",
    )
    cps.add_argument(
        "--no-update",
        action="store_true",
        help="report Chrome sync status without updating vault metadata",
    )
    cpe = cs.add_parser(
        "passwords-export",
        help="export unsynced or selected vault credentials to a 0600 Chrome Password Manager CSV",
    )
    cpe.add_argument(
        "--profile-dir",
        help="optional Chrome user-data root; only its Default profile is used",
    )
    cpe.add_argument(
        "--credential-id",
        action="append",
        help="export only selected credential_id(s); repeat to select multiple",
    )
    cpe.add_argument(
        "--all",
        action="store_true",
        help="export all non-skipped vault credentials instead of only those missing from Chrome",
    )
    cpe.add_argument(
        "--output",
        help="optional output CSV path (written 0600; defaults to a fresh secure temp file)",
    )
    cpe.add_argument(
        "--confirm-export",
        action="store_true",
        help="required acknowledgement to write a temporary 0600 Chrome import CSV",
    )
    cpc = cs.add_parser(
        "payment-cards",
        help="preview or import local Chrome payment cards through macOS Keychain",
    )
    cpc.add_argument(
        "--profile-dir",
        help="optional Chrome user-data root; only its Default profile is used",
    )
    cpc.add_argument(
        "--preview",
        action="store_true",
        help="show a value-free preview of local Chrome cards and Google-Pay-masked cards",
    )
    cpc.add_argument(
        "--confirm-import",
        action="store_true",
        help="required acknowledgement that approved local Chrome cards will be sealed in this database only",
    )
    cpc.add_argument(
        "--record-id",
        action="append",
        help="import only selected preview record_id(s); repeat to select multiple",
    )
    cpc.add_argument(
        "--default-card",
        help="mark matching record_id, Chrome nickname, or unique last4 as default payment card",
    )
    cpc.add_argument(
        "--default",
        action="store_true",
        help="mark the imported card as the default all-websites payment card (requires a single selected card or --default-card)",
    )
    cpc.add_argument(
        "--hint",
        help="attach a non-secret alias/hint to the imported card (for example C1vx)",
    )
    cpc.add_argument(
        "--institution",
        help="attach an institution label to the imported card (for example Capital One)",
    )
    cpc.add_argument(
        "--display-name",
        help="override the display name for the imported card (for example Capital One Venture X)",
    )
    setup = sub.add_parser(
        "setup",
        aliases=["start", "onboard"],
        help="guided first-run wizard (aliases: start, onboard)",
        description=(
            "Set up a local vault in small, reviewable steps.\n"
            "Start/onboard presents a task-first mode choice (safe sandbox demo vs local vault)\n"
            "before touching Keychain or SQLite. Values and connector secrets are never printed.\n"
            "Messages 2FA defaults to zero-FDA Messages.app + faster-mac-use Accessibility;\n"
            "Apple Mail and macOS Contacts are not used."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  agent-autofill start\n"
            "  agent-autofill start --web\n"
            "  agent-autofill --db ~/.agent-autofill.sqlite3 start --mode vault\n"
            "  agent-autofill --db ~/.agent-autofill.sqlite3 onboard --profile-dir "
            "~/Library/Application\\ Support/Google/Chrome/Default"
        ),
    )
    setup.add_argument("--profile-dir")
    setup.add_argument("--password-csv")
    setup.add_argument(
        "--mode",
        choices=("demo", "vault"),
        default=None,
        help="choose safe memory-only demo or local encrypted vault setup without interactive mode selection",
    )
    setup.add_argument(
        "--web",
        action="store_true",
        help="launch the local loopback /setup task-first onboarding web guide",
    )
    setup.add_argument("--host", default="127.0.0.1", help="loopback host for --web (default: 127.0.0.1)")
    setup.add_argument("--port", type=int, default=8765, help="loopback port for --web (default: 8765)")
    sub.add_parser("audit", help="show redacted audit metadata")
    sub.add_parser("grants", help="show active and expired grants")
    sub.add_parser("inbox", help="show the local access review summary")
    quickstart = sub.add_parser(
        "quickstart",
        aliases=["status"],
        help="show the safe first-run summary and next action",
    )
    quickstart.add_argument(
        "--json", action="store_true", help="print the value-free status projection as JSON"
    )
    demo = sub.add_parser(
        "demo",
        help="tour the CLI with synthetic data in a memory-only vault",
        description=(
            "Preview the first-run experience without opening your database, "
            "Keychain, browser, mailbox, or Messages data."
        ),
    )
    demo.add_argument(
        "--json", action="store_true", help="print the synthetic projection as JSON"
    )
    data = sub.add_parser(
        "data",
        aliases=["inventory"],
        help="show a value-free inventory of stored data",
    )
    data.add_argument(
        "--json", action="store_true", help="print the metadata projection as JSON"
    )
    access = sub.add_parser(
        "access",
        aliases=["permissions"],
        help="show value-free agent and grant access metadata",
    )
    access.add_argument(
        "--json", action="store_true", help="print access metadata as JSON"
    )
    from .importers import FORMATS

    importer = sub.add_parser("import", help="preview or import selected vault exports")
    importer.add_argument("source", choices=FORMATS)
    importer.add_argument("files", nargs="+", help="selected local export files")
    importer.add_argument("--confirm", action="store_true", help="apply the import after preview")
    doctor = sub.add_parser(
        "doctor", help="check broker, Keychain, source, agent, and grant readiness"
    )
    doctor.add_argument(
        "--json", action="store_true", help="print the value-free diagnostics as JSON"
    )
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when the vault, Keychain, or requested task needs attention",
    )
    doctor.add_argument("--check-binary-drift", action="store_true",
                        help="compare the local Rust binary with this Python package")
    for command in (quickstart, doctor):
        command.add_argument(
            "--task", choices=("profile", "login", "email", "messages"),
            default="profile", help="check only the prerequisites for this task",
        )
    web = sub.add_parser("inbox-web", help="serve the local access review page")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8765)
    review = sub.add_parser("review", help="try the local profile-meaning review in an isolated trial")
    review_source = review.add_mutually_exclusive_group()
    review_source.add_argument("--sample", action="store_true", help="use synthetic data (default)")
    review_source.add_argument("--profile-snapshot", action="store_true", help="copy only ordinary profile records into a new encrypted trial; live data is unchanged")
    review_source.add_argument("--resume", type=Path, help="resume a previously created encrypted review trial")
    review.add_argument("--port", type=int, default=0, help="loopback port; default chooses an available port")
    onboard = sub.add_parser("review-agent", help="agent-led conversation over an isolated profile trial")
    onboard_source = onboard.add_mutually_exclusive_group()
    onboard_source.add_argument("--sample", action="store_true", help="inspect synthetic data (default)")
    onboard_source.add_argument("--profile-snapshot", action="store_true", help="create a new encrypted ordinary-profile trial")
    onboard_source.add_argument("--resume", type=Path, help="resume an existing encrypted trial")
    onboard.add_argument("--task", choices=["delivery", "contact", "all"], default="all")
    onboard_action = onboard.add_mutually_exclusive_group()
    onboard_action.add_argument("--propose", action="store_true", help="freeze exact meanings from JSON on stdin; does not confirm them")
    onboard_action.add_argument("--confirm", metavar="PROPOSAL_ID", help="save an exact user-approved proposal to the trial")
    onboard_action.add_argument("--query", action="store_true", help="read task context from a resumed trial using JSON on stdin; values require read_values=true")
    onboard_action.add_argument("--apply-to-live", action="store_true", help="promote confirmed trial meanings into the live vault after user approval")
    onboard.add_argument("--approved", action="store_true", help="host assertion that the user approved the displayed proposal")
    mcp_install = sub.add_parser(
        "mcp-install",
        help="print or write the local MCP server configuration for Claude Code, Cursor, Codex, or Antigravity",
    )
    mcp_install.add_argument(
        "--client",
        choices=["claude", "cursor", "codex", "antigravity"],
        default="claude",
        help="target MCP client (default: claude)",
    )
    mcp_install.add_argument(
        "--service",
        help="local service identity name (defaults to --client)",
    )
    mcp_install.add_argument(
        "--config-path",
        type=Path,
        help="explicit MCP config file path",
    )
    mcp_install.add_argument(
        "--write",
        action="store_true",
        help="pair the local service and merge the agent-autofill MCP entry into the client config file",
    )
    from .plugin_setup import configure_plugin_setup_parser

    plugin_setup = sub.add_parser(
        "plugin-setup",
        help="install the Agent Autofill skill and register its MCP server with selected clients",
    )
    configure_plugin_setup_parser(plugin_setup)
    for signing_command, help_text in (
        ("setup-signing", "set up a dedicated macOS signing identity and sign the native broker"),
        ("sign-binary", "sign a native broker build with the configured macOS identity"),
    ):
        signing = sub.add_parser(signing_command, help=help_text)
        signing.add_argument("--binary", help="path to the trusted agent-autofill-rs executable")
        signing.add_argument("--identity", help="exact Developer ID Application name or fingerprint")

    update_cmd = sub.add_parser(
        "update",
        help="check for updates or upgrade Agent Autofill and resync installed plugins/skills",
    )
    update_cmd.add_argument(
        "--check",
        action="store_true",
        help="check for a newer release without installing",
    )
    update_cmd.add_argument(
        "--json",
        action="store_true",
        help="print structured update status as JSON",
    )
    update_cmd.add_argument(
        "--no-setup",
        action="store_true",
        help="skip resyncing installed Antigravity/DSH plugins and skills after upgrading",
    )
    serve = sub.add_parser("serve", help="run the local JSON-lines MCP transport")
    serve.add_argument("--profile", choices=("core", "full"), default="core")
    serve.add_argument(
        "--service",
        help="bind the server to a stable local service identity recovered from Keychain",
    )
    connect = sub.add_parser(
        "connect", help="pair a local service with the installed Agent Autofill broker"
    )
    connect.add_argument("--service", required=True)
    fill = sub.add_parser(
        "fill-server", help="run the loopback browser credential-fill bridge",
        epilog=extension_install_hint(), formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    pairing = sub.add_parser(
        "pair-browser", help="pair one browser session to an agent for eight hours",
        epilog=extension_install_hint(), formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    pairing.add_argument("--agent-id", required=True)
    pairing.add_argument("--extension-id", required=True)
    fill.add_argument("--host", default="127.0.0.1")
    fill.add_argument("--port", type=int, default=8766)
    report_issue = sub.add_parser(
        "report-issue",
        help="draft or submit a redacted GitHub issue with zero cloud telemetry",
    )
    report_issue.add_argument(
        "--category",
        required=True,
        choices=["bug", "wrong_behavior", "missing_feature", "compatibility", "docs", "other"],
    )
    report_issue.add_argument("--title", required=True)
    report_issue.add_argument("--description", required=True)
    report_issue.add_argument("--tool-name", dest="tool_name")
    report_issue.add_argument("--version", dest="report_version")
    report_issue.add_argument("--diagnostics", "--redacted-diagnostics", dest="diagnostics")
    report_issue.add_argument(
        "--confirmed-by-user",
        "--confirm",
        action="store_true",
        dest="confirmed_by_user",
        help="submit via authenticated gh CLI after reviewing the draft",
    )
    report_issue.add_argument("--json", action="store_true")
    return p
