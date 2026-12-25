# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Local-first, zero-telemetry GitHub issue reporting (`report_issue` / `report-issue`)."""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlencode

from . import __version__
from .local import default_database_path
from .service import BrokerError

GITHUB_REPO = "lifan-builds/agent-autofill"
GITHUB_ISSUES_NEW_BASE = "https://github.com/lifan-builds/agent-autofill/issues/new"
AGENT_REPORT_LABEL = "agent-report"

MAX_PAYLOAD_BYTES = 16 * 1024
TITLE_MIN_CHARS = 3
TITLE_MAX_CHARS = 160
DESCRIPTION_MIN_CHARS = 10
DESCRIPTION_MAX_CHARS = 4000
TOOL_NAME_MAX_CHARS = 80
VERSION_MAX_CHARS = 40
DIAGNOSTICS_MAX_CHARS = 2000
MAX_GITHUB_ISSUE_URL_CHARS = 6000

ISSUE_CATEGORIES: tuple[str, ...] = (
    "bug",
    "wrong_behavior",
    "missing_feature",
    "compatibility",
    "docs",
    "other",
)

ALLOWED_INPUT_KEYS: frozenset[str] = frozenset(
    {
        "category",
        "title",
        "description",
        "toolName",
        "version",
        "redactedDiagnostics",
        "confirmedByUser",
    }
)

_RE_TOOL_NAME = re.compile(r"^[A-Za-z0-9_.:/-]+$")
_RE_SINGLE_LINE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RE_MULTILINE_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RE_HOME_UNIX = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")
_RE_HOME_WIN = re.compile(r"[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+", re.IGNORECASE)

_SENSITIVE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        "private key material",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE),
    ),
    (
        "credentialed_uri",
        "credentialed connection URI",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftps?|sftp|imaps?|smtps?)://[^\s/:@]*:[^\s/@]+@",
            re.IGNORECASE,
        ),
    ),
    (
        "auth_header",
        "Bearer, Basic, or Cookie authorization header",
        re.compile(
            r"(?:\b(?:authorization\s*:\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]{4,})",
            re.IGNORECASE,
        ),
    ),
    (
        "api_key_or_token",
        "API key, personal access token, or JWT",
        re.compile(
            r"(?:\b(?:sk-[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|A(?:K|S)IA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|ya29\.[A-Za-z0-9._-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})?)\b|(?:^|[^A-Za-z0-9_-])1//[A-Za-z0-9_-]{20,})"
        ),
    ),
    (
        "keychain_secret_or_label",
        "Keychain item label, command, or password",
        re.compile(
            r'(?:\bvault:v\d+\b|\bcom\.lifan-builds\.agent-autofill(?:\.[A-Za-z0-9._-]+)?\b|\b(?:agent-autofill-vault|agent-autofill-db-key|chrome\s+safe\s+storage)\b|\bsecurity\s+(?:find|add|delete)-(?:generic|internet)-password\b|\bkeychain\s+(?:password|passphrase|secret|item(?:\s+label)?|label|account|service)\s*[:=]\s*["\']?[^\s"\',}\]]{2,}|"?(?:svce|acct|labl|genp)"?\s*<blob>\s*=\s*"[^"]+"|\bpassword\s*:\s*"[^"]{2,}")',
            re.IGNORECASE,
        ),
    ),
    (
        "vault_value",
        "vault value, encrypted token, or sensitive credential field",
        re.compile(
            r'(?:\bgAAAAA[A-Za-z0-9_-]{30,}=*\b|\blocal-agent:v\d+:[0-9a-f]{16,}\b|\b(?:aa_tok|af_handle|fill_handle|fmu_handle)_[A-Za-z0-9_-]{8,}\b|(?:"|\b)(?:password|passwd|passphrase|cvv|cvc|security_code|card_number|totp_secret|otp_secret|recovery_code|backup_code|routing_number|account_number|bank_account|secret_value|plaintext_password|client_secret|refresh_token|access_token|agent_token|vault_key|master_key|db_key|encryption_key|fernet_key|handle_id|fill_handle)(?:"|\b)\s*[:=]\s*["\']?[^\s"\',}\]]{3,}|"values"\s*:\s*\{[^}]{2,}\}|"(?:credential_id|record_id|field_id)"\s*:\s*"[^"]+"[\s\S]{0,200}"value"\s*:\s*"[^"]{2,}"|"value"\s*:\s*"[^"]{2,}"[\s\S]{0,200}"(?:credential_id|record_id|field_id)"\s*:\s*"[^"]+")',
            re.IGNORECASE,
        ),
    ),
    (
        "otp_or_verification_code",
        "OTP or verification code",
        re.compile(
            r"(?:otpauth://(?:totp|hotp)/[^\s]+|@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s+#\d{4,8}\b|\b(?:otp|one[- ]time(?:\s+pass(?:code|word))?|passcode|2fa|mfa|totp)\s*(?:code|pin|token)?\s*(?:[:=#]|\bis\b)?\s*\b(?:\d{4,8}|\d{3}[-\s]\d{3}|\d{4}[-\s]\d{4})\b|\b(?:verification|verify|auth(?:entication)?|security|login|sign[- ]?in|sms|confirmation)\s+(?:code|pin|passcode|token)\s*(?:[:=#]|\bis\b)?\s*\b(?:\d{4,8}|\d{3}[-\s]\d{3}|\d{4}[-\s]\d{4})\b|\b(?:\d{4,8}|\d{3}-\d{3})\b\s+(?:is\s+(?:your|the)\s+)?(?:otp|verification|security|login|2fa|totp|auth)\s*(?:code|pin)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "email_address",
        "email address",
        re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    ),
    (
        "ssn",
        "Social Security Number",
        re.compile(r"(?:\b\d{3}-\d{2}-\d{4}\b|\bssn\b[^0-9\n]{0,12}\d{9}\b)", re.IGNORECASE),
    ),
    (
        "phone_number",
        "phone number",
        re.compile(
            r"(?:(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b|(?:^|[^\w+])\+\d{1,3}(?:[\s.-]?\d){9,14}\b|\b(?:phone|telephone|tel|mobile|cell|sms\s+number)\b[^0-9\n]{0,12}\d{10}\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "raw_home_path",
        "raw user home directory path",
        re.compile(
            r"(?:/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:[/\\]Users[/\\][A-Za-z0-9._-]+)",
            re.IGNORECASE,
        ),
    ),
)


class ValidationError(BrokerError):
    """Structured fail-fast boundary validation error for issue reports."""

    def __init__(self, message: str, *, reason: str, field: str | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.field = field


@dataclass(frozen=True)
class ValidatedIssueReport:
    category: str
    title: str
    description: str
    tool_name: str | None
    version: str
    redacted_diagnostics: str
    confirmed_by_user: bool


@dataclass(frozen=True)
class GhSubmitReceipt:
    issue_url: str
    issue_number: int | None


class GhRunner(Protocol):
    def is_authenticated(self) -> bool: ...

    def create_issue(
        self, repo: str, title: str, body: str, labels: tuple[str, ...]
    ) -> GhSubmitReceipt: ...


class GhSubmitError(RuntimeError):
    """Raised when `gh issue create` returns a non-zero exit status."""


class SystemGhRunner:
    def _env(self) -> dict[str, str]:
        return {**os.environ, "GH_PROMPT_DISABLED": "1", "GIT_TERMINAL_PROMPT": "0"}

    def is_authenticated(self) -> bool:
        try:
            proc = subprocess.run(
                ["gh", "auth", "status"],
                env=self._env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except OSError:
            return False
        return proc.returncode == 0

    def create_issue(
        self, repo: str, title: str, body: str, labels: tuple[str, ...]
    ) -> GhSubmitReceipt:
        cmd = ["gh", "issue", "create", "--repo", repo, "--title", title, "--body", body]
        for label in labels:
            cmd.extend(["--label", label])
        try:
            proc = subprocess.run(
                cmd,
                env=self._env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise GhSubmitError(f"failed to invoke gh CLI: {exc}") from None
        if proc.returncode != 0:
            first_line = next(
                (line.strip() for line in proc.stderr.splitlines() if line.strip()),
                "gh issue create failed",
            )
            raise GhSubmitError(sanitize_home_dirs(first_line))
        url = next(
            (
                line.strip()
                for line in proc.stdout.splitlines()
                if line.strip().startswith(("https://", "http://"))
            ),
            proc.stdout.strip(),
        )
        if not url:
            raise GhSubmitError("gh issue create succeeded without returning an issue URL")
        return GhSubmitReceipt(issue_url=url, issue_number=parse_issue_number(url))


def parse_issue_number(url: str) -> int | None:
    trimmed = url.strip().rstrip("/")
    if "/issues/" not in trimmed:
        return None
    tail = trimmed.rsplit("/issues/", 1)[1]
    digits = ""
    for ch in tail:
        if ch.isdigit():
            digits += ch
        else:
            break
    return int(digits) if digits else None


def _contains_card_or_account_number(text: str) -> bool:
    length = len(text)
    i = 0
    while i < length:
        prev_alnum = i > 0 and text[i - 1].isascii() and text[i - 1].isalnum()
        if not prev_alnum and text[i].isascii() and text[i].isdigit():
            j = i
            digits = 0
            last_digit_end = i
            last_was_sep = False
            while j < length:
                ch = text[j]
                if ch.isascii() and ch.isdigit():
                    digits += 1
                    last_digit_end = j + 1
                    last_was_sep = False
                    j += 1
                elif ch in {" ", "-"} and not last_was_sep:
                    last_was_sep = True
                    j += 1
                else:
                    break
            next_alnum = (
                last_digit_end < length
                and text[last_digit_end].isascii()
                and text[last_digit_end].isalnum()
            )
            if not next_alnum and 13 <= digits <= 19:
                return True
            i = max(last_digit_end, i + 1)
        else:
            i += 1
    return False


def detect_sensitive_data(text: str) -> tuple[str, str] | None:
    for code, label, pattern in _SENSITIVE_RULES:
        if pattern.search(text):
            return code, label
    if _contains_card_or_account_number(text):
        return "card_or_account_number", "13-19 digit payment card or account number"
    return None


def sanitize_home_dirs(text: str) -> str:
    out = text
    home = str(Path.home()).rstrip("/\\")
    if home and home not in {".", "~"}:
        out = out.replace(home, "~")
    out = _RE_HOME_UNIX.sub("~", out)
    return _RE_HOME_WIN.sub("~", out)


def default_redacted_diagnostics() -> str:
    db_path = default_database_path(None)
    db_display = sanitize_home_dirs(str(db_path))
    lines = [
        f"runtime=python version={__version__}",
        f"os={platform.system().lower()} arch={platform.machine().lower()}",
        f"db={db_display} exists={str(db_path.is_file()).lower()}",
    ]
    return sanitize_home_dirs("\n".join(lines))[:DIAGNOSTICS_MAX_CHARS]


def _assert_clean_field(field: str, value: str) -> None:
    detected = detect_sensitive_data(value)
    if detected is not None:
        code, label = detected
        raise ValidationError(
            f'Field "{field}" was rejected because it appears to contain {label}. '
            "Remove all secrets, PII, raw home paths, vault values, OTPs, and Keychain data before retrying.",
            reason=code,
            field=field,
        )


def parse_issue_report_input(params: dict[str, Any]) -> ValidatedIssueReport:
    if not isinstance(params, dict):
        raise ValidationError("Issue report payload must be a JSON object.", reason="invalid_type")

    encoded_len = len(json.dumps(params, ensure_ascii=False).encode("utf-8"))
    if encoded_len > MAX_PAYLOAD_BYTES:
        raise ValidationError(
            f"Issue report payload exceeds the {MAX_PAYLOAD_BYTES}-byte (16 KiB) maximum size limit.",
            reason="payload_too_large",
        )

    for key in params:
        if key not in ALLOWED_INPUT_KEYS:
            raise ValidationError(
                f'Unknown field "{key}" is not allowed in report_issue.',
                reason="unknown_field",
                field=str(key),
            )

    raw_category = params.get("category")
    if raw_category is None:
        raise ValidationError("category is required.", reason="missing_field", field="category")
    if not isinstance(raw_category, str):
        raise ValidationError("category must be a string.", reason="invalid_type", field="category")
    category = raw_category.strip()
    if category not in ISSUE_CATEGORIES:
        raise ValidationError(
            f"category must be one of: {', '.join(ISSUE_CATEGORIES)}.",
            reason="invalid_category",
            field="category",
        )

    raw_title = params.get("title")
    if raw_title is None:
        raise ValidationError("title is required.", reason="missing_field", field="title")
    if not isinstance(raw_title, str):
        raise ValidationError("title must be a string.", reason="invalid_type", field="title")
    title = raw_title.strip()
    if not (TITLE_MIN_CHARS <= len(title) <= TITLE_MAX_CHARS):
        raise ValidationError(
            f"title must be between {TITLE_MIN_CHARS} and {TITLE_MAX_CHARS} characters.",
            reason="invalid_length",
            field="title",
        )
    if _RE_SINGLE_LINE_CONTROL.search(title):
        raise ValidationError(
            "title must be a single line without control characters.",
            reason="invalid_format",
            field="title",
        )

    raw_description = params.get("description")
    if raw_description is None:
        raise ValidationError(
            "description is required.", reason="missing_field", field="description"
        )
    if not isinstance(raw_description, str):
        raise ValidationError(
            "description must be a string.", reason="invalid_type", field="description"
        )
    description = raw_description.strip()
    if not (DESCRIPTION_MIN_CHARS <= len(description) <= DESCRIPTION_MAX_CHARS):
        raise ValidationError(
            f"description must be between {DESCRIPTION_MIN_CHARS} and {DESCRIPTION_MAX_CHARS} characters.",
            reason="invalid_length",
            field="description",
        )
    if _RE_MULTILINE_CONTROL.search(description):
        raise ValidationError(
            "description contains invalid control characters.",
            reason="invalid_format",
            field="description",
        )

    raw_tool_name = params.get("toolName")
    tool_name: str | None = None
    if raw_tool_name is not None:
        if not isinstance(raw_tool_name, str):
            raise ValidationError(
                "toolName must be a string.", reason="invalid_type", field="toolName"
            )
        trimmed_tool = raw_tool_name.strip()
        if (
            not trimmed_tool
            or len(trimmed_tool) > TOOL_NAME_MAX_CHARS
            or not _RE_TOOL_NAME.match(trimmed_tool)
        ):
            raise ValidationError(
                f"toolName must be 1-{TOOL_NAME_MAX_CHARS} characters using letters, digits, '_', '-', '.', ':', or '/'.",
                reason="invalid_format",
                field="toolName",
            )
        tool_name = trimmed_tool

    raw_version = params.get("version")
    if raw_version is None:
        version = __version__
    elif not isinstance(raw_version, str):
        raise ValidationError("version must be a string.", reason="invalid_type", field="version")
    else:
        trimmed_version = raw_version.strip()
        if not trimmed_version:
            version = __version__
        elif len(trimmed_version) > VERSION_MAX_CHARS or _RE_SINGLE_LINE_CONTROL.search(
            trimmed_version
        ):
            raise ValidationError(
                f"version must be a single line of at most {VERSION_MAX_CHARS} characters.",
                reason="invalid_format",
                field="version",
            )
        else:
            version = trimmed_version

    raw_diag = params.get("redactedDiagnostics")
    if raw_diag is None:
        redacted_diagnostics = default_redacted_diagnostics()
    elif not isinstance(raw_diag, str):
        raise ValidationError(
            "redactedDiagnostics must be a string.",
            reason="invalid_type",
            field="redactedDiagnostics",
        )
    else:
        trimmed_diag = raw_diag.strip()
        if not trimmed_diag:
            redacted_diagnostics = default_redacted_diagnostics()
        elif len(trimmed_diag) > DIAGNOSTICS_MAX_CHARS:
            raise ValidationError(
                f"redactedDiagnostics must be at most {DIAGNOSTICS_MAX_CHARS} characters.",
                reason="invalid_length",
                field="redactedDiagnostics",
            )
        elif _RE_MULTILINE_CONTROL.search(trimmed_diag):
            raise ValidationError(
                "redactedDiagnostics contains invalid control characters.",
                reason="invalid_format",
                field="redactedDiagnostics",
            )
        else:
            redacted_diagnostics = trimmed_diag

    raw_confirmed = params.get("confirmedByUser")
    if raw_confirmed is None:
        confirmed_by_user = False
    elif isinstance(raw_confirmed, bool):
        confirmed_by_user = raw_confirmed
    else:
        raise ValidationError(
            "confirmedByUser must be a boolean.",
            reason="invalid_type",
            field="confirmedByUser",
        )

    _assert_clean_field("title", title)
    _assert_clean_field("description", description)
    if tool_name is not None:
        _assert_clean_field("toolName", tool_name)
    _assert_clean_field("version", version)
    _assert_clean_field("redactedDiagnostics", redacted_diagnostics)

    return ValidatedIssueReport(
        category=category,
        title=title,
        description=description,
        tool_name=tool_name,
        version=version,
        redacted_diagnostics=redacted_diagnostics,
        confirmed_by_user=confirmed_by_user,
    )


def render_markdown_body(report: ValidatedIssueReport) -> str:
    sections = [
        f"### Category\n`{report.category}`",
        f"### Description\n{report.description}",
    ]
    if report.tool_name is not None:
        sections.append(f"### Tool\n`{report.tool_name}`")
    sections.append(f"### Version\n`{report.version}`")
    sections.append(f"### Redacted Diagnostics\n```text\n{report.redacted_diagnostics}\n```")
    sections.append(
        "---\n_Drafted locally via `agent-autofill` `report_issue` (zero cloud telemetry; user-confirmed)._"
    )
    return "\n\n".join(sections)


def _encode_github_issue_url(title: str, body: str, labels_csv: str) -> str:
    query = urlencode([("title", title), ("body", body), ("labels", labels_csv)])
    return f"{GITHUB_ISSUES_NEW_BASE}?{query}"


def build_github_issue_url(title: str, body: str, category: str) -> tuple[str, bool]:
    labels_csv = f"{AGENT_REPORT_LABEL},{category}"
    full = _encode_github_issue_url(title, body, labels_csv)
    if len(full) <= MAX_GITHUB_ISSUE_URL_CHARS:
        return full, False

    suffix = "\n\n[Truncated to fit GitHub URL length limit; paste markdownFallback here.]"
    lo, hi = 0, len(body)
    best = _encode_github_issue_url(title, suffix.lstrip(), labels_csv)
    while lo <= hi:
        mid = lo + (hi - lo) // 2
        candidate_url = _encode_github_issue_url(title, body[:mid] + suffix, labels_csv)
        if len(candidate_url) <= MAX_GITHUB_ISSUE_URL_CHARS:
            best = candidate_url
            lo = mid + 1
        elif mid == 0:
            break
        else:
            hi = mid - 1
    return best, True


def execute_report_issue(
    params: dict[str, Any], *, gh: GhRunner | None = None
) -> dict[str, Any]:
    runner: GhRunner = gh if gh is not None else SystemGhRunner()
    validated = parse_issue_report_input(params)
    body = render_markdown_body(validated)
    labels = (AGENT_REPORT_LABEL, validated.category)
    github_issue_url, url_truncated = build_github_issue_url(
        validated.title, body, validated.category
    )
    can_submit_via_gh = runner.is_authenticated()

    draft: dict[str, Any] = {
        "repository": GITHUB_REPO,
        "category": validated.category,
        "labels": list(labels),
        "title": validated.title,
        "body": body,
        "version": validated.version,
        "redactedDiagnostics": validated.redacted_diagnostics,
    }
    if validated.tool_name is not None:
        draft["toolName"] = validated.tool_name

    fallback_extra = {"markdownFallback": body} if url_truncated else {}

    if not validated.confirmed_by_user:
        return {
            "status": "draft_ready",
            "message": (
                "Draft prepared and verified free of secrets/PII. Review the exact draft with the user, "
                "then call report_issue again with confirmedByUser=true to submit via gh (if authenticated) "
                "or open githubIssueUrl."
            ),
            "draft": draft,
            "githubIssueUrl": github_issue_url,
            "canSubmitViaGh": can_submit_via_gh,
            "urlTruncated": url_truncated,
            **fallback_extra,
        }

    if not can_submit_via_gh:
        return {
            "status": "manual_submission_required",
            "reason": "gh_unavailable_or_unauthenticated",
            "message": (
                "GitHub CLI (gh) is not installed or not authenticated. Open githubIssueUrl in your browser "
                "to submit the issue, or authenticate with `gh auth login`."
            ),
            "draft": draft,
            "githubIssueUrl": github_issue_url,
            "canSubmitViaGh": False,
            "urlTruncated": url_truncated,
            **fallback_extra,
        }

    try:
        receipt = runner.create_issue(GITHUB_REPO, validated.title, body, labels)
    except GhSubmitError as exc:
        return {
            "status": "manual_submission_required",
            "reason": "gh_submit_failed",
            "message": (
                f"Could not create the issue via gh CLI ({exc}). "
                "Open githubIssueUrl in your browser to submit."
            ),
            "draft": draft,
            "githubIssueUrl": github_issue_url,
            "canSubmitViaGh": True,
            "urlTruncated": url_truncated,
            **fallback_extra,
        }

    result: dict[str, Any] = {
        "status": "submitted",
        "submittedVia": "gh",
        "issueUrl": receipt.issue_url,
        "draft": draft,
        "githubIssueUrl": github_issue_url,
        "canSubmitViaGh": True,
        "urlTruncated": url_truncated,
        **fallback_extra,
    }
    if receipt.issue_number is not None:
        result["issueNumber"] = receipt.issue_number
    return result
