# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
"""Email, Messages, verification link, and OTP extraction mixin for Broker."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from email.utils import getaddresses
from time import monotonic, sleep
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .messages_adapter import _ax_row_id, _sender_matches_filter, is_tapback_reaction_body
from .handles import Handles, validate_delivery
from .models import EmailMessage, Grant, TextMessage, now_iso
from .telemetry import otp_attempt, otp_retry
from .service_scope import (
    AuthCodeError,
    AuthorizationError,
    BrokerError,
    _bounded_limit,
    _message_received_at,
    _normal_text,
    _normalize_origin,
    _origin_hostname,
    _origin_matches,
    _registrable_domain,
)
from .storage import Store
from .star_hint import note_verified_success

_OTP_ORIGIN_POLICIES = {"target-origin", "mailbox-read"}

_MESSAGES_OTP_ORIGIN_POLICIES = {"target-origin", "messages-read"}

_ALIASES = json.loads(Path(__file__).with_name("otp_aliases.json").read_text(encoding="utf8"))
_OTP_SENDER_DOMAINS = {k: set(v) for k, v in _ALIASES["sender_domains"].items()}
_SMS_OTP_BRAND_ALIASES = {k: set(v) for k, v in _ALIASES["brands"].items()}
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)


def _ax_clock_labels(received_at: datetime, now: datetime, max_age_seconds: int) -> set[str]:
    window_secs = min(3600, max(300, max_age_seconds))
    start_epoch = (int(received_at.timestamp()) - window_secs - 60) // 60 * 60
    end_epoch = (int(max(received_at, now).timestamp()) + 120) // 60 * 60
    labels: set[str] = set()
    for ts in range(start_epoch, end_epoch + 1, 60):
        local_dt = (_EPOCH_UTC + timedelta(seconds=ts)).astimezone()
        hour24, minute = local_dt.hour, local_dt.minute
        hour12 = hour24 % 12 or 12
        meridiem = "AM" if hour24 < 12 else "PM"
        labels.update(
            (
                f"{hour24:02d}:{minute:02d}",
                f"{hour24}:{minute:02d}",
                f"{hour12}:{minute:02d} {meridiem}",
                f"{hour12}:{minute:02d}\u202f{meridiem}",
                f"{hour12}:{minute:02d}\u00a0{meridiem}",
                f"{hour12:02d}:{minute:02d} {meridiem}",
                f"{hour12:02d}:{minute:02d}\u202f{meridiem}",
                f"{hour12:02d}:{minute:02d}\u00a0{meridiem}",
            )
        )
    return labels


def _poll(wait_seconds: int) -> Iterator[int]:
    if type(wait_seconds) is not int:
        raise BrokerError("wait_seconds must be an integer")
    budget = min(30, max(0, wait_seconds))
    started = monotonic()
    elapsed = 0
    yield elapsed
    for step in (1, 2, 4, 7, 11, 16, 22, 29, 30):
        remaining = budget - max(elapsed, int(monotonic() - started))
        if remaining <= 0:
            break
        delay = min(step - elapsed, remaining)
        sleep(delay)
        otp_retry()
        elapsed += delay
        yield elapsed


def _alias_key(origin: str) -> str:
    return hashlib.sha256(origin.encode()).hexdigest()


_SMS_OTP_BRAND_STOPWORDS = {
    "and",
    "app",
    "auth",
    "code",
    "com",
    "for",
    "login",
    "mail",
    "net",
    "not",
    "one",
    "org",
    "otp",
    "pin",
    "sms",
    "sso",
    "the",
    "use",
    "web",
    "you",
    "your",
}

_VERIFICATION_LINK_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_VERIFICATION_LINK_TRAILING = ".,;:!?)]}>'"

_VERIFICATION_LINK_STATIC_EXTS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".css",
    ".js",
)

_VERIFICATION_LINK_FOOTER_SEGMENTS = frozenset(
    {
        "about",
        "blog",
        "contact",
        "docs",
        "faq",
        "help",
        "legal",
        "preferences",
        "pricing",
        "privacy",
        "security",
        "settings",
        "status",
        "support",
        "terms",
        "tos",
        "unsubscribe",
    }
)

_VERIFICATION_LINK_AUTH_RE = re.compile(
    r"(?:^|[/_.-])(?:verify|verification|confirm|confirmation|activate|activation|"
    r"auth|login|log-in|signin|sign-in|magic|session|callback|sso|oauth|token|"
    r"reset|invite|accept|approve|challenge|register|signup|sign-up|validate|redeem)(?:$|[/_.-])",
    re.IGNORECASE,
)

_VERIFICATION_LINK_QUERY_RE = re.compile(
    r"(?:^|&)(?:token|code|signature|sig|expires|key|nonce|oobcode|ticket|hash|"
    r"secret|auth|jwt|session|verify|confirm|magic|state)=",
    re.IGNORECASE,
)


def _looks_like_verification_link(link: str) -> bool:
    parsed = urlparse(link)
    path = (parsed.path or "").strip()
    query = (parsed.query or "").strip()
    lower_path = path.lower()
    if (not path or path == "/") and not query:
        return False
    if lower_path.endswith(_VERIFICATION_LINK_STATIC_EXTS):
        return False
    segments = [seg for seg in lower_path.split("/") if seg]
    if segments and not query and all(seg in _VERIFICATION_LINK_FOOTER_SEGMENTS for seg in segments):
        return False
    return bool(_VERIFICATION_LINK_AUTH_RE.search(path) or _VERIFICATION_LINK_QUERY_RE.search(query))

_UNICODE_DASH_RE = re.compile(r"[\u2010-\u2015\u2212\ufe63\uff0d]")

_UNICODE_SPACE_RE = re.compile(r"[\u00a0\u2009\u202f\u3000]")

_FULLWIDTH_ASCII_RE = re.compile(r"[\uff01-\uff5e]")

_AUTH_CODE_VALUE = (
    r"(?<![A-Za-z0-9]-)(?<![A-Za-z0-9])(?:(?:G|FB)-)?"
    r"(\d{4,8}|\d{4}[-\s]\d{4}|\d{3}[-\s]\d{3}|\d{2}[-\s]\d{2}[-\s]\d{2})"
    r"(?!-\d)(?!\d)"
)

_AUTH_CODE_PREFIXED = re.compile(
    r"(?<![A-Za-z0-9]-)(?<![A-Za-z0-9])(?:G|FB)-"
    r"(\d{4,8}|\d{4}[-\s]\d{4}|\d{3}[-\s]\d{3}|\d{2}[-\s]\d{2}[-\s]\d{2})"
    r"(?!-\d)(?!\d)"
)

_AUTH_CODE_LABEL = r"(?:one[\s-]*time|verification|confirmation|security|authentication|login|sign[\s-]*in|2fa|mfa|temporary|access)?[\s-]*(?:code|passcode|otp|pin)"

_AUTH_CODE_CONNECTOR = (
    r"(?:[^0-9.!?()]{0,40}"
    r"(?:\([^)]{0,40}\)[^0-9.!?()]{0,30}"
    r"|(?:valid|expires?)\s+(?:for|in)\s+\d{1,2}\s*(?:min(?:ute)?s?|sec(?:ond)?s?|hrs?|hours?)[^0-9.!?]{0,30})?)"
)

_AUTH_CODE_WEBOTP = re.compile(
    r"(?:^|\n)\s*@([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)\s+#(\d{4,8})(?!\d)",
    re.IGNORECASE,
)

_AUTH_CODE_AFTER_LABEL = re.compile(
    rf"\b{_AUTH_CODE_LABEL}\b{_AUTH_CODE_CONNECTOR}{_AUTH_CODE_VALUE}",
    re.IGNORECASE,
)

_AUTH_CODE_BEFORE_LABEL = re.compile(
    rf"{_AUTH_CODE_VALUE}(?:\s+is\s+(?:your\s+)?(?:[A-Za-z][A-Za-z0-9 ._-]{{0,50}}?\s+)?|[^A-Za-z0-9]{{0,40}}){_AUTH_CODE_LABEL}\b",
    re.IGNORECASE,
)

_AUTH_CODE_BRANDED = re.compile(
    rf"\byour\s+[A-Za-z][A-Za-z0-9 ._-]{{0,80}}?\b(?:code|passcode|otp|pin)\b{_AUTH_CODE_CONNECTOR}{_AUTH_CODE_VALUE}",
    re.IGNORECASE,
)

_AUTH_CODE_ACTION = re.compile(
    rf"\b(?:use|enter|input)\s+{_AUTH_CODE_VALUE}\s+(?:to\s+(?:verify|confirm|sign[\s-]*in|log[\s-]*in|authenticate|complete)|as\s+your)\b",
    re.IGNORECASE,
)

_AUTH_CODE_ALPHANUMERIC = re.compile(
    r"\b(?:one[\s-]*time|verification|confirmation|security|authentication|login|sign[\s-]*in|2fa|mfa|temporary|access)[\s-]*(?:code|passcode|otp)\b"
    r"(?:\s+is|\s*[:=])\s*"
    r"(?<![A-Za-z0-9-])([A-Za-z0-9]{5,10}|[A-Za-z0-9]{3,4}-[A-Za-z0-9]{3,4})(?![A-Za-z0-9-])",
    re.IGNORECASE,
)

_AUTH_CODE_INTL = re.compile(
    r"(?:"
    r"\bc[oó]digo(?:\s+(?:de\s+)?(?:verificaci[oó]n|verifica[çc][aã]o|seguridad|seguran[çc]a|acceso|inicio|confirmaci[oó]n))?\b"
    r"|\bcodice(?:\s+di\s+(?:verifica|sicurezza|accesso))?\b"
    r"|\b(?:bestätigungs|sicherheits|verifizierungs|anmelde|einmal|zugangs)code\b"
    r"|код\s+(?:подтверждения|безопасности|входа|доступа)"
    r"|одноразовый\s+код"
    r")"
    rf"{_AUTH_CODE_CONNECTOR}{_AUTH_CODE_VALUE}",
    re.IGNORECASE,
)

_AUTH_CODE_CJK_AFTER = re.compile(
    r"(?:验证码|驗證碼|动态密码|動態密碼|校验码|校驗碼|安全码|安全碼|一次性密码|一次性密碼|"
    r"認証コード|確認コード|ワンタイムパスワード|セキュリティコード|"
    r"인증번호|인증\s*코드|확인코드|보안코드)"
    rf"[^0-9.!?。！？]{{0,20}}{_AUTH_CODE_VALUE}"
)

_AUTH_CODE_CJK_BEFORE = re.compile(
    rf"{_AUTH_CODE_VALUE}[^0-9.!?。！？]{{0,12}}"
    r"(?:验证码|驗證碼|动态密码|動態密碼|校验码|校驗碼|安全码|安全碼|認証コード|確認コード|인증번호|확인코드)"
)

_GOOGLE_SMS_PREFIX_PATTERN = re.compile(r"(?<![A-Za-z0-9])G-(\d{4,8})(?!\d)")

_NON_OTP_NOISE_PATTERNS = (
    # Month DD, YYYY and DD Month YYYY
    re.compile(
        r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
        r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|"
        r"Dec(?:ember)?)\.?\s+\d{1,2},?\s+(?:19|20)\d{2}\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
        r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|"
        r"Dec(?:ember)?)\.?,?\s+(?:19|20)\d{2}\b",
        re.IGNORECASE,
    ),
    # ISO / slash / dot dates
    re.compile(r"\b(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b"),
    re.compile(r"\b\d{1,2}[-/.]\d{1,2}[-/.](?:19|20)\d{2}\b"),
    # Copyright years
    re.compile(r"(?:©|\(c\)|copyright)\s*(?:19|20)\d{2}\b", re.IGNORECASE),
    # Non-OTP labeled numbers (orders, invoices, tracking, SKU, PO, ZIP, phone)
    re.compile(
        r"\b(?:order|invoice|inv|sku|po|tracking|case|ticket|ref|reference|zip|postal(?:\s+code)?|"
        r"suite|ext|phone|tel|call)\b\s*(?:#|no\.?|number|:)?\s*[A-Za-z0-9-]{4,24}",
        re.IGNORECASE,
    ),
    # Prefixed non-OTP codes like INV-88412, SKU-7741, PO-202604
    re.compile(r"\b(?!(?:G|FB)-)[A-Za-z]{2,8}-\d{3,10}\b"),
)

def _normalize_otp_origin_policy(value: Any) -> str:
    if value is None:
        return "target-origin"
    if not isinstance(value, str):
        raise BrokerError("origin_policy must be target-origin or mailbox-read")
    policy = value.strip().lower()
    if policy not in _OTP_ORIGIN_POLICIES:
        raise BrokerError("origin_policy must be target-origin or mailbox-read")
    return policy

def _normalize_messages_otp_origin_policy(value: Any) -> str:
    if value is None:
        return "target-origin"
    if not isinstance(value, str):
        raise BrokerError("origin_policy must be target-origin or messages-read")
    policy = value.strip().lower()
    if policy not in _MESSAGES_OTP_ORIGIN_POLICIES:
        raise BrokerError("origin_policy must be target-origin or messages-read")
    return policy

def _otp_sender_matches(sender: str, target_origin: str, domains: tuple[str, ...] = ()) -> bool:
    # Match the parsed address, never display names, body links, or suffix guesses.
    addresses = getaddresses([sender])
    if len(addresses) != 1:
        return False
    address = addresses[0][1]
    if address.count("@") != 1:
        return False
    domain = address.rsplit("@", 1)[1].lower()
    host = _origin_hostname(target_origin)
    return domain in domains or domain in ({host} | _OTP_SENDER_DOMAINS.get(host, set()))

def _extract_webotp_bindings(body: str) -> list[tuple[str, str]]:
    """Extract Apple Domain-Bound SMS / WebOTP (@domain #code) pairs."""

    return [
        (match.group(1).strip().rstrip(".").lower(), match.group(2))
        for match in _AUTH_CODE_WEBOTP.finditer(body or "")
    ]

def _messages_otp_matches_target(sender: str, body: str, target_origin: str, brands: tuple[str, ...] = ()) -> bool:
    """Match an incoming SMS/iMessage to target_origin using WebOTP, domain, or service name."""

    host = _origin_hostname(target_origin)
    reg_domain = _registrable_domain(host)
    allowed_domains = {host}
    if reg_domain:
        allowed_domains.add(reg_domain)
    allowed_domains |= _OTP_SENDER_DOMAINS.get(host, set())
    if reg_domain:
        allowed_domains |= _OTP_SENDER_DOMAINS.get(reg_domain, set())

    bindings = _extract_webotp_bindings(body)
    if bindings:
        for bound_domain, _ in bindings:
            if bound_domain in allowed_domains:
                return True
            if reg_domain and _registrable_domain(bound_domain) == reg_domain:
                return True
        return False

    combined = f"{sender or ''}\n{body or ''}"
    urls = _VERIFICATION_LINK_PATTERN.findall(combined)
    for raw_url in urls:
        cleaned_url = raw_url.rstrip(_VERIFICATION_LINK_TRAILING)
        url_host = (urlparse(cleaned_url).hostname or "").rstrip(".").lower()
        if not url_host:
            continue
        if url_host in allowed_domains or (
            reg_domain and _registrable_domain(url_host) == reg_domain
        ):
            return True

    # Strip full URLs before bare-domain/brand keyword scans so lookalike hosts
    # (e.g. https://github.com.evil.test) or path tricks (https://evil.test/github.com)
    # cannot spoof a target-origin match.
    without_urls = _VERIFICATION_LINK_PATTERN.sub(" ", combined)
    for domain in allowed_domains:
        if re.search(
            rf"(?<![A-Za-z0-9./-]){re.escape(domain)}(?![A-Za-z0-9-]|(?:\.[A-Za-z0-9-]))",
            without_urls,
            re.IGNORECASE,
        ):
            return True

    keywords = set(brands)
    keywords |= _SMS_OTP_BRAND_ALIASES.get(host, set())
    if reg_domain:
        keywords |= _SMS_OTP_BRAND_ALIASES.get(reg_domain, set())
        primary_label = reg_domain.split(".", 1)[0]
        if len(primary_label) >= 3 and primary_label not in _SMS_OTP_BRAND_STOPWORDS:
            keywords.add(primary_label)
    if reg_domain == "google.com" and _GOOGLE_SMS_PREFIX_PATTERN.search(body or ""):
        return True
    for keyword in keywords:
        if re.search(
            rf"(?<![A-Za-z0-9]){re.escape(keyword)}(?![A-Za-z0-9])",
            without_urls,
            re.IGNORECASE,
        ):
            return True
    return False

def _normalize_otp_text(text: str) -> str:
    """Normalize fullwidth ASCII, Unicode dashes, and non-breaking spaces for OTP parsing."""

    if not text:
        return ""
    normalized = _FULLWIDTH_ASCII_RE.sub(
        lambda m: chr(ord(m.group(0)) - 0xFEE0), text
    )
    normalized = _UNICODE_DASH_RE.sub("-", normalized)
    normalized = _UNICODE_SPACE_RE.sub(" ", normalized)
    return normalized

def _normalize_code_digits(raw: str) -> str:
    cleaned = unicodedata.normalize("NFKC", raw)
    return re.sub(r"[-\s]+", "", cleaned).upper()

def _extract_labeled_auth_codes(text: str) -> list[str]:
    normalized = _normalize_otp_text(text)
    bindings = _extract_webotp_bindings(normalized)
    if bindings:
        return list(dict.fromkeys(_normalize_code_digits(code) for _, code in bindings))
    labeled: list[str] = []
    for pattern in (
        _AUTH_CODE_AFTER_LABEL,
        _AUTH_CODE_BEFORE_LABEL,
        _AUTH_CODE_BRANDED,
        _AUTH_CODE_ACTION,
        _AUTH_CODE_INTL,
        _AUTH_CODE_CJK_AFTER,
        _AUTH_CODE_CJK_BEFORE,
        _AUTH_CODE_PREFIXED,
    ):
        for match in pattern.finditer(normalized):
            labeled.append(_normalize_code_digits(match.group(1)))
    if not labeled:
        for match in _AUTH_CODE_ALPHANUMERIC.finditer(normalized):
            raw_tok = match.group(1)
            compact = _normalize_code_digits(raw_tok)
            if (
                raw_tok == raw_tok.upper()
                and any(ch.isalpha() for ch in compact)
                and any(ch.isdigit() for ch in compact)
            ):
                labeled.append(compact)
    return list(dict.fromkeys(labeled))

def _extract_unlabeled_auth_codes(text: str) -> list[str]:
    scrubbed = _normalize_otp_text(text)
    for pattern in _NON_OTP_NOISE_PATTERNS:
        scrubbed = pattern.sub(" ", scrubbed)
    return list(
        dict.fromkeys(
            re.findall(r"(?<![A-Za-z0-9]-)\b\d{4,8}\b(?!-\d)", scrubbed)
        )
    )

def _extract_auth_codes(body: str) -> list[str]:
    """Prefer WebOTP or explicitly labeled authentication codes."""

    labeled = _extract_labeled_auth_codes(body)
    if labeled:
        return labeled
    return _extract_unlabeled_auth_codes(body)

def _extract_email_auth_codes(subject: str, body: str) -> list[str]:
    """Extract OTPs from email body, falling back to subject when body has no labeled/bare code."""

    body_labeled = _extract_labeled_auth_codes(body)
    if body_labeled:
        return body_labeled
    subject_labeled = _extract_labeled_auth_codes(subject)
    if subject_labeled:
        return subject_labeled
    body_bare = _extract_unlabeled_auth_codes(body)
    if body_bare:
        return body_bare
    return _extract_unlabeled_auth_codes(subject)


def _select_email_auth_code(
    messages: list[EmailMessage],
    account_id: str,
    target_origin: str | None,
    max_age_seconds: int,
    domains: tuple[str, ...] = (),
) -> tuple[EmailMessage, str] | None:
    """Only a clean miss can be retried. All other failures are final."""
    now = datetime.now(UTC)
    candidates: list[tuple[EmailMessage, str, datetime]] = []
    stale = False
    unmatched = False
    for m in messages:
        if m.account_id != account_id:
            raise BrokerError("Email message belongs to a different mailbox")
        received_at = _message_received_at(m.received_at)
        if received_at is None:
            continue
        age = (now - received_at).total_seconds()
        if age < 0 or age > 3600:
            continue
        codes = _extract_email_auth_codes(m.subject, m.body)
        if not codes:
            continue
        if target_origin is not None and not _otp_sender_matches(m.sender, target_origin, domains):
            unmatched = unmatched or age <= max_age_seconds
            continue
        if age > max_age_seconds:
            stale = True
            continue
        candidates.extend((m, c, received_at) for c in codes)
    if not candidates:
        if stale:
            raise AuthCodeError("otp_stale", "Only expired authentication codes were found",
                                "Request a new code on the website, then retry")
        if unmatched:
            raise AuthCodeError("otp_service_mismatch", "No recent code matched the target service",
                                "Verify the service's sender domain; complete sign-in manually if it is unsupported")
        return None
    # Use the newest message only; never fall back to an older code.
    newest_received_at = max(item[2] for item in candidates)
    newest = [item for item in candidates if item[2] == newest_received_at]
    if len(newest) != 1:
        raise AuthCodeError("otp_ambiguous", "No unambiguous recent authentication code",
                            "Complete verification manually or request one new code; do not guess")
    m, code, _ = newest[0]
    return m, code


class _OtpMixin:
    if TYPE_CHECKING:
        handles: Handles
        store: Store
        _emit_star_hint: bool
        email: dict[str, list[EmailMessage]]
        texts: list[TextMessage]
        email_adapters: dict[str, object]
        unavailable_email_sources: set[str]
        removed_email_sources: set[str]
        message_adapters: dict[str, object]
        sources: dict[str, dict]

        def _authorized(
            self, agent_id, operation, resource, origin=None, purpose=None
        ) -> Grant: ...

        def _is_trusted_local(self, agent_id: str) -> bool: ...
        def match_credentials(self, target_origin: str | None = None, username_hint: str | None = None,
                              limit: int = 20, offset: int = 0, *, origin: str | None = None, webauthn: bool = False,
                              auth_state: str | None = None, credential_id: str | None = None,
                              proxy_profile: str | None = None) -> list[dict]: ...
        def request_totp_code(self, agent_id: str, credential_id: str, target_origin: str,
                              purpose: str, delivery: str = "direct") -> dict[str, Any]: ...

    def add_otp_alias(self, origin: str, sender_domain: str | None = None,
                      brand: str | None = None) -> None:
        target = _normalize_origin(origin)
        if not sender_domain and not brand:
            raise BrokerError("provide a sender domain or SMS brand")
        additions = {}
        if sender_domain:
            domain = sender_domain.strip().lower()
            if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?[.])+[a-z]{2,}", domain):
                raise BrokerError("invalid sender domain")
            additions["sender_domains"] = domain
        if brand:
            additions["brands"] = _normal_text(brand, "brand").lower()
        key = _alias_key(target)

        def merge(row: dict) -> dict:
            for name, value in additions.items():
                row[name] = sorted({*row.get(name, []), value})
            return row

        if not self.store.put_if_absent("otp-sender-alias", key, merge({"origin": target})):
            self.store.update_if("otp-sender-alias", key, lambda row: True, merge)

    def list_otp_aliases(self) -> list[dict]:
        return [self.store._open(row[0]) for row in self.store.db.execute(
            "select value from kv where namespace='otp-sender-alias' order by key"
        )]

    def _learned(self, origin: str | None, kind: str) -> tuple[str, ...]:
        if not origin:
            return ()
        aliases = self.store.get("otp-sender-alias", _alias_key(origin))
        return tuple(aliases.get(kind, ())) if aliases else ()

    def _ensure_email_source(self, account_id: str) -> object | None:
        if account_id in self.removed_email_sources:
            raise BrokerError("email account is not configured")
        if account_id in self.unavailable_email_sources:
            raise BrokerError("email source is unavailable; run email-test")
        if account_id in self.email_adapters:
            return self.email_adapters[account_id]
        if account_id in self.email:
            if self.sources.get(account_id, {}).get("kind") not in (None, "email"):
                raise BrokerError("email account is not configured")
            return None
        if self.sources.get(account_id, {}).get("kind") == "email":
            raise BrokerError("email source is unavailable; run email-test")
        raise BrokerError("email account is not configured")

    def search_email(self, agent_id, account_id, query, limit=20):
        limit = _bounded_limit(limit)
        self._authorized(agent_id, "email.search", account_id)
        adapter = self._ensure_email_source(account_id)
        q = query.lower()
        rows = [
            m
            for m in self.email.get(account_id, [])
            if q in (m.subject + " " + m.sender + " " + m.body).lower()
        ][:limit]
        if adapter is not None:
            rows = adapter.search(query, limit)
        self.store.audit(
            agent_id,
            "email.search",
            account_id,
            now_iso(),
            {
                "query_hash": hashlib.sha256(query.encode()).hexdigest(),
                "count": len(rows),
            },
        )
        return [
            m.__dict__
            | {"provenance": {"account_id": account_id, "message_id": m.message_id}}
            for m in rows
        ]

    def resolve_email_account(self, recipient: str) -> str:
        """Resolve one exact configured mailbox address to its opaque source.

        Clients identify a mailbox by the address they already know.  The
        broker keeps source IDs private and refuses both fuzzy matches and
        ambiguous duplicate addresses.
        """

        matches = self.match_email_sources(recipient)
        if not matches:
            raise BrokerError("email recipient is not configured")
        if len(matches) != 1:
            raise BrokerError("email recipient is ambiguous")
        return matches[0]["source_id"]

    def match_email_sources(self, recipient: str) -> list[dict[str, str]]:
        """Return metadata for exact configured mailbox recipient matches.

        The returned source id and provider label are routing metadata only;
        connector usernames, tokens, and mailbox contents are never returned.
        An empty list means the recipient is not configured.  Multiple rows
        are returned so callers can explain an ambiguous configuration before
        attempting a scoped read.
        """

        if not isinstance(recipient, str):
            raise BrokerError("recipient must be a string")
        address = recipient.strip().casefold()
        if (
            not address
            or len(address) > 320
            or address.count("@") != 1
            or address.startswith("@")
            or address.endswith("@")
        ):
            raise BrokerError("recipient must be an email address")

        configs: dict[str, dict[str, Any]] = {}
        for row in self.store.db.execute(
            "select key from kv where namespace='connection'"
        ):
            config = self.store.get("connection", row["key"])
            if not isinstance(config, dict) or config.get("kind") not in {"imap", "gmail"}:
                continue
            source_id = config.get("source_id", row["key"])
            if isinstance(source_id, str):
                configs[source_id] = config

        matches: dict[str, dict[str, str]] = {}
        for source_id, source in self.sources.items():
            if source.get("kind") != "email":
                continue
            config = configs.get(source_id, {})
            username = config.get("username")
            label = source.get("label")
            if not (
                isinstance(username, str)
                and username.strip().casefold() == address
            ):
                continue
            provider = (
                label.strip()
                if isinstance(label, str) and label.strip()
                else str(config.get("provider") or config.get("host") or "email")
            )
            matches[source_id] = {
                "source_id": source_id,
                "provider": provider,
                "label": provider,
                "kind": "email",
            }

        # A persisted connection can exist before its source metadata is
        # reconstructed.  Include it only when its kind and exact username
        # prove the recipient match, while keeping the result value-free.
        for source_id, config in configs.items():
            username = config.get("username")
            if not (
                isinstance(username, str)
                and username.strip().casefold() == address
            ):
                continue
            if source_id in matches:
                continue
            provider = str(config.get("provider") or config.get("host") or "email")
            matches[source_id] = {
                "source_id": source_id,
                "provider": provider,
                "label": provider,
                "kind": "email",
            }
        return [matches[key] for key in sorted(matches)]

    def get_email_message(self, agent_id, account_id, message_id):
        self._authorized(agent_id, "email.read", account_id)
        adapter = self._ensure_email_source(account_id)
        if adapter is not None:
            m = adapter.get(message_id)
            self.store.audit(
                agent_id,
                "email.read",
                account_id,
                now_iso(),
                {"message_id": message_id},
            )
            return m.__dict__ | {
                "provenance": {"account_id": account_id, "message_id": message_id}
            }
        for m in self.email.get(account_id, []):
            if m.message_id == message_id:
                self.store.audit(
                    agent_id,
                    "email.read",
                    account_id,
                    now_iso(),
                    {"message_id": message_id},
                )
                return m.__dict__ | {
                    "provenance": {"account_id": account_id, "message_id": message_id}
                }
        raise BrokerError("message not found")

    def _resolve_messages_source(
        self, source_id: str | None
    ) -> tuple[str, object | None]:
        if source_id is not None:
            sid = _normal_text(source_id, "source_id")
            if sid in self.removed_email_sources:
                raise BrokerError("messages source is not configured")
            if sid in self.message_adapters:
                return sid, self.message_adapters[sid]
            if self.sources.get(sid, {}).get("kind") == "messages":
                if self.texts:
                    return sid, None
                raise BrokerError("messages source is unavailable; run messages-test")
            if sid == "messages" and self.texts and not self.message_adapters:
                return sid, None
            raise BrokerError("messages source is not configured")
        configured = sorted(
            {
                *(
                    sid
                    for sid, src in self.sources.items()
                    if src.get("kind") == "messages"
                ),
                *self.message_adapters.keys(),
            }
        )
        if len(configured) == 1:
            return self._resolve_messages_source(configured[0])
        if len(configured) > 1:
            raise BrokerError(
                "multiple messages sources configured; specify source_id"
            )
        if self.texts:
            return "messages", None
        raise BrokerError("no messages source is configured; run messages-add")

    def request_otp(
        self, agent_id: str, target_origin: str, purpose: str,
        recipient: str | None = None, channels: list[str] | None = None,
        wait_seconds: int = 15, delivery: str = "direct",
    ) -> dict[str, Any]:
        target = _normalize_origin(target_origin)
        purpose = _normal_text(purpose, "purpose")
        validate_delivery(delivery, target, purpose)
        if channels is None:
            channels = ["totp", "messages", "email"]
        if not isinstance(channels, list) or not channels or any(
            c not in ("totp", "messages", "email") for c in channels
        ):
            raise BrokerError("invalid OTP channels")
        if recipient is not None:
            recipient = _normal_text(recipient, "recipient")
        if "totp" in channels:
            ids = [m["credential_id"] for m in self.match_credentials(target, limit=100)
                   if m["has_totp"] and (recipient is None or m["username"].casefold() == recipient.casefold())]
            if len(ids) > 1:
                raise AuthCodeError("otp_ambiguous", "Multiple TOTP credentials", "Select a credential")
            if ids:
                otp_attempt("totp")
                return self.request_totp_code(agent_id, ids[0], target, purpose, delivery)

        sms = None
        mail = None
        if "messages" in channels and (self.texts or self.message_adapters):
            sms = self._resolve_messages_source(None)
        if "email" in channels and (self.email or self.email_adapters):
            accounts = set(self.email) | set(self.email_adapters)
            if recipient:
                account = self.resolve_email_account(recipient)
            elif len(accounts) == 1:
                account = accounts.pop()
            else:
                account = None
            if account:
                mail = (account, self._ensure_email_source(account))
        if not sms and not mail:
            raise BrokerError("No unique OTP source. Specify recipient or credential.")
        sms_floor: list[datetime | None] = [None]
        for _ in _poll(wait_seconds):
            stale_sms = None
            mismatch = None
            missing = False
            for channel in dict.fromkeys(channels):
                try:
                    if channel == "messages" and sms:
                        otp_attempt("messages")
                        if self._resolve_messages_source(sms[0])[1] is not sms[1]:
                            raise BrokerError("Messages source changed during authentication")
                        return self._request_messages_auth_code(
                            agent_id, sms[0], target, purpose, wait_seconds=0, delivery=delivery,
                            floor_state=sms_floor,
                        )
                    if channel == "email" and mail:
                        otp_attempt("email")
                        if self._ensure_email_source(mail[0]) is not mail[1]:
                            raise BrokerError("Email source changed during authentication")
                        return self.request_auth_code(
                            agent_id, mail[0], target, purpose, wait_seconds=0, delivery=delivery,
                        )
                except AuthCodeError as exc:
                    if channel == "messages" and exc.reason in ("otp_stale", "otp_consumed"):
                        stale_sms = exc
                        continue
                    if exc.reason == "otp_not_found":
                        missing = True
                    elif exc.reason == "otp_service_mismatch":
                        mismatch = exc
                    else:
                        raise
            if mismatch and not missing and not stale_sms:
                raise mismatch
        if stale_sms:
            raise stale_sms
        raise AuthCodeError("otp_not_found", "No recent code found", "Check delivery on the site")

    def request_auth_code(
        self,
        agent_id,
        account_id,
        target_origin=None,
        purpose=None,
        max_age_seconds=300,
        origin_policy="target-origin",
        wait_seconds=15,
        delivery="direct",
    ):
        if (
            isinstance(account_id, str)
            and (
                self.sources.get(account_id, {}).get("kind") == "messages"
                or account_id in self.message_adapters
            )
        ):
            mapped_policy = (
                "messages-read"
                if isinstance(origin_policy, str)
                and origin_policy.strip().lower() == "mailbox-read"
                else origin_policy
            )
            return self.request_messages_auth_code(
                agent_id,
                source_id=account_id,
                target_origin=target_origin,
                purpose=purpose,
                max_age_seconds=max_age_seconds,
                origin_policy=mapped_policy, wait_seconds=wait_seconds, delivery=delivery,
            )
        validate_delivery(delivery, target_origin, purpose)
        origin_policy = _normalize_otp_origin_policy(origin_policy)
        try:
            max_age_seconds = int(max_age_seconds)
        except (TypeError, ValueError):
            raise BrokerError("max_age_seconds must be an integer")
        if max_age_seconds < 1 or max_age_seconds > 3600:
            raise BrokerError("max_age_seconds must be between 1 and 3600 seconds")
        normalized_target = (
            _normalize_origin(target_origin, "target_origin")
            if target_origin
            else None
        )
        normalized_purpose = _normal_text(purpose, "purpose") if purpose else None
        if origin_policy == "target-origin" and not normalized_target:
            raise BrokerError("target-origin OTP selection requires target_origin")

        def authorized_source() -> object | None:
            self._authorized(agent_id, "email.otp", account_id, normalized_target, normalized_purpose)
            return self._ensure_email_source(account_id)

        adapter = authorized_source()
        lookback = min(3600, max(900, max_age_seconds * 2))
        sender_target = normalized_target if origin_policy == "target-origin" else None

        def check_mailbox() -> tuple[EmailMessage, str] | None:
            messages = (
                adapter.recent(lookback)
                if adapter is not None and hasattr(adapter, "recent")
                else self.email.get(account_id, [])
            )
            return _select_email_auth_code(
                messages, account_id, sender_target, max_age_seconds, self._learned(sender_target, "sender_domains")
            )

        for elapsed in _poll(wait_seconds):
            if elapsed and authorized_source() is not adapter:
                raise BrokerError("Email source changed during authentication")
            selected = check_mailbox()
            if selected is not None:
                break
        else:
            raise AuthCodeError(
                "otp_not_found",
                "No authentication code was found within the wait window",
                "Stop checking this request. Ask the user to verify delivery on the original site",
            )
        m, code = selected
        used_key = hashlib.sha256(
            f"{account_id}\0{m.message_id}".encode()
        ).hexdigest()
        if not self.store.put_if_absent(
            "otp-consumed", used_key, {"used_at": now_iso()}
        ):
            raise AuthCodeError("otp_consumed", "Authentication code already consumed",
                                "Check whether sign-in succeeded; otherwise request a new code on the website")
        self.store.audit(
            agent_id,
            "email.otp",
            account_id,
            now_iso(),
            {
                "message_id": m.message_id,
                "target_origin": normalized_target,
                "purpose": normalized_purpose,
                "origin_policy": origin_policy,
            },
        )
        result = (
            self.handles.issue(_normalize_origin(target_origin), {"code": code})
            if delivery == "fmu"
            else {
                "code": code,
                "provenance": {
                    "source": "email",
                    "account_id": account_id,
                    "message_id": m.message_id,
                    "received_at": m.received_at,
                },
            }
        )
        if self._emit_star_hint:
            note_verified_success("otp")
        return result

    def request_auth_code_for_recipient(
        self,
        agent_id,
        recipient,
        target_origin=None,
        purpose=None,
        max_age_seconds=300,
        origin_policy="target-origin",
        wait_seconds=15,
        delivery="direct",
    ):
        """Return a code for an exact recipient without exposing source IDs."""

        account_id = self.resolve_email_account(recipient)
        return self.request_auth_code(
            agent_id,
            account_id,
            target_origin,
            purpose,
            max_age_seconds,
            origin_policy, wait_seconds, delivery,
        )

    def request_verification_link_for_recipient(
        self,
        agent_id: str,
        recipient: str,
        target_origin: str,
        purpose: str,
        max_age_seconds: int = 300,
        wait_seconds: int = 15,
    ) -> dict[str, Any]:
        """Return one recent, target-origin-bound verification link.

        This is intentionally narrower than email search or message reads:
        the caller receives only the selected URL and safe provenance.  The
        message body, sender, subject, connector identity, and link are never
        sent to an audit or error surface.  A hash-only marker makes the
        selected link one-time for this mailbox, even if another authorized
        agent later presents the same message.
        """

        target = _normalize_origin(target_origin, "target_origin")
        purpose = _normal_text(purpose, "purpose")
        try:
            max_age_seconds = int(max_age_seconds)
        except (TypeError, ValueError) as exc:
            raise BrokerError("max_age_seconds must be an integer") from exc
        if max_age_seconds < 1 or max_age_seconds > 3600:
            raise BrokerError("max_age_seconds must be between 1 and 3600 seconds")

        account_id = self.resolve_email_account(recipient)
        adapter = self._ensure_email_source(account_id)
        for _ in _poll(wait_seconds):
            self._authorized(
                agent_id,
                "email.verification_link",
                account_id,
                target,
                purpose,
            )
            if self._ensure_email_source(account_id) is not adapter:
                raise BrokerError("Email source changed during authentication")
            messages = (
                adapter.recent(max_age_seconds)
                if adapter is not None and hasattr(adapter, "recent")
                else self.email.get(account_id, [])
            )

            now = datetime.now(UTC)
            candidates: list[tuple[EmailMessage, str]] = []
            for message in messages:
                if message.account_id != account_id:
                    raise BrokerError("Email message belongs to a different mailbox")
                received_at = _message_received_at(message.received_at)
                if received_at is None:
                    continue
                age = (now - received_at).total_seconds()
                if age < 0 or age > max_age_seconds:
                    continue
                text = f"{message.sender} {message.subject} {message.body}"
                seen_in_message: set[str] = set()
                for raw_link in _VERIFICATION_LINK_PATTERN.findall(text):
                    link = raw_link.rstrip(_VERIFICATION_LINK_TRAILING)
                    if link in seen_in_message:
                        continue
                    try:
                        link_origin = _normalize_origin(link, "verification link")
                    except BrokerError:
                        continue
                    if _origin_matches(link_origin, target):
                        seen_in_message.add(link)
                        candidates.append((message, link))

            if candidates:
                break

        if len(candidates) > 1:
            narrowed = [
                (message, link)
                for message, link in candidates
                if _looks_like_verification_link(link)
            ]
            if len(narrowed) == 1:
                candidates = narrowed

        if len(candidates) != 1:
            raise BrokerError(
                "no unambiguous recent verification link associated with target origin"
            )
        message, link = candidates[0]
        link_digest = hashlib.sha256(link.encode()).hexdigest()
        consumed_key = hashlib.sha256(
            f"{account_id}\0{message.message_id}\0{link_digest}".encode()
        ).hexdigest()
        if not self.store.put_if_absent(
            "verification-link-consumed", consumed_key, {"used_at": now_iso()}
        ):
            raise BrokerError("verification link already consumed")
        self.store.audit(
            agent_id,
            "email.verification_link",
            account_id,
            now_iso(),
            {
                "message_id": message.message_id,
                "target_origin": target,
                "purpose": purpose,
            },
        )
        return {
            "url": link,
            "provenance": {
                "source": "email",
                "account_id": account_id,
                "message_id": message.message_id,
                "received_at": message.received_at,
            },
        }

    def _portal_brands(self, agent_id: str, target: str | None) -> tuple[str, ...]:
        """Use only a unique, explicitly linked portal for a branded SMS after redirect."""
        if not target or not self._is_trusted_local(agent_id):
            return ()
        matches = self.match_credentials(target, limit=2)
        if len(matches) != 1 or matches[0]["match"] != "linked-origin":
            return ()
        domain = _registrable_domain(_origin_hostname(matches[0]["origin"]))
        brand = domain.split(".", 1)[0] if domain else ""
        return (brand,) if len(brand) >= 3 and brand not in _SMS_OTP_BRAND_STOPWORDS else ()

    def request_messages_auth_code(
        self,
        agent_id: str,
        source_id: str | None = None,
        target_origin: str | None = None,
        purpose: str | None = None,
        max_age_seconds: int = 300,
        origin_policy: str = "target-origin",
        conversation_scope: str = "*",
        sender: str | None = None,
        wait_seconds: int = 15,
        delivery: str = "direct",
        challenge_started_at: str | None = None,
    ) -> dict[str, Any]:
        """Return one recent 2FA code from local macOS Messages without exposing text bodies."""
        return self._request_messages_auth_code(
            agent_id,
            source_id=source_id,
            target_origin=target_origin,
            purpose=purpose,
            max_age_seconds=max_age_seconds,
            origin_policy=origin_policy,
            conversation_scope=conversation_scope,
            sender=sender,
            wait_seconds=wait_seconds,
            delivery=delivery,
            challenge_started_at=challenge_started_at,
            floor_state=[None],
        )

    def _request_messages_auth_code(
        self,
        agent_id: str,
        source_id: str | None = None,
        target_origin: str | None = None,
        purpose: str | None = None,
        max_age_seconds: int = 300,
        origin_policy: str = "target-origin",
        conversation_scope: str = "*",
        sender: str | None = None,
        wait_seconds: int = 15,
        delivery: str = "direct",
        challenge_started_at: str | None = None,
        *,
        floor_state: list[datetime | None],
    ) -> dict[str, Any]:

        validate_delivery(delivery, target_origin, purpose)
        policy = _normalize_messages_otp_origin_policy(origin_policy)
        started = None
        if challenge_started_at is not None:
            if isinstance(challenge_started_at, str) and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z",
                challenge_started_at,
            ):
                started = _message_received_at(challenge_started_at)
            if started is None or started > datetime.now(UTC):
                raise BrokerError("challenge_started_at must be a non-future UTC timestamp ending in Z")
        try:
            max_age_seconds = int(max_age_seconds)
        except (TypeError, ValueError):
            raise BrokerError("max_age_seconds must be an integer")
        if max_age_seconds < 1 or max_age_seconds > 3600:
            raise BrokerError("max_age_seconds must be between 1 and 3600 seconds")
        normalized_target = (
            _normalize_origin(target_origin, "target_origin")
            if target_origin
            else None
        )
        normalized_purpose = _normal_text(purpose, "purpose") if purpose else None
        normalized_scope = (
            "*"
            if conversation_scope is None
            else _normal_text(conversation_scope, "conversation_scope")
        )
        normalized_sender = (
            _normal_text(sender, "sender")
            if sender is not None and str(sender).strip()
            else None
        )
        if policy == "target-origin" and not normalized_target:
            raise BrokerError("target-origin OTP selection requires target_origin")

        resolved_source_id, adapter = self._resolve_messages_source(source_id)
        brands = self._learned(normalized_target, "brands")
        checked_federation = False

        def attempt(elapsed: int) -> dict[str, Any]:
            nonlocal brands, checked_federation
            if elapsed and self._resolve_messages_source(resolved_source_id)[1] is not adapter:
                raise BrokerError("Messages source changed during authentication")
            try:
                self._authorized(
                    agent_id,
                    "messages.otp",
                    resolved_source_id,
                    normalized_target,
                    normalized_purpose,
                )
            except AuthorizationError:
                if normalized_scope != "*":
                    self._authorized(
                        agent_id,
                        "messages.otp",
                        normalized_scope,
                        normalized_target,
                        normalized_purpose,
                    )
                else:
                    raise

            lookback = min(3600, max(900, max_age_seconds * 2))
            if adapter is not None and hasattr(adapter, "recent"):
                messages = adapter.recent(
                    lookback,
                    conversation_scope=normalized_scope,
                    sender=normalized_sender,
                )
            elif adapter is not None and hasattr(adapter, "search"):
                messages = adapter.search("", normalized_scope, 100)
            else:
                messages = [
                    m
                    for m in self.texts
                    if (normalized_scope == "*" or m.conversation_id == normalized_scope)
                    and m.sender != "me"
                ]
            # Capture `now` after reading the adapter so AX rows stamped "Now" do not
            # appear microseconds in the future and get silently discarded.
            now = datetime.now(UTC)

            candidates: list[tuple[TextMessage, str, datetime]] = []
            stale = False
            unmatched = False
            for m in messages:
                if normalized_scope != "*" and m.conversation_id != normalized_scope:
                    continue
                if m.sender == "me" or is_tapback_reaction_body(m.body):
                    continue
                if normalized_sender and not _sender_matches_filter(
                    m.sender, normalized_sender
                ):
                    continue
                received_at = _message_received_at(m.sent_at)
                if received_at is None:
                    continue
                age = (now - received_at).total_seconds()
                if age < (0 if started is not None else -5) or age > 3600:
                    continue
                codes = _extract_auth_codes(m.body)
                if not codes:
                    continue
                if policy == "target-origin" and not _messages_otp_matches_target(
                    m.sender, m.body, normalized_target or "", brands
                ):
                    extra: tuple[str, ...] = ()
                    if not checked_federation and not _extract_webotp_bindings(m.body):
                        checked_federation = True
                        extra = self._portal_brands(agent_id, normalized_target)
                        brands += extra
                    if not extra or not _messages_otp_matches_target(m.sender, m.body, normalized_target or "", extra):
                        unmatched = unmatched or age <= max_age_seconds
                        continue
                if started is not None and m.message_id.startswith("ax:"):
                    # The sidebar can stamp a relative "Now" with the observation time.
                    raise AuthCodeError(
                        "otp_timestamp_unavailable",
                        "Messages sidebar timestamps cannot establish challenge freshness",
                        "Use a configured source with precise message timestamps",
                    )
                if m.message_id.startswith("ax:") and not self.handles.supports_stable_ax_replay(
                    delivery=delivery
                ):
                    raise AuthCodeError(
                        "otp_timestamp_unavailable",
                        "The running local broker does not support stable Messages sidebar replay protection",
                        "Use a configured database Messages source or upgrade the local broker",
                    )
                if age > max_age_seconds or (started is not None and received_at < started):
                    stale = True
                    continue
                candidates.extend((m, c, received_at) for c in codes)

            if not candidates:
                if stale:
                    raise AuthCodeError(
                        "otp_stale",
                        "Only expired or pre-challenge codes were found in Messages",
                        "Check the current challenge and Messages delivery before retrying",
                    )
                if unmatched:
                    raise AuthCodeError(
                        "otp_service_mismatch",
                        "No recent Messages code matched the target service",
                        "Verify the SMS sender and target origin",
                    )
                if floor_state[0] is not None:
                    raise AuthCodeError(
                        "otp_consumed",
                        "Authentication code already consumed",
                        "Check whether sign-in succeeded; otherwise request a new SMS code on the website",
                    )
                raise AuthCodeError(
                    "otp_not_found",
                    "No authentication code was found in recent Messages",
                    "Check SMS delivery and Text Message Forwarding to this Mac",
                )

            batch_newest = max(item[2] for item in candidates)
            floor = batch_newest if floor_state[0] is None else max(floor_state[0], batch_newest)
            floor_state[0] = floor
            newest = [item for item in candidates if item[2] == floor]
            if not newest:
                raise AuthCodeError(
                    "otp_consumed",
                    "Authentication code already consumed",
                    "Check whether sign-in succeeded; otherwise request a new SMS code on the website",
                )

            def legacy_key(message_id: str) -> str:
                return hashlib.sha256(f"messages\0{resolved_source_id}\0{message_id}".encode()).hexdigest()

            def replay_keys(msg: TextMessage, received_at: datetime) -> set[str]:
                keys = {legacy_key(msg.message_id)}
                if msg.message_id.startswith("ax:"):
                    keys.add(self.store.ax_replay_key(resolved_source_id, msg.sender, msg.body))
                    for label in ("Now", "Just now", "Just Now", "now", "just now"):
                        keys.add(legacy_key(_ax_row_id(msg.sender, label, msg.body)))
                    for label in _ax_clock_labels(received_at, now, max_age_seconds):
                        keys.add(legacy_key(_ax_row_id(msg.sender, label, msg.body)))
                return keys

            fresh: list[tuple[TextMessage, str, set[str]]] = []
            for msg, cand_code, cand_received_at in newest:
                cand_keys = replay_keys(msg, cand_received_at)
                present = self.store.sms_consumed_count(cand_keys)
                if present > 0:
                    if present < len(cand_keys):
                        self.store.claim_sms(cand_keys, {"used_at": now_iso()})
                    continue
                fresh.append((msg, cand_code, cand_keys))

            if not fresh:
                raise AuthCodeError(
                    "otp_consumed",
                    "Authentication code already consumed",
                    "Check whether sign-in succeeded; otherwise request a new SMS code on the website",
                )
            if len(fresh) != 1:
                raise AuthCodeError(
                    "otp_ambiguous",
                    "No unambiguous recent authentication code in Messages",
                    "Complete verification manually, narrow with sender/conversation_scope, or request one new code",
                )
            m, code, keys = fresh[0]

            def claim() -> None:
                if not self.store.claim_sms(keys, {"used_at": now_iso()}):
                    raise AuthCodeError(
                        "otp_consumed",
                        "Authentication code already consumed",
                        "Check whether sign-in succeeded; otherwise request a new SMS code on the website",
                    )
                self.store.audit(
                    agent_id,
                    "messages.otp",
                    resolved_source_id,
                    now_iso(),
                    {
                        "conversation_id": m.conversation_id,
                        "message_id": m.message_id,
                        "target_origin": normalized_target,
                        "purpose": normalized_purpose,
                        "origin_policy": policy,
                    },
                )

            if delivery == "fmu":
                result = self.handles.issue(_normalize_origin(target_origin), {"code": code}, claim=claim)
            else:
                claim()
                result = {
                    "code": code,
                    "provenance": {
                        "source": "messages",
                        "source_id": resolved_source_id,
                        "conversation_id": m.conversation_id,
                        "message_id": m.message_id,
                        "received_at": m.sent_at,
                    },
                }
            if self._emit_star_hint:
                note_verified_success("otp")
            return result

        for elapsed in _poll(wait_seconds):
            try:
                return attempt(elapsed)
            except AuthCodeError as exc:
                if exc.reason not in ("otp_stale", "otp_consumed", "otp_not_found"):
                    raise
                last = exc
        raise last

    def search_messages(self, agent_id, conversation_scope, query, limit=20):
        if not isinstance(conversation_scope, str) or not conversation_scope.strip():
            raise BrokerError("conversation_scope must be a non-empty string")
        if not isinstance(query, str):
            raise BrokerError("query must be a string")
        conversation_scope = conversation_scope.strip()
        limit = _bounded_limit(limit)
        self._authorized(agent_id, "messages.search", conversation_scope)
        q = query.lower()
        rows = []
        for adapter in self.message_adapters.values():
            if hasattr(adapter, "search"):
                rows.extend(adapter.search(query, conversation_scope, limit))
        rows.extend(
            [
                m
                for m in self.texts
                if (
                    conversation_scope == "*" or m.conversation_id == conversation_scope
                )
                and q in (m.body + m.sender).lower()
            ][:limit]
        )
        rows = rows[:limit]
        self.store.audit(
            agent_id,
            "messages.search",
            conversation_scope,
            now_iso(),
            {
                "query_hash": hashlib.sha256(query.encode()).hexdigest(),
                "count": len(rows),
            },
        )
        return [
            m.__dict__
            | {
                "provenance": {
                    "source": "messages",
                    "conversation_id": m.conversation_id,
                    "message_id": m.message_id,
                }
            }
            for m in rows
        ]

    def list_conversations(self, agent_id, source_id="*"):
        if not isinstance(source_id, str) or not source_id.strip():
            raise BrokerError("source_id must be a non-empty string")
        source_id = source_id.strip()
        self._authorized(agent_id, "messages.list", source_id)
        result = []
        for adapter_source_id, adapter in self.message_adapters.items():
            if source_id != "*" and adapter_source_id != source_id:
                continue
            if hasattr(adapter, "list_conversations"):
                result.extend(adapter.list_conversations())
        result.extend(
            {"conversation_id": cid, "source": "memory"}
            for cid in sorted({m.conversation_id for m in self.texts})
            if source_id in ("*", cid)
        )
        self.store.audit(
            agent_id, "messages.list", source_id, now_iso(), {"count": len(result)}
        )
        return result

    def get_message(self, agent_id, message_id):
        if not isinstance(message_id, str) or not message_id.strip():
            raise BrokerError("message_id must be a non-empty string")
        message_id = message_id.strip()
        for adapter in self.message_adapters.values():
            try:
                m = adapter.get(message_id)
                self._authorized(agent_id, "messages.read", m.conversation_id)
                self.store.audit(
                    agent_id,
                    "messages.read",
                    m.conversation_id,
                    now_iso(),
                    {"message_id": message_id},
                )
                return m.__dict__ | {
                    "provenance": {
                        "source": "messages",
                        "conversation_id": m.conversation_id,
                        "message_id": message_id,
                    }
                }
            except KeyError:
                continue
        for m in self.texts:
            if m.message_id == message_id:
                self._authorized(agent_id, "messages.read", m.conversation_id)
                self.store.audit(
                    agent_id,
                    "messages.read",
                    m.conversation_id,
                    now_iso(),
                    {"message_id": message_id},
                )
                return m.__dict__ | {
                    "provenance": {
                        "source": "messages",
                        "conversation_id": m.conversation_id,
                        "message_id": message_id,
                    }
                }
        raise BrokerError("message not found")
