// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Read-only Gmail REST API, OAuth2 refresh-token provider, and IMAPS adapters
//! compatible with existing Python Keychain OAuth & IMAP secrets.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use native_tls::TlsConnector;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::email_mime::{EmailMessage, decode_base64url_strict, parse_rfc822_message};
use crate::error::BrokerError;
use crate::keychain::KeyringProvider;
use crate::otp::OtpEmail;
use crate::secrets::SecretString;

pub const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const MICROSOFT_TOKEN_ENDPOINT: &str =
    "https://login.microsoftonline.com/common/oauth2/v2.0/token";
pub const GMAIL_API_ROOT: &str = "https://gmail.googleapis.com/gmail/v1/users/me/";
const KEYCHAIN_PAYLOAD_VERSION: i64 = 1;
const TOKEN_HTTP_TIMEOUT_SECS: u64 = 30;
const TOKEN_REFRESH_SKEW_SECS: f64 = 60.0;
const MAX_GMAIL_RESPONSE_BYTES: usize = 40_000_000;
const MAX_IMAP_LINE_BYTES: usize = 1_048_576;
const MAX_XOAUTH2_CONTINUATIONS: usize = 4;
const GMAIL_FETCH_CONCURRENCY: usize = 4;
const IMAP_FETCH_BATCH: usize = 10;

static RE_GMAIL_MSG_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,128}$").unwrap());
static RE_IMAP_UID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[1-9][0-9]{0,9}$").unwrap());
static RE_IMAP_INTERNALDATE_META: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)[( ]INTERNALDATE\b(?: +"([^"]* [+-]\d{4})")?"#).unwrap()
});
static RE_IMAP_NEEDS_QUOTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[\x00-\x20\x7f(){%*"\\]"#).unwrap());

pub trait EmailAdapter: Send + Sync {
    fn check_connection(&self) -> Result<(), BrokerError>;
    fn search(&self, query: &str, limit: usize) -> Result<Vec<EmailMessage>, BrokerError>;
    fn recent(&self, max_age_seconds: i64) -> Result<Vec<EmailMessage>, BrokerError>;
    fn get(&self, message_id: &str) -> Result<EmailMessage, BrokerError>;

    fn recent_for_otp(
        &self,
        max_age_seconds: i64,
        _mail: &mut OtpMail,
    ) -> Result<Vec<OtpEmail>, BrokerError> {
        Ok(self
            .recent(max_age_seconds)?
            .into_iter()
            .map(OtpEmail::from)
            .collect())
    }
}

#[derive(Hash, Eq, PartialEq)]
enum MailboxKey {
    Gmail(String, String),
    Imap(String, String, UidValidity),
}

// One wait owns this map. None records an expired message or one without codes.
// Missing, out-of-scope and unreadable messages never acquire an entry.
#[derive(Default)]
pub struct OtpMail {
    sources: HashMap<MailboxKey, HashMap<String, Option<OtpEmail>>>,
}

fn received_time(msg: &EmailMessage) -> Option<DateTime<Utc>> {
    let dt = DateTime::parse_from_rfc3339(msg.received_at.as_deref()?).ok()?;
    Some(dt.with_timezone(&Utc))
}

fn age_seconds(now: DateTime<Utc>, timestamp: DateTime<Utc>) -> f64 {
    (now - timestamp).num_milliseconds() as f64 / 1000.0
}

fn recent_messages(
    messages: Vec<EmailMessage>,
    now: DateTime<Utc>,
    lookback: i64,
) -> Vec<EmailMessage> {
    messages
        .into_iter()
        .filter(|msg| {
            received_time(msg).is_some_and(|dt| (0.0..=lookback as f64).contains(&age_seconds(now, dt)))
        })
        .collect()
}

impl OtpMail {
    fn collect(
        &mut self,
        source: MailboxKey,
        ids: &[&str],
        now: DateTime<Utc>,
        lookback: i64,
        batch_size: usize,
        mut fetch: impl FnMut(&[&str]) -> Result<Vec<EmailMessage>, BrokerError>,
    ) -> Result<Vec<OtpEmail>, BrokerError> {
        let seen = self.sources.entry(source).or_default();
        let mut requested = HashSet::new();
        let unseen: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !seen.contains_key(*id) && requested.insert(*id))
            .collect();
        for batch in unseen.chunks(batch_size) {
            for msg in fetch(batch)? {
                let id = msg.message_id.clone();
                let candidate = received_time(&msg)
                    .filter(|dt| age_seconds(now, *dt) <= lookback as f64)
                    .map(|dt| OtpEmail::new(msg, Some(dt)))
                    .filter(|msg| !msg.codes.is_empty());
                seen.insert(id, candidate);
            }
        }
        // Reapply the current listing and clock. Expunged messages drop out,
        // duplicates collapse, future dates can become eligible, and ties keep order.
        let mut emitted = HashSet::new();
        Ok(ids
            .iter()
            .copied()
            .filter(|id| emitted.insert(*id))
            .filter_map(|id| seen.get(id)?.as_ref())
            .filter(|msg| {
                msg.timestamp
                    .is_some_and(|dt| (0.0..=lookback as f64).contains(&age_seconds(now, dt)))
            })
            .cloned()
            .collect())
    }
}

type RefreshCallback = Arc<dyn Fn(&[u8]) -> Result<(), BrokerError> + Send + Sync>;
type HttpPostFn =
    Arc<dyn Fn(&str, &[(String, String)], Duration) -> Result<Value, BrokerError> + Send + Sync>;
type HttpGetFn =
    Arc<dyn Fn(&str, &str, Duration) -> Result<(u16, Vec<u8>), BrokerError> + Send + Sync>;

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// ureq 2 built with only the `native-tls` feature has no TLS backend unless each agent is given a
/// connector explicitly; without it every https:// request fails with UnknownScheme.
fn https_agent(timeout: Duration) -> Result<ureq::Agent, BrokerError> {
    let tls = TlsConnector::new()
        .map_err(|_| BrokerError::EmailAdapter("TLS connector could not be created".into()))?;
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .redirects(0)
        .timeout(timeout)
        .build())
}

fn default_http_post(
    endpoint: &str,
    fields: &[(String, String)],
    timeout: Duration,
) -> Result<Value, BrokerError> {
    let agent = https_agent(timeout)?;
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let resp = agent.post(endpoint).send_form(&pairs).map_err(|err| {
        BrokerError::EmailAuth(match err {
            // OAuth error codes (RFC 6749 section 5.2) are fixed, non-secret strings such as invalid_grant.
            ureq::Error::Status(code, resp) => {
                let mut body = Vec::new();
                let _ = resp.into_reader().take(65_536).read_to_end(&mut body);
                let oauth_error = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                    .filter(|e| e.len() <= 64 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                    .unwrap_or_else(|| "unknown".into());
                format!("OAuth token exchange failed: HTTP {code} {oauth_error}")
            }
            ureq::Error::Transport(_) => "OAuth token exchange failed: network error".into(),
        })
    })?;
    let mut raw = Zeroizing::new(Vec::new());
    resp.into_reader()
        .take(1_048_576)
        .read_to_end(&mut raw)
        .map_err(|_| BrokerError::EmailAuth("OAuth token response could not be read".into()))?;
    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|_| BrokerError::EmailAuth("OAuth token response was invalid".into()))?;
    if !parsed.is_object() {
        return Err(BrokerError::EmailAuth(
            "OAuth token response was invalid".into(),
        ));
    }
    Ok(parsed)
}

fn default_http_get(
    url: &str,
    bearer_token: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), BrokerError> {
    let agent = https_agent(timeout)?;
    let auth_header = Zeroizing::new(format!("Bearer {bearer_token}"));
    let result = agent.get(url).set("Authorization", &auth_header).call();
    match result {
        Ok(resp) => {
            let status = resp.status();
            let mut raw = Vec::new();
            resp.into_reader()
                .take((MAX_GMAIL_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut raw)
                .map_err(|_| BrokerError::EmailAdapter("Gmail response could not be read".into()))?;
            if raw.len() > MAX_GMAIL_RESPONSE_BYTES {
                return Err(BrokerError::EmailAdapter("Gmail response too large".into()));
            }
            Ok((status, raw))
        }
        Err(ureq::Error::Status(code, _resp)) => Ok((code, Vec::new())),
        Err(_) => Err(BrokerError::EmailAdapter("Gmail request failed".into())),
    }
}

struct OAuthTokenState {
    refresh_token: SecretString,
    access_token: Option<SecretString>,
    expires_at: f64,
    pending_refresh_token: Option<SecretString>,
    pending_access_token: Option<SecretString>,
    pending_expires_at: f64,
}

pub struct OAuthTokenProvider {
    provider: String,
    client_id: String,
    client_secret: Option<SecretString>,
    token_endpoint: String,
    state: Mutex<OAuthTokenState>,
    on_refresh: Option<RefreshCallback>,
    http_post: HttpPostFn,
}

impl OAuthTokenProvider {
    pub fn from_keychain_secret(
        raw: &[u8],
        on_refresh: Option<RefreshCallback>,
    ) -> Result<Self, BrokerError> {
        Self::from_keychain_secret_with_http(raw, on_refresh, None, None)
    }

    pub fn from_keychain_secret_with_http(
        raw: &[u8],
        on_refresh: Option<RefreshCallback>,
        token_endpoint: Option<String>,
        http_post: Option<HttpPostFn>,
    ) -> Result<Self, BrokerError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| BrokerError::EmailAdapter("Saved OAuth state is invalid".into()))?;
        let parsed: Value = serde_json::from_str(text)
            .map_err(|_| BrokerError::EmailAdapter("Saved OAuth state is invalid".into()))?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| BrokerError::EmailAdapter("Saved OAuth state is invalid".into()))?;

        let keys: HashSet<&str> = obj.keys().map(String::as_str).collect();
        let required: HashSet<&str> = ["version", "provider", "client_id", "refresh_token"]
            .into_iter()
            .collect();
        let with_secret: HashSet<&str> = [
            "version",
            "provider",
            "client_id",
            "client_secret",
            "refresh_token",
        ]
        .into_iter()
        .collect();
        if keys != required && keys != with_secret {
            return Err(BrokerError::EmailAdapter(
                "Saved OAuth state is unsupported".into(),
            ));
        }

        if obj.get("version").and_then(Value::as_i64) != Some(KEYCHAIN_PAYLOAD_VERSION) {
            return Err(BrokerError::EmailAdapter(
                "Saved OAuth state is unsupported".into(),
            ));
        }
        let provider = obj
            .get("provider")
            .and_then(Value::as_str)
            .ok_or_else(|| BrokerError::EmailAdapter("Saved OAuth provider is unsupported".into()))?;
        let default_endpoint = match provider {
            "google" => GOOGLE_TOKEN_ENDPOINT,
            "microsoft" => MICROSOFT_TOKEN_ENDPOINT,
            _ => {
                return Err(BrokerError::EmailAdapter(
                    "Saved OAuth provider is unsupported".into(),
                ));
            }
        };
        let client_id = obj
            .get("client_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BrokerError::EmailAdapter("Saved OAuth client id is invalid".into()))?
            .to_string();
        let client_secret = match obj.get("client_secret") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(SecretString::new(s.clone())),
            Some(Value::String(_)) => None,
            _ => {
                return Err(BrokerError::EmailAdapter(
                    "Saved OAuth client secret is invalid".into(),
                ));
            }
        };
        let refresh_token = obj
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::EmailAdapter("Saved OAuth refresh token is invalid".into())
            })?
            .to_string();

        Ok(Self {
            provider: provider.to_string(),
            client_id,
            client_secret,
            token_endpoint: token_endpoint.unwrap_or_else(|| default_endpoint.to_string()),
            state: Mutex::new(OAuthTokenState {
                refresh_token: SecretString::new(refresh_token),
                access_token: None,
                expires_at: 0.0,
                pending_refresh_token: None,
                pending_access_token: None,
                pending_expires_at: 0.0,
            }),
            on_refresh,
            http_post: http_post.unwrap_or_else(|| Arc::new(default_http_post)),
        })
    }

    fn encode_keychain_secret(&self, refresh_token: &str) -> Zeroizing<Vec<u8>> {
        let mut payload = Map::new();
        payload.insert("client_id".into(), json!(self.client_id));
        if let Some(ref secret) = self.client_secret {
            payload.insert("client_secret".into(), json!(secret.expose()));
        }
        payload.insert("provider".into(), json!(self.provider));
        payload.insert("refresh_token".into(), json!(refresh_token));
        payload.insert("version".into(), json!(KEYCHAIN_PAYLOAD_VERSION));
        Zeroizing::new(serde_json::to_vec(&Value::Object(payload)).unwrap_or_default())
    }

    fn persist_refresh_token(&self, refresh_token: &str) -> Result<(), BrokerError> {
        let Some(ref cb) = self.on_refresh else {
            return Ok(());
        };
        let encoded = self.encode_keychain_secret(refresh_token);
        cb(&encoded).map_err(|_| {
            BrokerError::EmailAuth("Could not save refreshed OAuth state in Keychain".into())
        })
    }

    pub fn get_access_token(&self) -> Result<SecretString, BrokerError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BrokerError::EmailAuth("OAuth state lock poisoned".into()))?;
        let now = unix_now_secs();

        if let Some(pending_rt) = guard.pending_refresh_token.take() {
            if let Err(err) = self.persist_refresh_token(pending_rt.expose()) {
                guard.pending_refresh_token = Some(pending_rt);
                return Err(err);
            }
            guard.refresh_token = pending_rt;
            let pending_at = guard.pending_access_token.take();
            let pending_exp = guard.pending_expires_at;
            guard.pending_expires_at = 0.0;
            if let Some(at) = pending_at
                && now < pending_exp - TOKEN_REFRESH_SKEW_SECS
            {
                let ret = SecretString::new(at.expose().to_string());
                guard.access_token = Some(at);
                guard.expires_at = pending_exp;
                return Ok(ret);
            }
        }

        if let Some(ref cached) = guard.access_token
            && now < guard.expires_at - TOKEN_REFRESH_SKEW_SECS
        {
            return Ok(SecretString::new(cached.expose().to_string()));
        }

        let mut fields = vec![
            ("client_id".to_string(), self.client_id.clone()),
            (
                "refresh_token".to_string(),
                guard.refresh_token.expose().to_string(),
            ),
            ("grant_type".to_string(), "refresh_token".to_string()),
        ];
        if let Some(ref secret) = self.client_secret {
            fields.push(("client_secret".to_string(), secret.expose().to_string()));
        }

        let decoded = (self.http_post)(
            &self.token_endpoint,
            &fields,
            Duration::from_secs(TOKEN_HTTP_TIMEOUT_SECS),
        )?;

        let access_token = decoded
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::EmailAuth(
                    "OAuth token response did not contain an access token".into(),
                )
            })?
            .to_string();

        let expires_in = match decoded.get("expires_in") {
            None => 3600.0,
            Some(v) if v.is_boolean() => {
                return Err(BrokerError::EmailAuth(
                    "OAuth token response was invalid".into(),
                ));
            }
            Some(v) => v
                .as_f64()
                .filter(|s| *s > 0.0 && s.is_finite())
                .ok_or_else(|| BrokerError::EmailAuth("OAuth token response was invalid".into()))?,
        };

        if let Some(rotated) = decoded
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != guard.refresh_token.expose())
        {
            if let Err(err) = self.persist_refresh_token(rotated) {
                guard.pending_refresh_token = Some(SecretString::new(rotated.to_string()));
                guard.pending_access_token = Some(SecretString::new(access_token));
                guard.pending_expires_at = now + expires_in;
                return Err(err);
            }
            guard.refresh_token = SecretString::new(rotated.to_string());
        }

        guard.access_token = Some(SecretString::new(access_token.clone()));
        guard.expires_at = now + expires_in;
        Ok(SecretString::new(access_token))
    }
}

pub struct GmailEmailAdapter {
    account_id: String,
    username: String,
    oauth_provider: Arc<OAuthTokenProvider>,
    mailbox: String,
    api_root: String,
    label_id: Mutex<Option<String>>,
    http_get: HttpGetFn,
}

enum GmailGetError {
    NotFound,
    OutOfScope,
    Other(BrokerError),
}

impl GmailEmailAdapter {
    pub fn new(
        account_id: String,
        username: String,
        oauth_provider: Arc<OAuthTokenProvider>,
        mailbox: String,
    ) -> Self {
        Self {
            account_id,
            username,
            oauth_provider,
            mailbox,
            api_root: GMAIL_API_ROOT.to_string(),
            label_id: Mutex::new(None),
            http_get: Arc::new(default_http_get),
        }
    }

    pub fn with_transport(
        account_id: String,
        username: String,
        oauth_provider: Arc<OAuthTokenProvider>,
        mailbox: String,
        api_root: String,
        http_get: HttpGetFn,
    ) -> Self {
        Self {
            account_id,
            username,
            oauth_provider,
            mailbox,
            api_root,
            label_id: Mutex::new(None),
            http_get,
        }
    }

    fn request_json(&self, path: &str, params: &[(&str, String)]) -> Result<Value, GmailGetError> {
        let token = self
            .oauth_provider
            .get_access_token()
            .map_err(GmailGetError::Other)?;
        let mut url = format!("{}{path}", self.api_root);
        if !params.is_empty() {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in params {
                serializer.append_pair(k, v);
            }
            url.push('?');
            url.push_str(&serializer.finish());
        }
        let (status, raw) = (self.http_get)(
            &url,
            token.expose(),
            Duration::from_secs(TOKEN_HTTP_TIMEOUT_SECS),
        )
        .map_err(GmailGetError::Other)?;
        if status == 404 {
            return Err(GmailGetError::NotFound);
        }
        if status == 401 || status == 403 {
            return Err(GmailGetError::Other(BrokerError::EmailAuth(
                "Gmail access denied; enable the Gmail API and reconnect with read-only access"
                    .into(),
            )));
        }
        if !(200..300).contains(&status) {
            return Err(GmailGetError::Other(BrokerError::EmailAdapter(
                "Gmail request failed".into(),
            )));
        }
        let parsed: Value = serde_json::from_slice(&raw).map_err(|_| {
            GmailGetError::Other(BrokerError::EmailAdapter(
                "Gmail response could not be read".into(),
            ))
        })?;
        if !parsed.is_object() {
            return Err(GmailGetError::Other(BrokerError::EmailAdapter(
                "Gmail response could not be read".into(),
            )));
        }
        Ok(parsed)
    }

    fn ensure_label(&self) -> Result<String, BrokerError> {
        if let Ok(guard) = self.label_id.lock()
            && let Some(ref existing) = *guard
        {
            return Ok(existing.clone());
        }
        self.check_connection()?;
        let guard = self
            .label_id
            .lock()
            .map_err(|_| BrokerError::EmailAdapter("Gmail label lock poisoned".into()))?;
        guard
            .clone()
            .ok_or_else(|| BrokerError::EmailAdapter("Gmail mailbox label unavailable".into()))
    }

    fn get_inner(&self, message_id: &str) -> Result<EmailMessage, GmailGetError> {
        if !RE_GMAIL_MSG_ID.is_match(message_id) {
            return Err(GmailGetError::Other(BrokerError::EmailAdapter(
                "Invalid Gmail message id".into(),
            )));
        }
        let label = self.ensure_label().map_err(GmailGetError::Other)?;
        let data = self.request_json(
            &format!("messages/{message_id}"),
            &[("format", "raw".into())],
        )?;
        let in_label = data
            .get("labelIds")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(label.as_str())));
        if !in_label {
            return Err(GmailGetError::OutOfScope);
        }
        let raw_b64 = data
            .get("raw")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                GmailGetError::Other(BrokerError::EmailAdapter(
                    "Gmail message could not be decoded".into(),
                ))
            })?;
        let raw_bytes = decode_base64url_strict(raw_b64).map_err(|_| {
            GmailGetError::Other(BrokerError::EmailAdapter(
                "Gmail message could not be decoded".into(),
            ))
        })?;
        let internal_ms: i64 = match data.get("internalDate") {
            Some(Value::String(s)) => s.parse().map_err(|_| {
                GmailGetError::Other(BrokerError::EmailAdapter(
                    "Gmail message could not be decoded".into(),
                ))
            })?,
            Some(Value::Number(n)) => n.as_i64().ok_or_else(|| {
                GmailGetError::Other(BrokerError::EmailAdapter(
                    "Gmail message could not be decoded".into(),
                ))
            })?,
            _ => {
                return Err(GmailGetError::Other(BrokerError::EmailAdapter(
                    "Gmail message could not be decoded".into(),
                )));
            }
        };
        let received = DateTime::from_timestamp_millis(internal_ms)
            .ok_or_else(|| {
                GmailGetError::Other(BrokerError::EmailAdapter(
                    "Gmail message could not be decoded".into(),
                ))
            })?
            .format("%Y-%m-%dT%H:%M:%S%.3f+00:00")
            .to_string();
        let mut msg = parse_rfc822_message(&raw_bytes, message_id, &self.account_id, None);
        msg.received_at = Some(received);
        Ok(msg)
    }

    fn fetch_batch(&self, batch: &[&str]) -> Result<Vec<EmailMessage>, BrokerError> {
        match batch {
            [] => return Ok(Vec::new()),
            [id] => {
                return match self.get_inner(id) {
                    Ok(msg) => Ok(vec![msg]),
                    Err(GmailGetError::NotFound | GmailGetError::OutOfScope) => Ok(Vec::new()),
                    Err(GmailGetError::Other(err)) => Err(err),
                };
            }
            _ => {}
        }
        std::thread::scope(|scope| {
            let jobs: Vec<_> = batch
                .iter()
                .map(|id| scope.spawn(move || self.get_inner(id)))
                .collect();
            let mut result = Vec::new();
            // Join in list order so both results and errors keep their original priority.
            for job in jobs {
                match job.join().unwrap() {
                    Ok(msg) => result.push(msg),
                    Err(GmailGetError::NotFound | GmailGetError::OutOfScope) => continue,
                    Err(GmailGetError::Other(err)) => return Err(err),
                }
            }
            Ok(result)
        })
    }

    fn search_pages(
        &self,
        query: &str,
        limit: usize,
        label: &str,
        mut visit: impl FnMut(&[&str]) -> Result<(), BrokerError>,
    ) -> Result<(), BrokerError> {
        let mut remaining = limit.min(500);
        let mut seen_pages: HashSet<String> = HashSet::new();
        let mut page_token: Option<String> = None;

        while remaining > 0 {
            let mut params = vec![
                ("q", query.to_string()),
                ("labelIds", label.to_string()),
                ("includeSpamTrash", "true".to_string()),
                ("maxResults", remaining.to_string()),
            ];
            if let Some(ref pt) = page_token {
                params.push(("pageToken", pt.clone()));
            }
            let data = self
                .request_json("messages", &params)
                .map_err(|e| match e {
                    GmailGetError::Other(err) => err,
                    _ => BrokerError::EmailAdapter("Gmail message list is invalid".into()),
                })?;
            let messages = match data.get("messages") {
                None => &[][..],
                Some(Value::Array(arr)) => arr.as_slice(),
                _ => {
                    return Err(BrokerError::EmailAdapter(
                        "Gmail message list is invalid".into(),
                    ));
                }
            };
            let slice_len = messages.len().min(remaining);
            let ids = messages[..slice_len]
                .iter()
                .map(|item| {
                    item.get("id").and_then(Value::as_str).ok_or_else(|| {
                        BrokerError::EmailAdapter("Gmail message list is invalid".into())
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            visit(&ids)?;
            remaining -= slice_len;
            let next_page = match data.get("nextPageToken") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => Some(s.clone()),
                _ => {
                    return Err(BrokerError::EmailAdapter(
                        "Gmail pagination response is invalid".into(),
                    ));
                }
            };
            let Some(pt) = next_page else {
                break;
            };
            if messages.is_empty() || !seen_pages.insert(pt.clone()) {
                return Err(BrokerError::EmailAdapter(
                    "Gmail pagination response is invalid".into(),
                ));
            }
            page_token = Some(pt);
        }
        Ok(())
    }
}

impl EmailAdapter for GmailEmailAdapter {
    fn check_connection(&self) -> Result<(), BrokerError> {
        if let Ok(mut guard) = self.label_id.lock() {
            *guard = None;
        }
        let profile = self.request_json("profile", &[]).map_err(|e| match e {
            GmailGetError::Other(err) => err,
            _ => BrokerError::EmailAdapter("Gmail profile unavailable".into()),
        })?;
        let email = profile
            .get("emailAddress")
            .and_then(Value::as_str)
            .unwrap_or("");
        if email.to_lowercase() != self.username.trim().to_lowercase() {
            return Err(BrokerError::EmailAdapter(
                "Google signed in to a different account; select the requested email".into(),
            ));
        }
        let labels_resp = self.request_json("labels", &[]).map_err(|e| match e {
            GmailGetError::Other(err) => err,
            _ => BrokerError::EmailAdapter("Gmail label response is invalid".into()),
        })?;
        let labels = labels_resp
            .get("labels")
            .and_then(Value::as_array)
            .ok_or_else(|| BrokerError::EmailAdapter("Gmail label response is invalid".into()))?;
        for label in labels {
            let Some(obj) = label.as_object() else {
                continue;
            };
            let name = obj.get("name").and_then(Value::as_str);
            let id = obj.get("id").and_then(Value::as_str);
            if (name == Some(self.mailbox.as_str()) || id == Some(self.mailbox.as_str()))
                && let Some(resolved_id) = id.filter(|s| !s.is_empty())
            {
                if let Ok(mut guard) = self.label_id.lock() {
                    *guard = Some(resolved_id.to_string());
                }
                return Ok(());
            }
        }
        Err(BrokerError::EmailAdapter(
            "Gmail mailbox was not found; use its exact Gmail label name".into(),
        ))
    }

    fn get(&self, message_id: &str) -> Result<EmailMessage, BrokerError> {
        self.get_inner(message_id).map_err(|e| match e {
            GmailGetError::NotFound => {
                BrokerError::EmailAdapter("Gmail resource is unavailable".into())
            }
            GmailGetError::OutOfScope => {
                BrokerError::EmailAdapter("Message is outside the configured Gmail mailbox".into())
            }
            GmailGetError::Other(err) => err,
        })
    }

    fn search(&self, query: &str, limit: usize) -> Result<Vec<EmailMessage>, BrokerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let label = self.ensure_label()?;
        let mut result = Vec::new();
        self.search_pages(query, limit, &label, |ids| {
            for batch in ids.chunks(GMAIL_FETCH_CONCURRENCY) {
                result.extend(self.fetch_batch(batch)?);
            }
            Ok(())
        })?;
        Ok(result)
    }

    fn recent_for_otp(
        &self,
        max_age_seconds: i64,
        mail: &mut OtpMail,
    ) -> Result<Vec<OtpEmail>, BrokerError> {
        let now = Utc::now();
        let after_ts = (now.timestamp() - max_age_seconds - 1).max(0);
        let label = self.ensure_label()?;
        let mut all_ids = Vec::new();
        self.search_pages(&format!("after:{after_ts}"), 100, &label, |ids| {
            all_ids.extend(ids.iter().map(|id| (*id).to_owned()));
            Ok(())
        })?;
        let id_refs: Vec<&str> = all_ids.iter().map(String::as_str).collect();
        mail.collect(
            MailboxKey::Gmail(self.account_id.clone(), label),
            &id_refs,
            now,
            max_age_seconds,
            GMAIL_FETCH_CONCURRENCY,
            |batch| self.fetch_batch(batch),
        )
    }

    fn recent(&self, max_age_seconds: i64) -> Result<Vec<EmailMessage>, BrokerError> {
        let now = Utc::now();
        let after_ts = (now.timestamp() - max_age_seconds - 1).max(0);
        let messages = self.search(&format!("after:{after_ts}"), 100)?;
        Ok(recent_messages(messages, now, max_age_seconds))
    }
}

// -- Read-only IMAPS (RFC 3501 over TLS) -------------------------------------

type Imaps = ImapSession<native_tls::TlsStream<TcpStream>>;

pub struct ImapEmailAdapter {
    idle: Mutex<Option<Imaps>>,
    account_id: String,
    host: String,
    username: String,
    password: Option<SecretString>,
    port: u16,
    mailbox: String,
    oauth2_token: Option<SecretString>,
    oauth_provider: Option<Arc<OAuthTokenProvider>>,
}

struct ImapResponseItem {
    line: String,
    literal: Option<Vec<u8>>,
    trailer: String,
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
enum UidValidity {
    Known(u32),
    // Without a server-provided epoch, UIDs are usable only on this connection.
    Connection(u64),
}

struct ImapSession<S: Read + Write> {
    uid_validity: UidValidity,
    reader: BufReader<S>,
    tag_seq: u32,
}

impl<S: Read + Write> ImapSession<S> {
    fn new(stream: S) -> Result<Self, BrokerError> {
        static NEXT_CONNECTION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut session = Self {
            uid_validity: UidValidity::Connection(
                NEXT_CONNECTION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ),
            reader: BufReader::new(stream),
            tag_seq: 0,
        };
        let greeting = session.read_line_lossy()?;
        if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
            return Err(BrokerError::EmailAdapter("IMAP connection failed".into()));
        }
        Ok(session)
    }

    fn next_tag(&mut self) -> String {
        self.tag_seq += 1;
        format!("A{:04}", self.tag_seq)
    }

    fn read_line_lossy(&mut self) -> Result<String, BrokerError> {
        let mut buf = Vec::new();
        let n = (&mut self.reader)
            .take((MAX_IMAP_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|_| BrokerError::EmailAdapter("IMAP read failed".into()))?;
        if n == 0 {
            return Err(BrokerError::EmailAdapter("IMAP connection closed".into()));
        }
        if buf.len() > MAX_IMAP_LINE_BYTES {
            return Err(BrokerError::EmailAdapter("IMAP response line too long".into()));
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn write_all_flush(&mut self, bytes: &[u8]) -> Result<(), BrokerError> {
        self.reader
            .get_mut()
            .write_all(bytes)
            .and_then(|_| self.reader.get_mut().flush())
            .map_err(|_| BrokerError::EmailAdapter("IMAP write failed".into()))
    }

    fn is_untagged_status_line(line: &str) -> bool {
        let mut words = line.split_ascii_whitespace();
        words.next() == Some("*")
            && words.next().is_some_and(|w| {
                w.eq_ignore_ascii_case("OK")
                    || w.eq_ignore_ascii_case("NO")
                    || w.eq_ignore_ascii_case("BAD")
                    || w.eq_ignore_ascii_case("BYE")
                    || w.eq_ignore_ascii_case("PREAUTH")
            })
    }

    fn matches_tagged_status(line: &str, prefix: &str) -> bool {
        line.starts_with(prefix)
            && matches!(line.as_bytes().get(prefix.len()), None | Some(b' '))
    }

    fn parse_literal_len(line: &str) -> Option<usize> {
        let trimmed = line.trim_end();
        if !trimmed.ends_with('}') {
            return None;
        }
        let open = trimmed.rfind('{')?;
        let inside = &trimmed[open + 1..trimmed.len() - 1];
        if inside.is_empty() || !inside.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        inside.parse::<usize>().ok()
    }

    fn observe_uid_validity(&mut self, line: &str) -> Result<(), BrokerError> {
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some("*")
            || !words.next().is_some_and(|w| w.eq_ignore_ascii_case("OK"))
            || !words
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("[UIDVALIDITY"))
        {
            return Ok(());
        }
        let value = words
            .next()
            .and_then(|w| w.strip_suffix(']'))
            .filter(|w| RE_IMAP_UID.is_match(w))
            .and_then(|w| w.parse::<u32>().ok())
            .ok_or_else(|| BrokerError::EmailAdapter("Invalid IMAP UIDVALIDITY".into()))?;
        if let UidValidity::Known(previous) = self.uid_validity
            && previous != value
        {
            // Discard this selection and let with_session reconnect before using any UIDs.
            return Err(BrokerError::EmailAdapter("IMAP UIDVALIDITY changed".into()));
        }
        self.uid_validity = UidValidity::Known(value);
        Ok(())
    }

    fn read_tagged_response(
        &mut self,
        tag: &str,
        mut visit: impl FnMut(ImapResponseItem) -> Result<(), BrokerError>,
    ) -> Result<bool, BrokerError> {
        let ok_prefix = format!("{tag} OK");
        let no_prefix = format!("{tag} NO");
        let bad_prefix = format!("{tag} BAD");

        loop {
            let line = self.read_line_lossy()?;
            self.observe_uid_validity(&line)?;
            if Self::matches_tagged_status(&line, &ok_prefix) {
                return Ok(true);
            }
            if Self::matches_tagged_status(&line, &no_prefix)
                || Self::matches_tagged_status(&line, &bad_prefix)
            {
                return Ok(false);
            }
            // RFC 3501 resp-text on untagged status lines cannot carry literals.
            if !Self::is_untagged_status_line(&line)
                && let Some(lit_len) = Self::parse_literal_len(&line)
            {
                if lit_len > MAX_GMAIL_RESPONSE_BYTES {
                    return Err(BrokerError::EmailAdapter("IMAP message too large".into()));
                }
                let mut lit = vec![0u8; lit_len];
                self.reader
                    .read_exact(&mut lit)
                    .map_err(|_| BrokerError::EmailAdapter("IMAP literal read failed".into()))?;
                let trailer = self.read_line_lossy()?;
                visit(ImapResponseItem {
                    line,
                    literal: Some(lit),
                    trailer,
                })?;
            } else {
                visit(ImapResponseItem {
                    line,
                    literal: None,
                    trailer: String::new(),
                })?;
            }
        }
    }

    fn command(
        &mut self,
        cmd: &str,
        visit: impl FnMut(ImapResponseItem) -> Result<(), BrokerError>,
    ) -> Result<bool, BrokerError> {
        let tag = self.next_tag();
        self.write_all_flush(format!("{tag} {cmd}\r\n").as_bytes())?;
        self.read_tagged_response(&tag, visit)
    }

    fn authenticate_xoauth2(&mut self, username: &str, token: &str) -> Result<(), BrokerError> {
        if username.contains(['\r', '\n', '\0', '\x01'])
            || token.contains(['\r', '\n', '\0', '\x01'])
        {
            return Err(BrokerError::EmailAuth("IMAP authentication failed".into()));
        }
        let auth_raw = Zeroizing::new(format!("user={username}\x01auth=Bearer {token}\x01\x01"));
        let encoded = Zeroizing::new(STANDARD.encode(auth_raw.as_bytes()));
        let tag = self.next_tag();
        let line = Zeroizing::new(format!("{tag} AUTHENTICATE XOAUTH2 {}\r\n", encoded.as_str()));
        self.write_all_flush(line.as_bytes())?;
        let ok_prefix = format!("{tag} OK");
        let no_prefix = format!("{tag} NO");
        let bad_prefix = format!("{tag} BAD");
        let mut continuations = 0usize;
        loop {
            let line = self.read_line_lossy()?;
            if line.starts_with('+') {
                continuations += 1;
                if continuations > MAX_XOAUTH2_CONTINUATIONS {
                    return Err(BrokerError::EmailAuth("IMAP authentication failed".into()));
                }
                // Server sent challenge/error continuation; reply empty line to finish auth.
                self.write_all_flush(b"\r\n")?;
                continue;
            }
            if Self::matches_tagged_status(&line, &ok_prefix) {
                return Ok(());
            }
            if Self::matches_tagged_status(&line, &no_prefix)
                || Self::matches_tagged_status(&line, &bad_prefix)
            {
                return Err(BrokerError::EmailAuth("IMAP authentication failed".into()));
            }
        }
    }

    fn login(&mut self, username: &str, password: &str) -> Result<(), BrokerError> {
        if username.contains(['\r', '\n', '\0']) || password.contains(['\r', '\n', '\0']) {
            return Err(BrokerError::EmailAuth("IMAP authentication failed".into()));
        }
        let tag = self.next_tag();
        let wire = Zeroizing::new(format!(
            "{tag} LOGIN {} {}\r\n",
            imap_quote(username),
            imap_quote(password)
        ));
        self.write_all_flush(wire.as_bytes())
            .map_err(|_| BrokerError::EmailAuth("IMAP authentication failed".into()))?;
        let ok = self
            .read_tagged_response(&tag, |_| Ok(()))
            .map_err(|_| BrokerError::EmailAuth("IMAP authentication failed".into()))?;
        if !ok {
            return Err(BrokerError::EmailAuth("IMAP authentication failed".into()));
        }
        Ok(())
    }

    fn examine(&mut self, mailbox: &str) -> Result<(), BrokerError> {
        if mailbox.contains(['\r', '\n', '\0']) {
            return Err(BrokerError::EmailAdapter("Invalid mailbox name".into()));
        }
        let target = if RE_IMAP_NEEDS_QUOTE.is_match(mailbox) {
            imap_quote(mailbox)
        } else {
            mailbox.to_string()
        };
        let ok = self
            .command(&format!("EXAMINE {target}"), |_| Ok(()))
            .map_err(|_| BrokerError::EmailAdapter("IMAP mailbox selection failed".into()))?;
        if !ok {
            return Err(BrokerError::EmailAdapter(
                "IMAP mailbox selection failed".into(),
            ));
        }
        Ok(())
    }

    fn uid_search_text(&mut self, query: &str) -> Result<Vec<String>, BrokerError> {
        let query_bytes = query.as_bytes();
        let tag = self.next_tag();
        let prefix = if query.is_ascii() {
            format!("{tag} UID SEARCH TEXT {{{}}}\r\n", query_bytes.len())
        } else {
            format!(
                "{tag} UID SEARCH CHARSET UTF-8 TEXT {{{}}}\r\n",
                query_bytes.len()
            )
        };
        self.write_all_flush(prefix.as_bytes())?;
        let cont = self.read_line_lossy()?;
        if !cont.starts_with('+') {
            return Err(BrokerError::EmailAdapter("IMAP search failed".into()));
        }
        self.write_all_flush(query_bytes)?;
        self.write_all_flush(b"\r\n")?;
        self.read_search_response(&tag)
    }

    fn uid_search_since(&mut self, since_date: &str) -> Result<Vec<String>, BrokerError> {
        let tag = self.next_tag();
        self.write_all_flush(format!("{tag} UID SEARCH SINCE {since_date}\r\n").as_bytes())?;
        self.read_search_response(&tag)
    }

    fn read_search_response(&mut self, tag: &str) -> Result<Vec<String>, BrokerError> {
        let mut numeric_uids = Vec::new();
        let ok = self.read_tagged_response(tag, |item| {
            let mut words = item.line.split_ascii_whitespace();
            if words.next() == Some("*")
                && words.next().is_some_and(|w| w.eq_ignore_ascii_case("SEARCH"))
            {
                for uid in words {
                    numeric_uids.push(parse_uid(uid)?);
                }
            }
            Ok(())
        })?;
        if !ok {
            return Err(BrokerError::EmailAdapter("IMAP search failed".into()));
        }
        numeric_uids.sort_unstable();
        numeric_uids.dedup();
        Ok(numeric_uids.into_iter().map(|n| n.to_string()).collect())
    }

    fn recent_uids(&mut self, max_age_seconds: i64) -> Result<Vec<String>, BrokerError> {
        let since =
            (Utc::now() - ChronoDuration::seconds(max_age_seconds) - ChronoDuration::days(1))
                .format("%d-%b-%Y")
                .to_string();
        self.uid_search_since(&since)
    }

    fn recent(
        &mut self,
        account_id: &str,
        max_age_seconds: i64,
    ) -> Result<Vec<EmailMessage>, BrokerError> {
        let uids = self.recent_uids(max_age_seconds)?;
        let now = Utc::now();
        let messages = self.fetch_latest(&uids, 100, account_id)?;
        Ok(recent_messages(messages, now, max_age_seconds))
    }

    fn recent_for_otp(
        &mut self,
        account_id: &str,
        mailbox: &str,
        max_age_seconds: i64,
        mail: &mut OtpMail,
    ) -> Result<Vec<OtpEmail>, BrokerError> {
        let uids = self.recent_uids(max_age_seconds)?;
        let latest: Vec<_> = uids.iter().rev().take(100).map(String::as_str).collect();
        mail.collect(
            MailboxKey::Imap(account_id.into(), mailbox.into(), self.uid_validity),
            &latest,
            Utc::now(),
            max_age_seconds,
            IMAP_FETCH_BATCH,
            |batch| self.uid_fetch(batch, account_id),
        )
    }

    fn fetch_latest(
        &mut self,
        uids: &[String],
        limit: usize,
        account_id: &str,
    ) -> Result<Vec<EmailMessage>, BrokerError> {
        let latest: Vec<_> = uids.iter().rev().take(limit).map(String::as_str).collect();
        let mut messages = Vec::new();
        for batch in latest.chunks(IMAP_FETCH_BATCH) {
            messages.extend(self.uid_fetch(batch, account_id)?);
        }
        Ok(messages)
    }

    fn uid_fetch(
        &mut self,
        uids: &[&str],
        account_id: &str,
    ) -> Result<Vec<EmailMessage>, BrokerError> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let cmd = format!("UID FETCH {} (UID INTERNALDATE RFC822)", uids.join(","));
        // Servers can reorder replies or omit expunged messages. Decode each literal
        // immediately so a batch never buffers multiple full attachments.
        let mut ordered = vec![None; uids.len()];
        let ok = self.command(&cmd, |item| {
            let Some(raw) = item.literal else {
                return Ok(()); // Unsolicited flag updates carry no message.
            };
            let invalid = || BrokerError::EmailAdapter("Invalid IMAP FETCH response".into());
            let (prefix, attrs) = item.line.split_once('(').ok_or_else(invalid)?;
            let mut fields = prefix.split_ascii_whitespace();
            if fields.next() != Some("*")
                || fields.next().and_then(|n| n.parse::<u32>().ok()).is_none()
                || !fields.next().is_some_and(|w| w.eq_ignore_ascii_case("FETCH"))
            {
                return Err(invalid());
            }
            let trailer = item.trailer.trim_end().strip_suffix(')').ok_or_else(invalid)?;
            let meta = format!(" {attrs} {trailer}");
            let mut words = meta.split_ascii_whitespace();
            let mut uid = None;
            while let Some(word) = words.next() {
                if word.eq_ignore_ascii_case("UID") {
                    if uid.is_some() {
                        return Err(invalid());
                    }
                    uid = Some(words.next().ok_or_else(invalid)?);
                }
            }
            let uid = uid.ok_or_else(invalid)?;
            let index = uids.iter().position(|&id| id == uid).ok_or_else(invalid)?;
            if ordered[index].is_some() {
                return Err(invalid());
            }
            if !raw.is_empty() {
                // If the server returned INTERNALDATE (even as NIL/unparseable),
                // never fall back to the sender-controlled Date header.
                let internal_date = RE_IMAP_INTERNALDATE_META
                    .captures(&meta)
                    .map(|c| c.get(1).map_or("", |m| m.as_str()));
                ordered[index] = Some(parse_rfc822_message(
                    &raw,
                    uid,
                    account_id,
                    internal_date,
                ));
            }
            Ok(())
        })?;
        if !ok {
            return Err(BrokerError::EmailAdapter("IMAP fetch failed".into()));
        }
        Ok(ordered.into_iter().flatten().collect())
    }

    fn logout(mut self) {
        let _ = self.command("LOGOUT", |_| Ok(()));
    }
}

fn imap_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn parse_uid(uid: &str) -> Result<u32, BrokerError> {
    if !RE_IMAP_UID.is_match(uid) {
        return Err(BrokerError::EmailAdapter("Invalid IMAP message UID".into()));
    }
    uid.parse::<u32>()
        .map_err(|_| BrokerError::EmailAdapter("Invalid IMAP message UID".into()))
}

fn validate_uid(uid: &str) -> Result<(), BrokerError> {
    parse_uid(uid).map(|_| ())
}

impl ImapEmailAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account_id: String,
        host: String,
        username: String,
        password: Option<SecretString>,
        port: u16,
        mailbox: String,
        oauth2_token: Option<SecretString>,
        oauth_provider: Option<Arc<OAuthTokenProvider>>,
    ) -> Self {
        Self {
            idle: Mutex::new(None),
            account_id,
            host,
            username,
            password,
            port,
            mailbox,
            oauth2_token,
            oauth_provider,
        }
    }

    fn current_oauth2_token(&self) -> Result<Option<SecretString>, BrokerError> {
        if let Some(ref provider) = self.oauth_provider {
            let tok = provider
                .get_access_token()
                .map_err(|_| BrokerError::EmailAuth("IMAP OAuth authentication failed".into()))?;
            if tok.is_empty() {
                return Err(BrokerError::EmailAuth(
                    "IMAP OAuth authentication failed".into(),
                ));
            }
            return Ok(Some(tok));
        }
        Ok(self
            .oauth2_token
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| SecretString::new(s.expose().to_string())))
    }

    fn with_session<T>(
        &self,
        mut read: impl FnMut(&mut Imaps) -> Result<T, BrokerError>,
    ) -> Result<T, BrokerError> {
        let cached = self
            .idle
            .lock()
            .map_err(|_| BrokerError::EmailAdapter("IMAP session lock poisoned".into()))?
            .take();
        let mut session = if let Some(mut session) = cached {
            // Servers can close an idle IMAPS connection. Only retry read-only operations.
            if let Ok(result) = read(&mut session) {
                if let Ok(mut guard) = self.idle.lock() {
                    *guard = Some(session);
                }
                return Ok(result);
            }
            self.connect()?
        } else {
            self.connect()?
        };
        let result = read(&mut session)?;
        if let Ok(mut guard) = self.idle.lock() {
            *guard = Some(session);
        }
        Ok(result)
    }

    fn connect(&self) -> Result<ImapSession<native_tls::TlsStream<TcpStream>>, BrokerError> {
        let oauth_token = self.current_oauth2_token()?;
        if oauth_token.is_none() && self.password.is_none() {
            return Err(BrokerError::EmailAdapter(
                "IMAP adapter needs a Keychain-provided password or OAuth token".into(),
            ));
        }
        let addrs: Vec<_> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|_| BrokerError::EmailAdapter("IMAP connection failed".into()))?
            .collect();
        let timeout = Duration::from_secs(TOKEN_HTTP_TIMEOUT_SECS);
        let mut connected = None;
        for addr in addrs {
            if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                connected = Some(stream);
                break;
            }
        }
        let tcp = connected.ok_or_else(|| BrokerError::EmailAdapter("IMAP connection failed".into()))?;
        let connector = TlsConnector::new()
            .map_err(|_| BrokerError::EmailAdapter("IMAP connection failed".into()))?;
        let tls = connector
            .connect(&self.host, tcp)
            .map_err(|_| BrokerError::EmailAdapter("IMAP connection failed".into()))?;
        let mut session = ImapSession::new(tls)?;

        if let Some(tok) = oauth_token {
            if let Err(err) = session.authenticate_xoauth2(&self.username, tok.expose()) {
                session.logout();
                return Err(err);
            }
        } else if let Some(ref pw) = self.password
            && let Err(err) = session.login(&self.username, pw.expose())
        {
            session.logout();
            return Err(err);
        }

        if let Err(err) = session.examine(&self.mailbox) {
            session.logout();
            return Err(err);
        }
        Ok(session)
    }
}

impl EmailAdapter for ImapEmailAdapter {
    fn check_connection(&self) -> Result<(), BrokerError> {
        let session = self.connect()?;
        session.logout();
        Ok(())
    }

    fn search(&self, query: &str, limit: usize) -> Result<Vec<EmailMessage>, BrokerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.with_session(|session| {
            let uids = session.uid_search_text(query)?;
            session.fetch_latest(&uids, limit, &self.account_id)
        })
    }

    fn recent_for_otp(
        &self,
        max_age_seconds: i64,
        mail: &mut OtpMail,
    ) -> Result<Vec<OtpEmail>, BrokerError> {
        self.with_session(|session| {
            session.recent_for_otp(&self.account_id, &self.mailbox, max_age_seconds, mail)
        })
    }

    fn recent(&self, max_age_seconds: i64) -> Result<Vec<EmailMessage>, BrokerError> {
        self.with_session(|session| session.recent(&self.account_id, max_age_seconds))
    }

    fn get(&self, message_id: &str) -> Result<EmailMessage, BrokerError> {
        validate_uid(message_id)?;
        self.with_session(|session| session.uid_fetch(&[message_id], &self.account_id))?
            .pop()
            .ok_or_else(|| BrokerError::Invalid("message not found".into()))
    }
}

/// Reconstruct a Gmail or IMAP adapter from persisted connection metadata and Keychain secret.
pub fn build_saved_email_adapter(
    source_id: &str,
    config: &Map<String, Value>,
    secret: &[u8],
    keyring: Arc<KeyringProvider>,
) -> Result<Arc<dyn EmailAdapter>, BrokerError> {
    let kind = config
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("imap");
    let host = config
        .get("host")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::EmailAdapter("missing email host".into()))?
        .to_string();
    let username = config
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::EmailAdapter("missing email username".into()))?
        .to_string();
    let port = config
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(993);
    let mailbox = config
        .get("mailbox")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("INBOX")
        .to_string();
    let auth_kind = config.get("auth_kind").and_then(Value::as_str);
    let secret_name = config
        .get("secret_name")
        .and_then(Value::as_str)
        .ok_or_else(|| BrokerError::EmailAdapter("missing email secret_name".into()))?
        .to_string();

    if matches!(auth_kind, Some("google_oauth" | "microsoft_oauth")) {
        let kr = Arc::clone(&keyring);
        let sname = secret_name.clone();
        let on_refresh: RefreshCallback = Arc::new(move |updated: &[u8]| {
            kr.set_secret(&sname, updated)
        });
        let provider = Arc::new(OAuthTokenProvider::from_keychain_secret(
            secret,
            Some(on_refresh),
        )?);
        if kind == "gmail" {
            return Ok(Arc::new(GmailEmailAdapter::new(
                source_id.to_string(),
                username,
                provider,
                mailbox,
            )));
        }
        return Ok(Arc::new(ImapEmailAdapter::new(
            source_id.to_string(),
            host,
            username,
            None,
            port,
            mailbox,
            None,
            Some(provider),
        )));
    }

    let decoded_secret = std::str::from_utf8(secret)
        .map_err(|_| BrokerError::EmailAdapter("invalid email connector secret".into()))?
        .to_string();
    if auth_kind == Some("oauth2") {
        return Ok(Arc::new(ImapEmailAdapter::new(
            source_id.to_string(),
            host,
            username,
            None,
            port,
            mailbox,
            Some(SecretString::new(decoded_secret)),
            None,
        )));
    }
    Ok(Arc::new(ImapEmailAdapter::new(
        source_id.to_string(),
        host,
        username,
        Some(SecretString::new(decoded_secret)),
        port,
        mailbox,
        None,
        None,
    )))
}

#[cfg(test)]
mod batch_tests;
#[cfg(test)]
mod otp_tests;

#[cfg(test)]
mod tests {

    #[test]
    fn https_agent_has_a_tls_backend() {
        // Without a connector ureq fails every https:// request with UnknownScheme once the TCP
        // connection is up, which is how every Gmail/OAuth request was failing as "auth failed".
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || drop(listener.accept()));
        let err = https_agent(Duration::from_secs(2))
            .unwrap()
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .unwrap_err();
        assert_ne!(err.kind(), ureq::ErrorKind::UnknownScheme, "{err}");
    }

    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn oauth_provider_refreshes_caches_and_rotates_refresh_token() {
        let keychain_json = json!({
            "version": 1,
            "provider": "google",
            "client_id": "client-123.apps.googleusercontent.com",
            "client_secret": "sec-abc",
            "refresh_token": "rt-initial"
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let persisted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let persisted_clone = Arc::clone(&persisted);

        let provider = OAuthTokenProvider::from_keychain_secret_with_http(
            keychain_json.to_string().as_bytes(),
            Some(Arc::new(move |bytes: &[u8]| {
                persisted_clone.lock().unwrap().push(bytes.to_vec());
                Ok(())
            })),
            None,
            Some(Arc::new(move |_url, fields, _timeout| {
                calls_clone.fetch_add(1, Ordering::SeqCst);
                assert!(fields.iter().any(|(k, v)| k == "refresh_token" && v == "rt-initial"));
                Ok(json!({
                    "access_token": "ya29.fresh-token",
                    "expires_in": 3600,
                    "refresh_token": "rt-rotated"
                }))
            })),
        )
        .unwrap();

        let tok1 = provider.get_access_token().unwrap();
        let tok2 = provider.get_access_token().unwrap();
        assert_eq!(tok1.expose(), "ya29.fresh-token");
        assert_eq!(tok2.expose(), "ya29.fresh-token");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let saved = persisted.lock().unwrap();
        assert_eq!(saved.len(), 1);
        let saved_json: Value = serde_json::from_slice(&saved[0]).unwrap();
        assert_eq!(saved_json["refresh_token"], "rt-rotated");
        assert!(saved_json.get("access_token").is_none());
    }

    #[test]
    fn gmail_adapter_checks_profile_label_and_decodes_raw_message() {
        let keychain_json = json!({
            "version": 1,
            "provider": "google",
            "client_id": "cid",
            "refresh_token": "rt"
        });
        let provider = Arc::new(
            OAuthTokenProvider::from_keychain_secret_with_http(
                keychain_json.to_string().as_bytes(),
                None,
                None,
                Some(Arc::new(|_, _, _| {
                    Ok(json!({"access_token": "tok-1", "expires_in": 3600}))
                })),
            )
            .unwrap(),
        );

        let raw_email = "From: noreply@example.com\r\nSubject: Login code\r\n\r\nYour code is 654321";
        let raw_b64 = URL_SAFE_NO_PAD.encode(raw_email.as_bytes());
        let now_ms = Utc::now().timestamp_millis().to_string();

        let adapter = GmailEmailAdapter::with_transport(
            "gmail-work".into(),
            "user@example.com".into(),
            provider,
            "INBOX".into(),
            "https://gmail.googleapis.com/gmail/v1/users/me/".into(),
            Arc::new(move |url, bearer, _| {
                assert_eq!(bearer, "tok-1");
                if url.ends_with("/profile") {
                    return Ok((200, json!({"emailAddress": "user@example.com"}).to_string().into_bytes()));
                }
                if url.ends_with("/labels") {
                    return Ok((200, json!({"labels": [{"id": "INBOX", "name": "INBOX"}]}).to_string().into_bytes()));
                }
                if url.contains("/messages?") {
                    return Ok((200, json!({"messages": [{"id": "msg1"}]}).to_string().into_bytes()));
                }
                if url.contains("/messages/msg1") {
                    return Ok((
                        200,
                        json!({
                            "id": "msg1",
                            "labelIds": ["INBOX"],
                            "raw": raw_b64,
                            "internalDate": now_ms
                        })
                        .to_string()
                        .into_bytes(),
                    ));
                }
                Ok((404, Vec::new()))
            }),
        );

        adapter.check_connection().unwrap();
        let found = adapter.search("Login", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].message_id, "msg1");
        assert!(found[0].body.contains("654321"));
    }
}
