// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! One verification write for a previously consumed saved login. No proof or
//! verification key is accepted over MCP, the extension bridge or mail.

use crate::broker::Broker;
use crate::error::BrokerError;
use crate::fernet::FernetCipher;
use crate::fill_server::RE_EXTENSION_ORIGIN;
use crate::scope::{parse_iso_datetime, value_string_vec};
use crate::secrets::{SecretOtp, ct_eq_str};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, TryLockError};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::Mutex;
use zeroize::Zeroizing;

const HANDLES: &str = "credential-handle";
const WINDOW_MS: i64 = 30_000;
const WRITE_WINDOW_MS: i64 = 2_000;

#[derive(Default)]
pub(crate) struct Session {
    // Process-local, never recovered by searching for the agent's latest row.
    current: Mutex<Option<Attempt>>,
    // No existing connector supplies either authenticated assertion. Only an
    // in-process integration can provide them. See the isolated fixture.
    issuers: Option<Issuers>,
    authorization: Option<String>,
    challenge: Option<String>,
}

// The paired bridge may be a different process. An encrypted row can survive
// its issuer, an exclusive file lock cannot. The empty file carries no proof.
struct Attempt {
    key: String,
    path: PathBuf,
    lock: File,
}

impl Attempt {
    fn path(broker: &Broker, key: &str) -> Option<PathBuf> {
        let id = hex::encode(Sha256::digest(key));
        Some(
            broker
                .store
                .db_path()?
                .with_file_name(format!(".sign-in-{id}.lock")),
        )
    }

    fn start(broker: &Broker, key: String) -> Option<Self> {
        let path = Self::path(broker, &key)?;
        let file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .ok()?;
        let attempt = Self {
            key,
            path,
            lock: file,
        };
        attempt.lock.try_lock().ok()?;
        Some(attempt)
    }

    fn live(broker: &Broker, key: &str) -> Option<()> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Self::path(broker, key)?)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } || meta.mode() & 0o077 != 0 {
            return None;
        }
        // Concurrent probes must never see another probe as the issuer.
        matches!(file.try_lock_shared(), Err(TryLockError::WouldBlock)).then_some(())
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct Issuers {
    origin: String,
    authorization_key: FernetCipher,
    provider_key: FernetCipher,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Login {
    transaction: String,
    agent: String,
    identity: String,
    credential: String,
    revision: String,
    account: String,
    purpose: String,
    origin: String,
    extension: String,
    pairing: String,
    tab: u32,
    login_document: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Destination {
    tab: u32,
    origin: String,
    document: String,
    challenge: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    login: Login,
    issued: i64,
    expires: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    login: Login,
    destination: Destination,
    kind: String,
    issued: i64,
    expires: i64,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRequest {
    message: String,
    mac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    transaction: String,
    nonce: String,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Claim {
        destination: Destination,
    },
    Cancel {
        reason: Decline,
    },
    Ack {
        receipt: String,
        destination: Destination,
        result: Outcome,
    },
}

#[derive(Deserialize, Serialize, Copy, Clone)]
#[serde(rename_all = "snake_case")]
enum Decline {
    Refused,
    OwnerActionRequired,
}

#[derive(Deserialize, Serialize, Copy, Clone)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Filled,
    Refused,
    OwnerActionRequired,
    Expired,
    Unavailable,
    Indeterminate,
}

use Outcome::*;

fn fingerprint(value: &Value) -> String {
    hex::encode(Sha256::digest(value.to_string()))
}

fn deadline(value: &Value) -> Option<i64> {
    Some(parse_iso_datetime(value["expires_at"].as_str()?)?.timestamp_millis())
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Session {
    fn authorization(&self, login: &Login, started: i64) -> Result<i64, Outcome> {
        let trusted = self.issuers.as_ref().ok_or(Unavailable)?;
        if trusted.origin != login.origin {
            return Err(Refused);
        }
        let approval: Authorization = serde_json::from_slice(
            &trusted
                .authorization_key
                .decrypt(self.authorization.as_deref().ok_or(Unavailable)?)
                .map_err(|_| Refused)?,
        )
        .map_err(|_| Refused)?;
        if approval.login != *login
            || approval.issued > started
            || approval.issued < started - WINDOW_MS
            || approval.expires <= approval.issued
            || approval.expires > approval.issued + WINDOW_MS
        {
            return Err(Refused);
        }
        if approval.expires <= started {
            return Err(Expired);
        }
        Ok(approval.expires)
    }

    fn verify(
        &self,
        login: &Login,
        destination: &Destination,
        started: i64,
        now: i64,
    ) -> Result<(SecretOtp, i64), Outcome> {
        let approved_until = self.authorization(login, started)?;
        let provider = &self.issuers.as_ref().ok_or(Unavailable)?.provider_key;
        let proof: Challenge = serde_json::from_slice(
            &provider
                .decrypt(self.challenge.as_deref().ok_or(Unavailable)?)
                .map_err(|_| Refused)?,
        )
        .map_err(|_| Refused)?;
        let code = SecretOtp::new(proof.code);
        if proof.login != *login
            || proof.destination != *destination
            || destination.tab != login.tab
            || destination.origin != login.origin
            || !valid_id(&destination.document)
            || !valid_id(&destination.challenge)
            || proof.issued < started
            || proof.issued > now
            || proof.expires <= proof.issued
            || proof.expires > proof.issued + WINDOW_MS
        {
            return Err(Refused);
        }
        let until = approved_until.min(proof.expires);
        if until <= now {
            return Err(Expired);
        }
        if proof.kind != "saved_login_code" {
            return Err(OwnerActionRequired);
        }
        if code.expose().len() != 6 || !code.expose().bytes().all(|c| c.is_ascii_digit()) {
            return Err(Refused);
        }
        Ok((code, until))
    }
}

impl Login {
    fn current(
        broker: &Broker,
        row: &Value,
        transaction: &str,
        extension: &str,
        tab: u32,
        document: &str,
    ) -> Option<Self> {
        Attempt::live(broker, transaction)?;
        let agent = row["agent_id"].as_str()?;
        let credential = row["credential_id"].as_str()?;
        let origin = row["target_origin"].as_str()?;
        let identity = broker.store.get("agent", agent).ok()??;
        let pairing = broker.store.get("browser-pairing", extension).ok()??;
        let saved = broker.store.get("credential", credential).ok()??;
        let item = broker.credential_defaults(credential, &saved).ok()?;
        let account = item["username"].as_str()?;
        let purposes = value_string_vec(item.get("allowed_purposes"));
        let origins = value_string_vec(item.get("allowed_origins"));
        if row["consumed"] != true
            || !row["credential_handle"].is_null()
            || row["purpose"] != "login"
            || !row["fill_mode"].is_null()
            || !broker.is_trusted_local(agent).ok()?
            || pairing["agent_id"] != agent
            || deadline(&pairing)? <= Utc::now().timestamp_millis()
            || !origin.starts_with("https://")
            || url::Url::parse(origin).ok()?.origin().ascii_serialization() != origin
            || item["origin"] != origin
            || item["credential_id"] != credential
            || account.trim().is_empty()
            || item["password"].as_str()?.is_empty()
            || (!origins.is_empty() && !origins.iter().any(|o| o == origin))
            || (!purposes.is_empty() && !purposes.iter().any(|p| p == "login"))
            || tab == 0
            || !valid_id(document)
        {
            return None;
        }
        broker
            .authorized(agent, "credential.use", credential, Some(origin), Some("login"))
            .ok()?;
        Some(Self {
            transaction: transaction.into(),
            agent: agent.into(),
            identity: fingerprint(&identity),
            credential: credential.into(),
            revision: fingerprint(&saved),
            account: account.into(),
            purpose: "login".into(),
            origin: origin.into(),
            extension: extension.into(),
            pairing: fingerprint(&pairing),
            tab,
            login_document: document.into(),
        })
    }
}

impl Session {
    pub(crate) fn replace(&self, broker: &Broker, next: Option<String>) -> Result<(), BrokerError> {
        let mut current = self.current.lock().unwrap();
        if let Some(previous) = current.take() {
            let key = previous.key.clone();
            drop(previous);
            broker.store.update_if(
                HANDLES,
                &key,
                |row| row["verification"]["state"].is_null() || row["verification"]["state"] == "released",
                |mut row| {
                    row["verification"] = json!({"state":"cancelled"});
                    row
                },
            )?;
        }
        *current = next.and_then(|key| Attempt::start(broker, key));
        Ok(())
    }

    pub(crate) fn bind_login(
        &self,
        broker: &Broker,
        transaction: &str,
        extension: &str,
        request: &Map<String, Value>,
        page: &Value,
    ) -> bool {
        if self.issuers.is_none() {
            return false;
        }
        let Some(tab) = page["tab"].as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return false;
        };
        let Some(doc) = page["document"].as_str() else {
            return false;
        };
        let mut bound = false;
        let updated = broker.store.update_if(
            HANDLES,
            transaction,
            |row| row["verification"].is_null(),
            |mut row| {
                let Some(login) = Login::current(broker, &row, transaction, extension, tab, doc) else {
                    return row;
                };
                let Some(token) = request["pairing_token"].as_str() else {
                    return row;
                };
                let Some(pair) = broker.store.get("browser-pairing", extension).ok().flatten() else {
                    return row;
                };
                if request["target_origin"] != login.origin
                    || !ct_eq_str(
                        pair["verifier"].as_str().unwrap_or(""),
                        &hex::encode(Sha256::digest(token)),
                    )
                {
                    return row;
                }
                let started = Utc::now().timestamp_millis();
                let mut v = json!({
                    "binding": fingerprint(&json!(login)), "tab": tab, "document": doc,
                    "extension": extension, "started": started
                });
                match self.authorization(&login, started) {
                    Ok(expires) => {
                        bound = true;
                        v["until"] = json!(expires);
                        v["channel"] = json!(hex::encode(channel_key(token, transaction)));
                    }
                    Err(outcome) => {
                        v["state"] = json!("done");
                        v["result"] = json!(outcome);
                    }
                }
                row["verification"] = v;
                row
            },
        );
        matches!(updated, Ok(true)) && bound
    }

    pub(crate) fn observe(&self, broker: &Broker, agent: &str, token: &str) -> Outcome {
        if !broker.authenticate_agent(agent, Some(token)).unwrap_or(false)
            || !broker.is_trusted_local(agent).unwrap_or(false)
        {
            return Refused;
        }
        let Some(attempt) = self.current.lock().unwrap().take() else {
            return Unavailable;
        };
        let key = &attempt.key;
        let mut result = Unavailable;
        let read = broker.store.update_if(
            HANDLES,
            key,
            |row| row["agent_id"] == agent,
            |mut row| {
                let v = &row["verification"];
                let now = Utc::now().timestamp_millis();
                result = match v["state"].as_str() {
                    Some("released") => Indeterminate,
                    Some("cancelled") => Refused,
                    Some("done") => match serde_json::from_value(v["result"].clone()).unwrap_or(Refused) {
                        Filled
                            if v["until"].as_i64().is_none_or(|t| now >= t)
                                || v["started"].as_i64().is_none_or(|t| t > now) =>
                        {
                            Expired
                        }
                        Filled
                            if current_login(broker, &row, key, v["extension"].as_str().unwrap_or(""))
                                .is_none() =>
                        {
                            Refused
                        }
                        status => status,
                    },
                    _ if v["until"].as_i64().is_some_and(|t| now >= t) => Expired,
                    _ => Unavailable,
                };
                row["verification"] = json!({"state":"observed"});
                row
            },
        );
        if matches!(read, Ok(true)) {
            result
        } else {
            Indeterminate
        }
    }
}

fn current_login(broker: &Broker, row: &Value, key: &str, extension: &str) -> Option<Login> {
    let v = &row["verification"];
    let login = Login::current(
        broker,
        row,
        key,
        extension,
        v["tab"].as_u64()?.try_into().ok()?,
        v["document"].as_str()?,
    )?;
    (v["binding"] == fingerprint(&json!(login))).then_some(login)
}

// update_if holds BEGIN IMMEDIATE over validation, revocation checks and the
// transition. No code is sent until the durable release marker has committed.
fn transition(broker: &Broker, extension: &str, pair: &Value, req: Request) -> Option<Value> {
    let mut response = None;
    let key = req.transaction;
    let acknowledging = matches!(req.operation, Operation::Ack { .. });
    let cancelling = matches!(req.operation, Operation::Cancel { .. });
    let updated = broker.store.update_if(
        HANDLES,
        &key,
        |row| {
            let v = &row["verification"];
            v["extension"] == extension
                && broker
                    .store
                    .get("browser-pairing", extension)
                    .ok()
                    .flatten()
                    .as_ref()
                    == Some(pair)
                && ((v["state"].is_null() && !acknowledging)
                    || (v["state"] == "released" && (acknowledging || cancelling)))
        },
        |mut row| {
            let now = Utc::now().timestamp_millis();
            let v = &row["verification"];
            let Some(started) = v["started"].as_i64() else {
                return row;
            };
            let Some(login) = current_login(broker, &row, &key, extension) else {
                if v["state"].is_null() {
                    row["verification"] = json!({"state":"cancelled"});
                }
                return row;
            };
            let until = deadline(&row)
                .unwrap_or(0)
                .min(deadline(pair).unwrap_or(0))
                .min(v["until"].as_i64().unwrap_or(0))
                .min(started + WINDOW_MS);
            let v = &mut row["verification"];
            let status = match req.operation {
                Operation::Ack {
                    receipt,
                    destination,
                    result,
                } => {
                    if now < started
                        || now >= until
                        || !ct_eq_str(
                            v["receipt"].as_str().unwrap_or(""),
                            &fingerprint(&json!([receipt, destination])),
                        )
                        || !matches!(
                            result,
                            Filled | Refused | OwnerActionRequired | Expired | Indeterminate
                        )
                    {
                        return row;
                    }
                    result
                }
                // Once released, cancellation cannot prove that no write occurred.
                Operation::Cancel { .. } if v["state"] == "released" => Indeterminate,
                _ if now < started || now >= until => Expired,
                Operation::Cancel { reason } => match reason {
                    Decline::Refused => Refused,
                    Decline::OwnerActionRequired => OwnerActionRequired,
                },
                Operation::Claim { destination } => {
                    match broker.sign_in.verify(&login, &destination, started, now) {
                        Err(status) => status,
                        Ok((code, expires)) => {
                            if Attempt::live(broker, &key).is_none() {
                                return row;
                            }
                            let receipt = hex::encode(rand::random::<[u8; 32]>());
                            let expires = expires.min(until);
                            v["state"] = json!("released");
                            v["receipt"] = json!(fingerprint(&json!([receipt, destination])));
                            v["until"] = json!(expires);
                            response = Some(json!({
                                "code":code.expose(), "receipt":receipt,
                                "expires":expires.min(now + WRITE_WINDOW_MS)
                            }));
                            return row;
                        }
                    }
                }
            };
            v["state"] = json!("done");
            v["result"] = json!(status);
            v.as_object_mut().unwrap().remove("channel");
            response = Some(json!({"status":status}));
            row
        },
    );
    if matches!(updated, Ok(true)) {
        response
    } else {
        None
    }
}

pub(crate) fn paired_request(broker: &Broker, payload: &[u8], origin: Option<&str>) -> (u16, Value) {
    match authenticated(broker, payload, origin) {
        Some(reply) => (200, json!({"envelope":reply})),
        None => (403, json!({"status":"refused"})),
    }
}

// Derive a separate channel at successful paired consumption. Possession of
// a pairing verifier alone cannot sign a request or decrypt a code.
fn channel_key(token: &str, transaction: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).unwrap();
    mac.update(b"sign-in-channel/v1:");
    mac.update(transaction.as_bytes());
    mac.finalize().into_bytes().into()
}

fn authenticated(broker: &Broker, payload: &[u8], origin: Option<&str>) -> Option<String> {
    let extension = origin
        .filter(|s| RE_EXTENSION_ORIGIN.is_match(s))?
        .strip_prefix("chrome-extension://")?;
    let pair = broker.store.get("browser-pairing", extension).ok()??;
    let signed: SignedRequest = serde_json::from_slice(payload).ok()?;
    let req: Request = serde_json::from_str(&signed.message).ok()?;
    if req.nonce.len() != 64
        || req.transaction.len() != 64
        || !valid_id(&req.nonce)
        || !valid_id(&req.transaction)
    {
        return None;
    }
    let row = broker.store.get(HANDLES, &req.transaction).ok()??;
    let key = Zeroizing::new(hex::decode(row["verification"]["channel"].as_str()?).ok()?);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).ok()?;
    mac.update(b"sign-in-request/v1:");
    mac.update(signed.message.as_bytes());
    mac.verify_slice(&hex::decode(signed.mac).ok()?).ok()?;
    let response = transition(broker, extension, &pair, req)?;
    let mut derive = Hmac::<Sha256>::new_from_slice(&key).ok()?;
    derive.update(b"sign-in-reply/v1:");
    derive.update(signed.message.as_bytes());
    let cipher = FernetCipher::from_raw_key(&derive.finalize().into_bytes());
    cipher
        .encrypt(&Zeroizing::new(serde_json::to_vec(&response).ok()?))
        .ok()
}

#[cfg(test)]
mod tests;
