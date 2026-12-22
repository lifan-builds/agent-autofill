// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Local service onboarding and default database path resolution matching `local.py`.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use crate::broker::Broker;
use crate::error::BrokerError;
use crate::keychain::{KeyringProvider, acquire_lock_file, home_dir};
use crate::secrets::SecretString;
use crate::storage::Store;

static RE_SERVICE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)*$").unwrap());

pub fn normalize_service_name(value: &str) -> Result<String, BrokerError> {
    let name = value.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 96 || !RE_SERVICE_NAME.is_match(&name) {
        return Err(BrokerError::Invalid(
            "service name must use lowercase letters, digits, dots, dashes, or underscores".into(),
        ));
    }
    Ok(name)
}

pub fn expand_user_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().join(rest)
    } else if raw == "~" {
        home_dir()
    } else {
        PathBuf::from(raw)
    }
}

pub fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

/// Find the installed broker database matching Python `local.default_database_path`.
pub fn default_database_path(explicit: Option<&str>) -> PathBuf {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return absolute_path(&expand_user_path(trimmed));
        }
    }
    let home = home_dir();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidates = [
        home.join(".agent-autofill.sqlite3"),
        home.join("agent-autofill.sqlite3"),
        cwd.join(".agent-autofill.sqlite3"),
        cwd.join("agent-autofill.sqlite3"),
    ];
    for cand in candidates {
        if cand.is_file() {
            return absolute_path(&cand);
        }
    }
    absolute_path(&home.join(".agent-autofill.sqlite3"))
}

pub fn database_key_name(path: &Path) -> String {
    absolute_path(path).to_string_lossy().into_owned()
}

pub fn token_secret_name(path: &Path, service_name: &str) -> String {
    let identity = format!("{}\0{service_name}", database_key_name(path));
    let mut hasher = Sha256::new();
    hasher.update(identity.as_bytes());
    let fp = hex::encode(hasher.finalize());
    format!("local-agent:v1:{}", &fp[..24])
}

pub struct LocalConnection {
    pub service_name: String,
    pub agent_id: String,
    pub token: SecretString,
    pub database_path: PathBuf,
    pub broker: Broker,
    pub keyring: Arc<KeyringProvider>,
}

/// Pair a local service with the installed broker, matching Python `local.connect_service`.
pub fn connect_service(
    service_name: &str,
    database_path: Option<&str>,
    keyring: Option<Arc<KeyringProvider>>,
) -> Result<LocalConnection, BrokerError> {
    let service = normalize_service_name(service_name)?;
    let path = default_database_path(database_path);
    let provider = keyring.unwrap_or_else(|| Arc::new(KeyringProvider::system()));
    let key_name = database_key_name(&path);
    let store = Store::open_with_provider(&path, &provider, &key_name)?;
    let broker = Broker::new(store)?;

    pair_service(service, path, provider, broker)
}

pub(crate) fn pair_service(
    service: String,
    path: PathBuf,
    provider: Arc<KeyringProvider>,
    broker: Broker,
) -> Result<LocalConnection, BrokerError> {
    let agent_id = format!("service:{service}");
    let secret_name = token_secret_name(&path, &service);
    let lock_suffix = secret_name.rsplit(':').next().unwrap_or("service");
    let lock_filename = format!("service-{lock_suffix}.lock");

    let _lock = acquire_lock_file(&lock_filename)?;
    let raw = provider.get_secret(&secret_name)?;
    let token = match raw {
        Some(bytes) => {
            let s = String::from_utf8(bytes.expose().to_vec())
                .map_err(|_| BrokerError::Storage("local service pairing is invalid".into()))?;
            SecretString::new(s)
        }
        None => SecretString::new(String::new()),
    };

    let identity = broker.store().get("agent", &agent_id)?;
    if !token.is_empty() && broker.authenticate_agent(&agent_id, Some(token.expose()))? {
        broker.enable_trusted_local(&agent_id)?;
        return Ok(LocalConnection {
            service_name: service,
            agent_id,
            token,
            database_path: path,
            broker,
            keyring: provider,
        });
    }
    if let Some(ident) = identity {
        if ident.get("revoked").and_then(|v| v.as_bool()) == Some(true) {
            return Err(BrokerError::Storage(
                "local service identity is revoked".into(),
            ));
        }
        if !token.is_empty() {
            return Err(BrokerError::Storage(
                "local service pairing is invalid".into(),
            ));
        }
        return Err(BrokerError::Storage(
            "local service pairing is missing from the OS credential store".into(),
        ));
    }
    if !token.is_empty() {
        return Err(BrokerError::Storage(
            "local service pairing is invalid".into(),
        ));
    }

    let fresh_token = broker.create_agent(&agent_id)?;
    broker.enable_trusted_local(&agent_id)?;
    if let Err(err) = provider.set_secret(&secret_name, fresh_token.expose().as_bytes()) {
        let _ = broker.store().delete("agent", &agent_id);
        return Err(err);
    }

    Ok(LocalConnection {
        service_name: service,
        agent_id,
        token: fresh_token,
        database_path: path,
        broker,
        keyring: provider,
    })
}
