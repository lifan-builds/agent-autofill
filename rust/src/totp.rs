// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
//! RFC 6238 with live rollover separate from deterministic vector evaluation.

use crate::broker::Broker;
use crate::error::BrokerError;
use crate::handles::Delivery;
use crate::scope::{
    credential_scope_allowed, normal_identifier, normal_text, normalize_origin, now_iso,
};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

fn invalid() -> BrokerError {
    BrokerError::Invalid("invalid TOTP configuration".into())
}

struct Config {
    key: Zeroizing<Vec<u8>>,
    algorithm: String,
    period: u64,
    digits: u32,
}

fn decode(raw: &str) -> Result<Zeroizing<Vec<u8>>, BrokerError> {
    let mut key = Zeroizing::new(Vec::with_capacity(raw.len() * 5 / 8));
    let (mut bits, mut count) = (0u16, 0);
    let input = raw.trim_end_matches('=');
    if !matches!(input.len() % 8, 0 | 2 | 4 | 5 | 7) || raw.len() > input.len().next_multiple_of(8)
    {
        return Err(invalid());
    }
    for c in input.bytes().map(|c| c.to_ascii_uppercase()) {
        let n = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(invalid()),
        };
        bits = bits << 5 | n as u16;
        count += 5;
        if count >= 8 {
            count -= 8;
            key.push((bits >> count) as u8);
        }
    }
    if key.is_empty() || bits & ((1 << count) - 1) != 0 {
        return Err(invalid());
    }
    Ok(key)
}

impl Config {
    fn parse(uri: &str) -> Result<Self, BrokerError> {
        let url = Url::parse(uri).map_err(|_| invalid())?;
        if url.scheme() != "otpauth"
            || url.host_str() != Some("totp")
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.path().trim_matches('/').is_empty()
        {
            return Err(invalid());
        }
        let mut seen = std::collections::HashSet::new();
        let (mut key, mut algorithm, mut period, mut digits) = (None, String::from("SHA1"), 30, 6);
        for (name, raw) in url.query_pairs() {
            if !seen.insert(name.clone()) {
                return Err(invalid());
            }
            match name.as_ref() {
                "secret" => key = Some(decode(&raw)?),
                "algorithm" => algorithm = raw.to_ascii_uppercase(),
                "period" => period = raw.parse().map_err(|_| invalid())?,
                "digits" => digits = raw.parse().map_err(|_| invalid())?,
                _ => {}
            }
        }
        if !matches!(algorithm.as_str(), "SHA1" | "SHA256" | "SHA512")
            || !matches!(period, 30 | 60)
            || !(6..=8).contains(&digits)
        {
            return Err(invalid());
        }
        Ok(Self {
            key: key.ok_or_else(invalid)?,
            algorithm,
            period,
            digits,
        })
    }

    fn code(&self, timestamp: u64) -> Result<String, BrokerError> {
        let counter = (timestamp / self.period).to_be_bytes();
        macro_rules! sign {
            ($hash:ty) => {{
                let mut mac = Hmac::<$hash>::new_from_slice(&self.key).map_err(|_| invalid())?;
                mac.update(&counter);
                let mut digest = mac.finalize().into_bytes();
                let offset = (digest[digest.len() - 1] & 15) as usize;
                let number = u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap());
                digest.as_mut_slice().zeroize();
                number & 0x7fffffff
            }};
        }
        let number = match self.algorithm.as_str() {
            "SHA1" => sign!(sha1::Sha1),
            "SHA256" => sign!(sha2::Sha256),
            "SHA512" => sign!(sha2::Sha512),
            _ => return Err(invalid()),
        };
        Ok(format!(
            "{:0width$}",
            number % 10u32.pow(self.digits),
            width = self.digits as usize
        ))
    }

    fn live(
        &self,
        clock: impl Fn() -> Duration,
        sleep: impl FnOnce(Duration),
    ) -> Result<String, BrokerError> {
        let mut now = clock();
        let remaining = Duration::from_secs((now.as_secs() / self.period + 1) * self.period) - now;
        if remaining <= Duration::from_secs(3) {
            sleep(remaining);
            now = clock();
        }
        self.code(now.as_secs())
    }
}

pub fn generate_totp(uri: &str, timestamp: u64) -> Result<String, BrokerError> {
    Config::parse(uri)?.code(timestamp)
}

pub(crate) fn validate(uri: &str) -> Result<(), BrokerError> {
    Config::parse(uri).map(drop)
}

impl Broker {
    pub fn request_totp_code(
        &self,
        agent: &str,
        params: &Map<String, Value>,
    ) -> Result<Value, BrokerError> {
        let delivery = Delivery::parse(params)?;
        let target = normalize_origin(params.get("target_origin"), "target_origin")?;
        let purpose = normal_text(params.get("purpose"), "purpose", true, true)?;
        let id = normal_identifier(params.get("credential_id"), "credential_id")?;
        self.authorized(agent, "credential.read", &id, Some(&target), Some(&purpose))?;
        let mut raw = self.store.get("credential", &id)?.ok_or_else(invalid)?;
        let Some(Value::String(secret)) = raw.get_mut("totp_uri").map(Value::take) else {
            return Err(BrokerError::CredentialUse("TOTP is not configured".into()));
        };
        let uri = Zeroizing::new(secret);
        let item = self.credential_defaults(&id, &raw)?;
        credential_scope_allowed(&item, &target, &purpose, self.is_trusted_local(agent)?)?;
        let code = Config::parse(&uri)?.live(
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
            },
            std::thread::sleep,
        )?;
        self.store.audit(
            agent,
            "credential.totp",
            &id,
            &now_iso(),
            &json!({"target_origin":target}),
        )?;
        delivery.finish(self, json!({"code":code,"provenance":{"source":"totp"}}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digits_and_period() {
        let secret = "GEZDGNBVGY3TQOJQ".repeat(2);
        for digits in 6..=8 {
            let uri = format!("otpauth://totp/Test?secret={secret}&digits={digits}&period=60");
            assert!(generate_totp(&uri, 119).unwrap() == "94287082"[8 - digits..]);
            assert!(validate(&format!("{uri}&secret=dup")).is_err());
        }
    }

    #[test]
    fn vectors_and_rollover() {
        let seed = "GEZDGNBVGY3TQOJQ";
        for (alg, secret, expected) in [
            ("SHA1", seed.repeat(2), "94287082"),
            ("SHA256", format!("{}GEZA", seed.repeat(3)), "46119246"),
            ("SHA512", format!("{}GEZDGNA", seed.repeat(6)), "90693936"),
        ] {
            let uri = format!("otpauth://totp/Test?secret={secret}&algorithm={alg}&digits=8");
            assert!(generate_totp(&uri, 59).unwrap() == expected);
            let now = std::cell::Cell::new(Duration::from_secs(57));
            let config = Config::parse(&uri).unwrap();
            let code = config
                .live(|| now.get(), |d| now.set(now.get() + d))
                .unwrap();
            assert_eq!(now.get().as_secs(), 60);
            assert!(code == config.code(60).unwrap());
        }
    }
}
