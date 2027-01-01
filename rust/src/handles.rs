// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
//! Same-user broker capabilities, never persisted or placed in the extension queue.

use crate::error::BrokerError;
use crate::scope::{normal_text, normalize_origin};
use rand::{RngCore, rngs::OsRng};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

struct Pending {
    origin: String,
    expires: Instant,
    body: Zeroizing<Vec<u8>>,
}
static QUEUE: LazyLock<Mutex<HashMap<String, Pending>>> = LazyLock::new(Default::default);

pub(crate) enum Delivery {
    Direct,
    Fmu(String),
}

impl Delivery {
    pub(crate) fn parse(params: &Map<String, Value>) -> Result<Self, BrokerError> {
        match params.get("delivery") {
            None => Ok(Self::Direct),
            Some(Value::String(mode)) if mode == "direct" => Ok(Self::Direct),
            Some(Value::String(mode)) if mode == "fmu" => {
                normal_text(params.get("purpose"), "purpose", true, true)?;
                let origin = normalize_origin(params.get("target_origin"), "target_origin")?;
                if !origin.starts_with("https://") && !origin.starts_with("http://") {
                    return Err(BrokerError::Invalid("fmu requires a web origin".into()));
                }
                Ok(Self::Fmu(origin))
            }
            _ => Err(BrokerError::Invalid(
                "delivery must be direct or fmu".into(),
            )),
        }
    }

    pub(crate) fn finish(
        &self,
        broker: &crate::broker::Broker,
        payload: Value,
    ) -> Result<Value, BrokerError> {
        self.finish_with_claim(broker, payload, || Ok(()))
    }

    pub(crate) fn finish_with_claim(
        &self,
        broker: &crate::broker::Broker,
        mut payload: Value,
        claim: impl FnOnce() -> Result<(), BrokerError>,
    ) -> Result<Value, BrokerError> {
        let Self::Fmu(origin) = self else {
            claim()?;
            return Ok(payload);
        };
        let fields = payload
            .as_object_mut()
            .ok_or_else(|| BrokerError::Invalid("missing fields".into()))?;
        let sms = fields
            .remove("provenance")
            .is_some_and(|v| v["source"] == "messages");
        if broker.forward_handles {
            let result = (|| {
                let peer = crate::daemon::ensure()
                    .map_err(|_| BrokerError::Storage("local broker unavailable".into()))?;
                claim()?;
                crate::daemon::forward(peer, origin, fields).map_err(|_| {
                    if sms {
                        BrokerError::auth_code(
                            "otp_delivery_uncertain",
                            "The local broker did not confirm delivery. This code remains consumed",
                            "Check the current verification state before requesting another code",
                        )
                    } else {
                        BrokerError::Storage("local broker unavailable".into())
                    }
                })
            })();
            wipe(fields);
            return result;
        }
        if let Err(error) = claim() {
            wipe(fields);
            return Err(error);
        }
        issue(origin, fields)
    }
}

pub(crate) fn issue(origin: &str, fields: &mut Map<String, Value>) -> Result<Value, BrokerError> {
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    let handle = format!("afh_v1_{}", hex::encode(random));
    let body = Zeroizing::new(
        serde_json::to_vec(&fields).map_err(|_| BrokerError::Invalid("invalid fields".into()))?,
    );
    wipe(fields);
    let mut queue = QUEUE.lock().unwrap();
    let now = Instant::now();
    queue.retain(|_, item| item.expires > now);
    queue.insert(
        handle.clone(),
        Pending {
            origin: origin.to_owned(),
            expires: now + Duration::from_secs(60),
            body,
        },
    );
    Ok(json!({"handle":handle,"fields":fields.keys().collect::<Vec<_>>(),"expires_in":60}))
}

fn wipe(fields: &mut Map<String, Value>) {
    for value in fields.values_mut() {
        if let Value::String(s) = value {
            s.zeroize()
        }
    }
}

pub(crate) fn expire() {
    let now = Instant::now();
    QUEUE.lock().unwrap().retain(|_, item| item.expires > now);
}

pub fn redeem(
    handle: &str,
    target: &str,
    document: &str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut queue = QUEUE.lock().unwrap();
    let pending = queue.get(handle).ok_or("handle_consumed")?;
    if pending.origin != target || pending.origin != document {
        return Err("origin_mismatch");
    }
    let pending = queue.remove(handle).unwrap();
    if pending.expires <= Instant::now() {
        return Err("handle_expired");
    }
    Ok(pending.body)
}
