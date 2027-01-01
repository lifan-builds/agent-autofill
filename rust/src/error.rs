// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("{0}")]
    Invalid(String),

    #[error("{message}")]
    Validation {
        reason: &'static str,
        field: Option<String>,
        message: String,
    },

    #[error("{0}")]
    Authorization(String),

    #[error("{0}")]
    CredentialUse(String),

    #[error("{0}")]
    Storage(String),

    #[error("{message}")]
    AuthCode {
        reason: String,
        message: String,
        next_action: String,
        retryable: bool,
    },

    #[error("{message}")]
    MessagesUnavailable {
        reason: String,
        message: String,
        next_action: String,
    },

    #[error("{0}")]
    EmailAuth(String),

    #[error("{0}")]
    EmailAdapter(String),

    #[error("{0}")]
    CredentialStore(#[from] CredentialStoreError),
}

impl BrokerError {
    pub fn error_type(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "BrokerError",
            Self::Validation { .. } => "ValidationError",
            Self::Authorization(_) => "AuthorizationError",
            Self::CredentialUse(_) => "CredentialUseError",
            Self::Storage(_) => "ValueError",
            Self::AuthCode { .. } => "AuthCodeError",
            Self::MessagesUnavailable { .. } => "MessagesUnavailable",
            Self::EmailAuth(_) => "IMAPAuthenticationError",
            Self::EmailAdapter(_) => "IMAPAdapterError",
            Self::CredentialStore(_) => "CredentialStoreError",
        }
    }

    pub fn validation(
        reason: &'static str,
        field: Option<&str>,
        message: impl Into<String>,
    ) -> Self {
        Self::Validation {
            reason,
            field: field.map(ToString::to_string),
            message: message.into(),
        }
    }

    pub fn auth_code(
        reason: impl Into<String>,
        message: impl Into<String>,
        next_action: impl Into<String>,
    ) -> Self {
        let reason = reason.into();
        Self::AuthCode {
            retryable: reason == "otp_not_found",
            reason,
            message: message.into(),
            next_action: next_action.into(),
        }
    }

    pub fn messages_unavailable(
        reason: impl Into<String>,
        message: impl Into<String>,
        next_action: impl Into<String>,
    ) -> Self {
        Self::MessagesUnavailable {
            reason: reason.into(),
            message: message.into(),
            next_action: next_action.into(),
        }
    }
}

#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct CredentialStoreError {
    pub code: &'static str,
    pub os_status: Option<i32>,
    pub message: String,
    pub next_action: String,
}

impl CredentialStoreError {
    pub fn generic() -> Self {
        let next_action = if cfg!(target_os = "macos") {
            "OS credential store unavailable: unlock the macOS login Keychain \
             and run Agent Autofill in a host process with Keychain access; \
             do not move secrets into files or environment variables"
        } else {
            "OS credential store unavailable: configure or unlock the operating-system \
             credential store, then run Agent Autofill again"
        }
        .to_string();
        Self {
            code: "credential_store_unavailable",
            os_status: None,
            message: next_action.clone(),
            next_action,
        }
    }

    pub fn from_macos_status(status: i32) -> Self {
        const CONSENT: &str = "Run check-keychain with the exact agent-autofill-rs executable \
            used by the client for a noninteractive check. If you already chose Always Allow, \
            do not repeat authorization. Review this executable's access to the vault item.";
        match status {
            -25293 => {
                let next_action =
                    format!("{CONSENT} This status alone does not mean the Keychain is locked.");
                let msg = format!(
                    "macOS Keychain authentication failed (OSStatus -25293) for this process. {next_action}"
                );
                Self {
                    code: "keychain_auth_failed",
                    os_status: Some(-25293),
                    message: msg,
                    next_action,
                }
            }
            -25307 | -25294 => {
                let next_action = "Run Agent Autofill with the logged-in user's HOME and macOS login Keychain available \
                    (avoid isolated or empty HOME directories when opening a Keychain-backed vault).".to_string();
                Self {
                    code: "keychain_not_found",
                    os_status: Some(status),
                    message: format!("No default macOS login Keychain was found (OSStatus {status}) for this process. {next_action}"),
                    next_action,
                }
            }
            -25308 => {
                let next_action = CONSENT.to_string();
                let msg = format!(
                    "macOS Keychain interaction is unavailable (OSStatus -25308). {next_action}"
                );
                Self {
                    code: "keychain_interaction_unavailable",
                    os_status: Some(-25308),
                    message: msg,
                    next_action,
                }
            }
            -128 => {
                let next_action = CONSENT.to_string();
                let msg = format!(
                    "The macOS Keychain request was cancelled (OSStatus -128). {next_action}"
                );
                Self {
                    code: "keychain_request_cancelled",
                    os_status: Some(-128),
                    message: msg,
                    next_action,
                }
            }
            _ => Self::generic(),
        }
    }
}
