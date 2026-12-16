// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("{0}")]
    Invalid(String),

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
    pub(crate) fn is_stale_binary(&self) -> bool {
        matches!(self, Self::CredentialStore(err) if err.replacement.is_some())
    }

    pub fn error_type(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "BrokerError",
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

    pub fn auth_code(
        reason: impl Into<String>,
        message: impl Into<String>,
        next_action: impl Into<String>,
    ) -> Self {
        Self::AuthCode {
            reason: reason.into(),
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
    pub replacement: Option<(u64, u64)>,
    pub message: String,
    pub next_action: String,
}

impl CredentialStoreError {
    pub(crate) fn add_replacement_details(
        &self,
        fields: &mut serde_json::Map<String, serde_json::Value>,
    ) {
        if let Some((running, disk)) = self.replacement {
            fields.insert("running_ino".into(), running.into());
            fields.insert("disk_ino".into(), disk.into());
            fields.insert("allow_retry".into(), false.into());
        }
    }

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
            replacement: None,
            message: next_action.clone(),
            next_action,
        }
    }

    pub(crate) fn stale_binary(running_ino: u64, disk_ino: u64, os_status: Option<i32>) -> Self {
        let next_action = "Fully quit and reopen the MCP host to start the updated \
            agent-autofill-rs server. Do not retry in this process.";
        Self {
            code: "stale_binary_restart_required",
            os_status,
            replacement: Some((running_ino, disk_ino)),
            message: format!(
                "The running agent-autofill-rs executable was replaced. {next_action}"
            ),
            next_action: next_action.into(),
        }
    }

    pub fn from_macos_status(status: i32) -> Self {
        Self::classify_status(status, crate::executable::RUNNING.get())
    }

    fn classify_status(status: i32, running: Option<&crate::executable::Executable>) -> Self {
        use std::os::unix::fs::MetadataExt;

        if matches!(status, -25293 | -25308)
            && let Some(exe) = running
            && let Some(disk) = exe.replacement()
        {
            return Self::stale_binary(exe.ino, disk.ino(), Some(status));
        }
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
                    replacement: None,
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
                    replacement: None,
                    message: format!(
                        "No default macOS login Keychain was found (OSStatus {status}) for this process. {next_action}"
                    ),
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
                    replacement: None,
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
                    replacement: None,
                    message: msg,
                    next_action,
                }
            }
            _ => Self::generic(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executable::Executable;
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn only_a_replaced_binary_changes_the_two_keychain_denials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server");
        let new = dir.path().join("new");
        fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        let running = Executable::snapshot(path.clone()).unwrap();
        let classify = |status| CredentialStoreError::classify_status(status, Some(&running));
        assert_eq!(classify(-25293).code, "keychain_auth_failed");
        assert_eq!(classify(-25308).code, "keychain_interaction_unavailable");
        fs::copy(&path, &new).unwrap();
        fs::rename(new, &path).unwrap();
        let disk_ino = path.metadata().unwrap().ino();
        assert_ne!(running.ino, disk_ino);
        for status in [-25293, -25308] {
            let error = classify(status);
            assert_eq!(error.code, "stale_binary_restart_required");
            assert_eq!(error.os_status, Some(status));
            assert_eq!(error.replacement, Some((running.ino, disk_ino)));
            assert!(error.next_action.contains("quit and reopen the MCP host"));
            assert!(!error.message.to_lowercase().contains("keychain"));
        }
        assert_eq!(classify(-128).code, "keychain_request_cancelled");
    }
}
