// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Native Rust local-first personal information broker & MCP server for Agent Autofill.

pub mod broker;
pub mod cli;
pub mod context_memory;
pub mod daemon;
pub mod email_adapter;
pub mod email_mime;
pub mod error;
pub mod fernet;
pub mod fill_server;
mod form_cache;
pub mod form_classify;
pub mod form_memory;
pub mod handles;
pub mod issue_report;
pub mod keychain;
#[cfg(target_os = "macos")]
mod local_keychain;
pub mod local;
pub mod mcp;
pub mod messages_adapter;
pub mod otp;
pub mod peer_auth;
pub mod scope;
pub mod secrets;
#[cfg(any(target_os = "macos", test))]
mod signing;
pub mod storage;
mod telemetry;
pub mod totp;
