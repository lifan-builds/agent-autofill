// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Authenticated, one-operation channel to the fixed local Keychain client.
//! No listening socket. Only the consolidated vault goes through this client.

use crate::keychain::{DEFAULT_SERVICE, VAULT_ACCOUNT, home_dir};
use security_framework::os::macos::{
    code_signing::{Flags, GuestAttributes, SecCode, SecRequirement},
    keychain::SecKeychain,
};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
};

const DENIED: i32 = -25293;

pub fn configured(service: &str, account: &str) -> bool {
    service == DEFAULT_SERVICE
        && account == VAULT_ACCOUNT
        && home_dir()
            .join(".agent-autofill/signing/local.der")
            .exists()
}

pub fn read() -> Result<Vec<u8>, i32> {
    let interactive = SecKeychain::user_interaction_allowed().map_err(|e| e.code())?;
    request(if interactive { b'A' } else { b'R' }, &[])
}

pub fn write(value: &str) -> Result<(), i32> {
    request(b'W', value.as_bytes()).map(drop)
}

fn request(action: u8, data: &[u8]) -> Result<Vec<u8>, i32> {
    let dir = home_dir().join(".agent-autofill/signing");
    let pin = std::fs::read_to_string(dir.join("certificate")).map_err(|_| DENIED)?;
    if pin.len() != 40 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DENIED);
    }
    let requirement = |suffix: &str| -> Result<SecRequirement, i32> {
        format!(r#"identifier "com.lifanbuilds.agent-autofill-rs{suffix}" and certificate leaf = H"{pin}""#)
            .parse().map_err(|_| DENIED)
    };
    let flags = Flags::STRICT_VALIDATE;
    SecCode::for_self(Flags::NONE)
        .map_err(|_| DENIED)?
        .check_validity(flags, &requirement("")?)
        .map_err(|_| DENIED)?;
    let (mut socket, peer) = UnixStream::pair().map_err(|_| DENIED)?;
    let mut child = Command::new(dir.join("agent-autofill-keychain"))
        .env_clear()
        .env("HOME", home_dir())
        .stdin(Stdio::from(OwnedFd::from(peer)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| DENIED)?;
    let result = (|| {
        // This is our own unreaped child, so its PID cannot be reused.
        let mut attrs = GuestAttributes::new();
        attrs.set_pid(child.id() as libc::pid_t);
        SecCode::copy_guest_with_attribues(None, &attrs, Flags::NONE)
            .map_err(|_| DENIED)?
            .check_validity(flags, &requirement(".keychain")?)
            .map_err(|_| DENIED)?;
        socket.write_all(&[action]).map_err(|_| DENIED)?;
        socket.write_all(data).map_err(|_| DENIED)?;
        socket.shutdown(Shutdown::Write).map_err(|_| DENIED)?;
        let mut status = [0; 4];
        socket.read_exact(&mut status).map_err(|_| DENIED)?;
        let status = i32::from_ne_bytes(status);
        if status != 0 {
            return Err(status);
        }
        let mut result = Vec::new();
        socket.read_to_end(&mut result).map_err(|_| DENIED)?;
        Ok(result)
    })();
    drop(socket);
    if !child.wait().map_err(|_| DENIED)?.success() {
        return Err(DENIED);
    }
    result
}
