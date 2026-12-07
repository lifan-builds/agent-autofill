// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Native Unix-socket peer authentication helper for `fmu-ax` (faster-mac-use).
//!
//! Before sending any query over `/tmp/fmu-ax.sock` (or `FMU_AX_SOCK`), this helper
//! inspects the connected socket peer's effective UID/GID and PID using macOS
//! `getpeereid` + `LOCAL_PEERPID` + `proc_pidpath` (or Linux `SO_PEERCRED`), refusing
//! connections to sockets owned by another user or non-socket/symlink paths.

use serde::Serialize;
use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::BrokerError;

pub const DEFAULT_FMU_SOCK: &str = "/tmp/fmu-ax.sock";

#[derive(Debug, Clone, Serialize)]
pub struct PeerCredentials {
    pub socket_path: String,
    pub peer_uid: u32,
    pub peer_gid: u32,
    pub peer_pid: Option<i32>,
    pub peer_executable: Option<String>,
    pub current_uid: u32,
    pub same_user: bool,
}

pub fn default_fmu_socket_path() -> PathBuf {
    if let Ok(raw) = std::env::var("FMU_AX_SOCK") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_FMU_SOCK)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
}

#[cfg(target_os = "macos")]
fn resolve_executable_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let ret = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if ret <= 0 {
        return None;
    }
    let len = (ret as usize).min(buf.len());
    String::from_utf8(buf[..len].to_vec()).ok()
}

#[cfg(target_os = "linux")]
fn resolve_executable_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn resolve_executable_path(_pid: i32) -> Option<String> {
    None
}

/// Inspect peer UID, GID, PID, and executable path on an already-connected Unix stream.
pub fn inspect_stream_peer(stream: &UnixStream, socket_path: &Path) -> Result<PeerCredentials, BrokerError> {
    let fd = stream.as_raw_fd();
    let current_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "macos")]
    let (peer_uid, peer_gid, peer_pid) = {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        if rc != 0 {
            return Err(BrokerError::Authorization(
                "failed to retrieve macOS Unix socket peer credentials via getpeereid".into(),
            ));
        }
        let mut pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let pid_rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut pid_len,
            )
        };
        let resolved_pid = if pid_rc == 0 && pid > 0 {
            Some(pid)
        } else {
            None
        };
        (euid, egid, resolved_pid)
    };

    #[cfg(target_os = "linux")]
    let (peer_uid, peer_gid, peer_pid) = {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut cred_len,
            )
        };
        if rc != 0 {
            return Err(BrokerError::Authorization(
                "failed to retrieve Linux Unix socket peer credentials via SO_PEERCRED".into(),
            ));
        }
        (cred.uid, cred.gid, if cred.pid > 0 { Some(cred.pid) } else { None })
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (peer_uid, peer_gid, peer_pid): (u32, u32, Option<i32>) = {
        let _ = fd;
        return Err(BrokerError::Authorization(
            "Unix socket peer credential verification is unsupported on this OS".into(),
        ));
    };

    let peer_executable = peer_pid.and_then(resolve_executable_path);
    Ok(PeerCredentials {
        socket_path: socket_path.to_string_lossy().into_owned(),
        peer_uid,
        peer_gid,
        peer_pid,
        peer_executable,
        current_uid,
        same_user: peer_uid == current_uid,
    })
}

/// Connect to a local `fmu-ax` Unix domain socket and verify that the peer belongs
/// to the current user (rejecting symlinks, non-sockets, and cross-UID peers).
pub fn connect_verified_fmu_socket(
    socket_path: &Path,
) -> Result<(UnixStream, PeerCredentials), BrokerError> {
    let meta = std::fs::symlink_metadata(socket_path).map_err(|_| {
        BrokerError::Storage(format!(
            "fmu-ax socket not found: {}",
            socket_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(BrokerError::Authorization(
            "refusing to connect to symlinked fmu-ax socket".into(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(BrokerError::Authorization(
            "fmu-ax path is not a Unix domain socket".into(),
        ));
    }

    let stream = UnixStream::connect(socket_path).map_err(|_| {
        BrokerError::Storage(format!(
            "fmu-ax socket unavailable: {}",
            socket_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let creds = inspect_stream_peer(&stream, socket_path)?;
    if !creds.same_user {
        return Err(BrokerError::Authorization(format!(
            "fmu-ax socket peer UID ({}) does not match current user UID ({})",
            creds.peer_uid, creds.current_uid
        )));
    }
    Ok((stream, creds))
}

/// Verify the `fmu-ax` Unix socket peer credentials without transmitting any payload.
pub fn verify_fmu_socket(socket_path: &Path) -> Result<PeerCredentials, BrokerError> {
    let (_stream, creds) = connect_verified_fmu_socket(socket_path)?;
    Ok(creds)
}

/// Send one authenticated query over the verified `fmu-ax` Unix socket.
pub fn query_fmu_socket(socket_path: &Path, payload: &[u8]) -> Result<(String, PeerCredentials), BrokerError> {
    let (mut stream, creds) = connect_verified_fmu_socket(socket_path)?;
    stream
        .write_all(payload)
        .map_err(|_| BrokerError::Storage("failed writing to fmu-ax socket".into()))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|_| BrokerError::Storage("failed reading from fmu-ax socket".into()))?;
    let decoded = String::from_utf8_lossy(&response).trim().to_string();
    Ok((decoded, creds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn peer_auth_verifies_same_uid_and_current_pid() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("fmu-ax-test.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req = String::new();
            let _ = conn.read_to_string(&mut req);
            let _ = conn.write_all(b"# ok\n");
        });

        let (resp, creds) = query_fmu_socket(&sock_path, b"{\"op\":\"ping\"}\n").unwrap();
        server.join().unwrap();

        assert_eq!(resp, "# ok");
        assert!(creds.same_user);
        assert_eq!(creds.peer_uid, creds.current_uid);
        assert_eq!(creds.peer_pid, Some(std::process::id() as i32));
        #[cfg(target_os = "macos")]
        assert!(creds.peer_executable.as_deref().is_some_and(|p| !p.is_empty()));
    }

    #[test]
    fn peer_auth_rejects_symlink_socket() {
        let dir = tempfile::tempdir().unwrap();
        let real_sock = dir.path().join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        let link_sock = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&real_sock, &link_sock).unwrap();

        let err = verify_fmu_socket(&link_sock).unwrap_err();
        assert!(err.to_string().contains("symlink"));
    }
}
