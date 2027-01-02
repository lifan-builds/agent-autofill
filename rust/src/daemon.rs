// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.
//! One same-user Unix listener for stdio clients and local browser redemption.

use crate::{
    handles,
    keychain::{KeyringProvider, acquire_lock_file, ensure_private_dir, home_dir},
    mcp::{self, Profile, ServerTarget, SharedVaults},
    peer_auth::inspect_stream_peer,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::{AsFd, AsRawFd, OwnedFd},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn path() -> PathBuf {
    home_dir().join(".local/state/agent-autofill/broker.sock")
}

fn invalid() -> io::Error {
    io::Error::other("local broker protocol error")
}

fn verify(stream: &UnixStream) -> io::Result<()> {
    if !inspect_stream_peer(stream, &path()).is_ok_and(|p| p.same_user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker peer rejected",
        ));
    }
    Ok(())
}

fn socket_exists(socket: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(socket) {
        Ok(m)
            if m.file_type().is_socket()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o600 =>
        {
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid broker socket",
        )),
    }
}

fn connect() -> io::Result<Option<UnixStream>> {
    let socket = path();
    if !socket_exists(&socket)? {
        return Ok(None);
    }
    match UnixStream::connect(&socket) {
        Ok(stream) => {
            verify(&stream)?;
            Ok(Some(stream))
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn ensure() -> io::Result<UnixStream> {
    if let Some(stream) = connect()? {
        return Ok(stream);
    }
    let _lock = acquire_lock_file("daemon-start.lock").map_err(io::Error::other)?;
    if let Some(stream) = connect()? {
        return Ok(stream);
    }
    let mut child = Command::new(std::env::current_exe()?)
        .args(["daemon", "run"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(4) {
        thread::sleep(Duration::from_millis(15));
        if let Some(stream) = connect()? {
            return Ok(stream);
        }
        if child.try_wait()?.is_some() {
            break;
        }
    }
    Err(io::Error::other("could not start local broker"))
}

fn identity(path: &Path) -> io::Result<(u64, u64)> {
    let m = path.metadata()?;
    Ok((m.dev(), m.ino()))
}

fn open_session(header: &[u8], binary: &Path) -> io::Result<(BufReader<UnixStream>, (u64, u64))> {
    let start = Instant::now();
    loop {
        let mut stream = ensure()?;
        stream.set_read_timeout(Some(Duration::from_secs(4)))?;
        stream.write_all(header)?;
        let mut reader = BufReader::new(stream);
        let mut ack = String::new();
        reader.read_line(&mut ack)?;
        let version = serde_json::from_str(&ack).map_err(|_| invalid())?;
        if version == identity(binary)? {
            reader.get_ref().set_read_timeout(None)?;
            return Ok((reader, version));
        }
        if start.elapsed() > Duration::from_secs(4) {
            return Err(io::Error::other("broker replacement pending"));
        }
        thread::sleep(Duration::from_millis(40));
    }
}

pub fn proxy(service: &str, db: Option<&str>, profile: Profile) -> io::Result<()> {
    let binary = std::env::current_exe()?;
    let header = format!(
        "MCP {}\n",
        json!({"service":service,"db":crate::local::default_database_path(db),"full":matches!(profile,Profile::Full)})
    );
    let mut session = open_session(header.as_bytes(), &binary)?;
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = Zeroizing::new(line?);
        if line.trim().is_empty() {
            continue;
        }
        if identity(&binary)? != session.1 {
            session = open_session(header.as_bytes(), &binary)?;
        }
        let reader = &mut session.0;
        writeln!(reader.get_mut(), "{}", line.as_str())?;
        let mut reply = Zeroizing::new(String::new());
        if reader.read_line(&mut reply)? == 0 {
            // A write may already have committed. Never replay a request on disconnect.
            return Err(io::Error::other("broker disconnected"));
        }
        if !reply.trim().is_empty() {
            output.write_all(reply.as_bytes())?;
            output.flush()?;
        }
    }
    Ok(())
}

struct Runtime {
    build: (u64, u64),
    keyring: Arc<KeyringProvider>,
    vaults: Arc<SharedVaults>,
    active: RwLock<()>,
}

fn serve_session(
    header: &str,
    mut reader: BufReader<UnixStream>,
    runtime: &Runtime,
) -> io::Result<()> {
    let opts: Value = serde_json::from_str(header).map_err(|_| invalid())?;
    let service = opts["service"].as_str().ok_or_else(invalid)?;
    let profile = if opts["full"] == true {
        Profile::Full
    } else {
        Profile::Core
    };
    let mut target = ServerTarget::lazy(
        profile,
        opts["db"].as_str().map(str::to_owned),
        None,
        Some(service.to_owned()),
        Some(runtime.keyring.clone()),
    );
    if let ServerTarget::Lazy { shared, .. } = &mut target {
        *shared = Some(runtime.vaults.clone())
    }
    reader.get_ref().set_read_timeout(None)?;
    writeln!(reader.get_mut(), "{}", json!(runtime.build))?;
    loop {
        let mut line = Zeroizing::new(String::new());
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let _request = runtime.active.read().unwrap();
        let out = reader.get_mut();
        if let Some(response) = mcp::handle_jsonrpc_line(&line, &mut target) {
            serde_json::to_writer(&mut *out, &response)?;
        }
        out.write_all(b"\n")?;
    }
}

pub(crate) fn supports_stable_ax_replay(spawn: bool) -> io::Result<bool> {
    let mut stream = if spawn {
        ensure()?
    } else {
        let Some(stream) = connect()? else {
            return Ok(true);
        };
        stream
    };
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /v1/health HTTP/1.1\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (header, data) = response.split_once("\r\n\r\n").ok_or_else(invalid)?;
    if !header.starts_with("HTTP/1.1 200 ") {
        return Ok(false);
    }
    let health: Value = serde_json::from_str(data).map_err(|_| invalid())?;
    Ok(health["stable_ax_replay"] == true)
}

pub(crate) fn forward(
    mut stream: UnixStream,
    origin: &str,
    fields: &serde_json::Map<String, Value>,
) -> io::Result<Value> {
    #[derive(serde::Serialize)]
    struct Issue<'a> {
        target_origin: &'a str,
        values: &'a serde_json::Map<String, Value>,
    }
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    let body = Zeroizing::new(serde_json::to_vec(&Issue {
        target_origin: origin,
        values: fields,
    })?);
    write!(
        stream,
        "POST /v1/issue-local HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body)?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (header, data) = response.split_once("\r\n\r\n").ok_or_else(invalid)?;
    if !header.starts_with("HTTP/1.1 200 ") {
        return Err(invalid());
    }
    let result: Value = serde_json::from_str(data).map_err(|_| invalid())?;
    let handle = result["handle"]
        .as_str()
        .filter(|h| h.strip_prefix("afh_v1_").is_some_and(|id| {
            id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }))
        .ok_or_else(invalid)?;
    Ok(json!({"handle":handle, "fields":fields.keys().collect::<Vec<_>>(), "expires_in":60}))
}

fn http(out: &mut UnixStream, status: &str, body: &[u8]) -> io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )?;
    out.write_all(body)
}

fn serve_peer(stream: UnixStream, runtime: &Runtime) -> io::Result<()> {
    verify(&stream)?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    (&mut reader).take(8192).read_line(&mut first)?;
    if let Some(header) = first.strip_prefix("MCP ") {
        return serve_session(header, reader, runtime);
    }
    let _request = runtime.active.read().unwrap();
    let mut length = None;
    let mut remaining = 8192;
    loop {
        let mut line = String::new();
        let count = (&mut reader).take(remaining).read_line(&mut line)?;
        if count == 0 || count as u64 >= remaining {
            return Err(invalid());
        }
        remaining -= count as u64;
        if line.trim().is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        if name.eq_ignore_ascii_case("Content-Length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| invalid())?);
        }
    }
    let route = first
        .trim()
        .strip_suffix(" HTTP/1.1")
        .or_else(|| first.trim().strip_suffix(" HTTP/1.0"))
        .ok_or_else(invalid)?;
    if route == "GET /v1/health" {
        return http(
            reader.get_mut(),
            "200 OK",
            json!({
                "status": "ok",
                "pid": std::process::id(),
                "build": runtime.build,
                "version": mcp::PACKAGE_VERSION,
                "stable_ax_replay": true
            })
            .to_string()
            .as_bytes(),
        );
    }
    let len = length.filter(|n| *n <= 1024 * 1024).ok_or_else(invalid)?;
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut bytes)?;
    let Ok(mut data) = serde_json::from_slice::<Value>(&bytes) else {
        return http(
            reader.get_mut(),
            "400 Bad Request",
            br#"{"error":"invalid_request"}"#,
        );
    };
    let Some(origin) = data["target_origin"].as_str().map(str::to_owned) else {
        return http(
            reader.get_mut(),
            "400 Bad Request",
            br#"{"error":"invalid_request"}"#,
        );
    };
    let out = reader.get_mut();
    match route {
        "POST /v1/redeem-local" => {
            let result = handles::redeem(
                data["handle"].as_str().unwrap_or(""),
                &origin,
                data["document_origin"].as_str().unwrap_or(""),
            );
            match result {
                Ok(body) => http(out, "200 OK", &body),
                Err(reason) => http(
                    out,
                    "403 Forbidden",
                    json!({"error":reason}).to_string().as_bytes(),
                ),
            }
        }
        "POST /v1/issue-local" => {
            let fields = data["values"].as_object_mut().ok_or_else(invalid)?;
            if fields.is_empty()
                || !fields.values().all(Value::is_string)
                || !matches!(url::Url::parse(&origin),Ok(u) if u.origin().ascii_serialization()==origin && matches!(u.scheme(),"https"|"http"))
            {
                return Err(invalid());
            }
            let result = handles::issue(&origin, fields).map_err(io::Error::other)?;
            http(out, "200 OK", result.to_string().as_bytes())
        }
        _ => http(out, "404 Not Found", b"{}"),
    }
}

fn bind() -> io::Result<UnixListener> {
    let socket = path();
    // Serialize stale socket cleanup and bind. The listener owns the path after startup.
    let bind_lock = acquire_lock_file("daemon-bind.lock").map_err(io::Error::other)?;
    ensure_private_dir(socket.parent().unwrap()).map_err(io::Error::other)?;
    if socket_exists(&socket)? {
        if connect()?.is_some() {
            return Err(io::Error::other("broker already running"));
        }
        fs::remove_file(&socket)?;
    }
    // Set the initial mode before bind so racing clients never see a public socket.
    unsafe {
        libc::umask(0o177);
    }
    let listener = UnixListener::bind(&socket)?;
    unsafe {
        libc::umask(0o077);
    }
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    drop(bind_lock);
    Ok(listener)
}

fn run(listener: UnixListener) -> io::Result<()> {
    let binary = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    let _unattended =
        crate::keychain::MacOsKeychain::disable_user_interaction().map_err(io::Error::other)?;
    let runtime = Arc::new(Runtime {
        build: identity(&binary)?,
        keyring: Arc::new(KeyringProvider::system()),
        vaults: Default::default(),
        active: RwLock::new(()),
    });
    let mut fd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if identity(&binary)? != runtime.build {
            let _drained = runtime.active.write().unwrap();
            // Keep the listener and its accept queue live while the executable changes.
            // Existing proxies reconnect before sending their next request.
            return Err(Command::new(&binary)
                .args(["daemon", "resume"])
                .stdin(Stdio::from(OwnedFd::from(listener)))
                .exec());
        }
        handles::expire();
        // Wake periodically to retire expired capabilities and adopt a replaced binary.
        let ready = unsafe { libc::poll(&mut fd, 1, 250) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if ready == 0 || identity(&binary)? != runtime.build {
            continue;
        }
        let (stream, _) = listener.accept()?;
        let state = runtime.clone();
        thread::spawn(move || {
            let _ = serve_peer(stream, &state);
        });
    }
}

pub fn command(action: &str) -> io::Result<()> {
    match action {
        "run" => run(bind()?),
        "resume" => {
            let listener = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
            if listener.local_addr()?.as_pathname() != Some(path().as_path()) {
                return Err(invalid());
            }
            run(listener)
        }
        "ensure" => ensure().map(drop),
        "health" => {
            let mut stream = connect()?.ok_or_else(|| io::Error::other("broker is offline"))?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.write_all(b"GET /v1/health HTTP/1.1\r\n\r\n")?;
            let mut response = String::new();
            stream.read_to_string(&mut response)?;
            let (_, data) = response.split_once("\r\n\r\n").ok_or_else(invalid)?;
            let health: Value = serde_json::from_str(data).map_err(|_| invalid())?;
            if health["status"] != "ok"
                || health["build"] != json!(identity(&std::env::current_exe()?)?)
            {
                return Err(invalid());
            }
            println!("{health}");
            Ok(())
        }
        _ => Err(io::Error::other("usage: daemon ensure|health|run")),
    }
}
