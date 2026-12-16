// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Command, Stdio};

#[test]
fn reexec_drains_pipelined_input_and_preserves_stdio_pid_and_arguments() {
    replace_during_request(false, true);
}

#[test]
fn failed_exec_and_second_replacement_return_restart_instructions() {
    replace_during_request(false, false);
    replace_during_request(true, true);
}

fn replace_during_request(already_reexeced: bool, executable: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server");
    let next = dir.path().join("next");
    fs::copy(env!("CARGO_BIN_EXE_agent-autofill-rs"), &path).unwrap();
    let running = path.metadata().unwrap().ino();
    // A tiny replacement reports the inherited process state and the next line.
    let script = r#"#!/bin/sh
IFS= read -r line || exit 1
printf '%s\n' "$$ $AGENT_AUTOFILL_REEXECED $* $line"
"#;
    fs::write(&next, if executable { script } else { "invalid binary" }).unwrap();
    fs::set_permissions(&next, fs::Permissions::from_mode(0o755)).unwrap();
    let disk = next.metadata().unwrap().ino();
    let mut child = Command::new(&path)
        .env("HOME", dir.path())
        .env(
            "AGENT_AUTOFILL_REEXECED",
            if already_reexeced { "1" } else { "0" },
        )
        .args(["serve", "--profile", "full", "--service", "INVALID"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut replies = BufReader::new(child.stdout.take().unwrap()).lines();
    // Leave part of request 2 buffered, then atomically replace the file.
    input
        .write_all(b"{\"id\":1,\"method\":\"ping\"}\n{\"id\":2,")
        .unwrap();
    let reply = |line: String| serde_json::from_str::<Value>(&line).unwrap();
    assert_eq!(reply(replies.next().unwrap().unwrap())["id"], 1);
    fs::rename(next, path).unwrap();
    input
        .write_all(b"\"method\":\"ping\"}\n{\"id\":3,\"method\":\"ping\"}\n")
        .unwrap();
    for id in [2, 3] {
        assert_eq!(reply(replies.next().unwrap().unwrap())["id"], id);
    }
    let request = json!({"id": 4, "method": "list_sources"});
    writeln!(input, "{request}").unwrap();
    drop(input);
    let line = replies.next().unwrap().unwrap();
    if executable && !already_reexeced {
        assert_eq!(
            line,
            format!(
                "{} 1 serve --profile full --service INVALID {request}",
                child.id()
            )
        );
    } else {
        let error = &reply(line)["error"];
        assert_eq!(error["code"], -32000);
        assert_eq!(error["reason"], "stale_binary_restart_required");
        assert_eq!(error["data"]["code"], error["reason"]);
        assert_eq!(error["data"]["running_ino"], running);
        assert_eq!(error["data"]["disk_ino"], disk);
        assert_eq!(error["data"]["allow_retry"], false);
        assert!(!error.to_string().to_lowercase().contains("keychain"));
    }
    assert!(replies.next().is_none());
    assert!(child.wait().unwrap().success());
}
