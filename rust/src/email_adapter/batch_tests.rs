// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::collections::VecDeque;

fn gmail(
    ids: Vec<usize>,
    fetch: impl Fn(usize) -> (u16, Value) + Send + Sync + 'static,
) -> GmailEmailAdapter {
    gmail_with_list(move || ids.clone(), fetch)
}

pub(super) fn gmail_with_list(
    list: impl Fn() -> Vec<usize> + Send + Sync + 'static,
    fetch: impl Fn(usize) -> (u16, Value) + Send + Sync + 'static,
) -> GmailEmailAdapter {
    let provider = OAuthTokenProvider {
        provider: String::new(),
        client_id: String::new(),
        client_secret: None,
        token_endpoint: String::new(),
        state: Mutex::new(OAuthTokenState {
            refresh_token: SecretString::new(String::new()),
            access_token: Some(SecretString::new(String::new())),
            expires_at: f64::INFINITY,
            pending_refresh_token: None,
            pending_access_token: None,
            pending_expires_at: 0.0,
        }),
        on_refresh: None,
        http_post: Arc::new(|_, _, _| unreachable!()),
    };
    let mut adapter = GmailEmailAdapter::with_transport(
        String::new(),
        String::new(),
        Arc::new(provider),
        "INBOX".into(),
        String::new(),
        Arc::new(move |url, _, _| {
            let (path, _) = url.split_once('?').unwrap();
            let (status, value) = if path == "messages" {
                let messages: Vec<_> = list().iter().map(|id| json!({"id":id.to_string()})).collect();
                (200, json!({"messages":messages}))
            } else {
                fetch(path.strip_prefix("messages/").unwrap().parse().unwrap())
            };
            Ok((status, serde_json::to_vec(&value).unwrap()))
        }),
    );
    *adapter.label_id.get_mut().unwrap() = Some("INBOX".into());
    adapter
}

fn empty_message() -> (u16, Value) {
    (
        200,
        json!({"raw": URL_SAFE_NO_PAD.encode(b"\r\n"), "labelIds":["INBOX"], "internalDate":0}),
    )
}

struct Mailbox {
    reply: VecDeque<u8>,
    commands: Vec<String>,
    scripted: Option<String>,
}

impl Read for Mailbox {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reply.read(buf)
    }
}

impl Write for Mailbox {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let cmd = std::str::from_utf8(buf).unwrap();
        if let Some(response) = self.scripted.take() {
            self.commands.push(cmd.trim_end().to_owned());
            self.reply.extend(response.bytes());
            return Ok(buf.len());
        }
        let mut words = cmd.split_whitespace();
        let Some(tag) = words.next() else {
            return Ok(buf.len());
        };
        assert_eq!(words.next(), Some("UID"));
        assert_eq!(words.next(), Some("FETCH"));
        let set = words.next().unwrap();
        self.commands.push(set.to_owned());
        for (index, uid) in set.split(',').rev().enumerate() {
            write!(
                self.reply,
                "* {} FETCH (UID {uid} RFC822 {{2}}\r\n\r\n)\r\n",
                index + 1
            )?;
        }
        write!(self.reply, "{tag} OK\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn imap() -> ImapSession<Mailbox> {
    ImapSession::new(Mailbox {
        reply: b"* OK\r\n".to_vec().into(),
        commands: Vec::new(),
        scripted: None,
    })
    .unwrap()
}

#[test]
fn imap_chunks_newest_first_and_restores_order() {
    let mut session = imap();
    let uids: Vec<_> = (1..=14).map(|n| n.to_string()).collect();
    let rows = session.fetch_latest(&uids, 12, "").unwrap();
    assert_eq!(
        session.reader.get_ref().commands,
        ["14,13,12,11,10,9,8,7,6,5", "4,3"]
    );
    assert!(
        rows.iter()
            .map(|m| &m.message_id)
            .eq(uids.iter().rev().take(12))
    );
}

#[test]
fn imap_accepts_trailing_uid_and_skips_missing_messages_and_flag_updates() {
    let mut session = imap();
    session.reader.get_mut().scripted = Some(concat!(
        "* 1 FETCH (UID 7 FLAGS ())\r\n",
        "* 2 FETCH (RFC822 {2}\r\n\r\n uid 8 INTERNALDATE \"01-Jan-2000 00:00:00 +0000\")\r\n",
        "* 3 FETCH (UID 9 RFC822 {0}\r\n)\r\n",
        "A0001 OK\r\n",
    ).into());
    let rows = session.uid_fetch(&["9", "8", "7"], "").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message_id, "8");
    assert!(
        rows[0]
            .received_at
            .as_ref()
            .unwrap()
            .starts_with("2000-01-01")
    );
}

#[test]
fn imap_fails_on_missing_ambiguous_or_unrequested_uid_and_command_errors() {
    for response in [
        "* 1 OTHER (UID 4 RFC822 {2}\r\n\r\n)\r\nA0001 OK\r\n",
        "* 1 FETCH (UID 4 RFC822 {2}\r\n\r\n\r\nA0001 OK\r\n",
        "* 1 FETCH (RFC822 {2}\r\n\r\n)\r\nA0001 OK\r\n",
        "* 1 FETCH (UID 4 RFC822 {2}\r\n\r\n UID 5)\r\nA0001 OK\r\n",
        "* 1 FETCH (UID 6 RFC822 {2}\r\n\r\n)\r\nA0001 OK\r\n",
        "* 1 FETCH (UID 4 RFC822 {2}\r\n\r\n)\r\n* 1 FETCH (UID 4 RFC822 {2}\r\n\r\n)\r\nA0001 OK\r\n",
        "* 1 FETCH (UID 4 RFC822 {2}\r\n\r\n)\r\nA0001 NO\r\n",
        "A0001 BAD\r\n",
        "* 1 FETCH (UID 4 RFC822 {2}\r\n",
    ] {
        let mut session = imap();
        session.reader.get_mut().scripted = Some(response.into());
        assert!(matches!(
            session.uid_fetch(&["4", "5"], ""),
            Err(BrokerError::EmailAdapter(_))
        ));
    }
}

#[test]
fn imap_rejects_invalid_search_uids_and_dedups_unsorted_uids() {
    for uid in ["0", "1:*", "4294967296"] {
        let mut session = imap();
        write!(
            session.reader.get_mut().reply,
            "* SEARCH 1 {uid}\r\nA0001 OK\r\n"
        )
        .unwrap();
        assert!(session.read_search_response("A0001").is_err());
    }
    let mut session = imap();
    write!(
        session.reader.get_mut().reply,
        "* SEARCH 10 2 10 1\r\nA0001 OK\r\n"
    )
    .unwrap();
    assert_eq!(session.read_search_response("A0001").unwrap(), ["1", "2", "10"]);
}

#[test]
fn gmail_overlaps_four_gets_and_preserves_list_order_across_batches() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let rx = Mutex::new(rx);
    let first_done = AtomicBool::new(false);
    let adapter = gmail((1..=9).collect(), move |id| {
        match id {
            1 => {
                for _ in 0..3 {
                    rx.lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(3))
                        .unwrap();
                }
                first_done.store(true, Ordering::SeqCst);
            }
            2..=4 => tx.send(()).unwrap(),
            _ => assert!(first_done.load(Ordering::SeqCst)),
        }
        match id {
            2 => (404, Value::Null),
            5 => (200, json!({"labelIds":[]})),
            _ => empty_message(),
        }
    });
    let rows = adapter.search("", 9).unwrap();
    assert!(
        rows.iter()
            .map(|m| m.message_id.as_str())
            .eq(["1", "3", "4", "6", "7", "8", "9"])
    );
}

#[test]
fn gmail_returns_first_hard_error_in_order_and_stops_before_next_batch() {
    let adapter = gmail((1..=5).collect(), |id| match id {
        1 => empty_message(),
        2 => (403, Value::Null),
        3 => (429, Value::Null),
        4 => (200, Value::Null),
        _ => panic!("unexpected second batch"),
    });
    assert!(matches!(
        adapter.search("", 5),
        Err(BrokerError::EmailAuth(_))
    ));
    for status in [200, 429, 500] {
        let adapter = gmail(vec![1], move |_| (status, Value::Null));
        assert!(matches!(
            adapter.search("", 1),
            Err(BrokerError::EmailAdapter(_))
        ));
    }
}

#[test]
fn imap_hardens_internaldate_nil_untagged_braces_auth_injection_and_line_limits() {
    // 1. Empty uid_fetch sends no command.
    let mut session = imap();
    assert!(session.uid_fetch(&[], "acct").unwrap().is_empty());
    assert!(session.reader.get_ref().commands.is_empty());

    // 2. INTERNALDATE NIL never falls back to a spoofable Date header.
    let forged = "Date: Tue, 29 Dec 2026 10:00:00 +0000\r\nFrom: a@b.test\r\n\r\nCode 123456";
    session.reader.get_mut().scripted = Some(format!(
        "* OK [ALERT] maintenance window {{30}}\r\n* 1 FETCH (UID 4 INTERNALDATE NIL RFC822 {{{}}}\r\n{forged})\r\nA0001 OK\r\n",
        forged.len()
    ));
    let rows = session.uid_fetch(&["4"], "acct").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].received_at, None);

    // 3. Reject CR/LF/NUL/SOH injection in LOGIN and XOAUTH2, and bound XOAUTH2 continuations.
    assert!(matches!(
        session.login("user\r\nLOGOUT", "pass"),
        Err(BrokerError::EmailAuth(_))
    ));
    assert!(matches!(
        session.login("user", "pass\n"),
        Err(BrokerError::EmailAuth(_))
    ));
    assert!(matches!(
        session.authenticate_xoauth2("user\x01evil", "tok"),
        Err(BrokerError::EmailAuth(_))
    ));
    assert!(matches!(
        session.authenticate_xoauth2("user", "tok\r\n"),
        Err(BrokerError::EmailAuth(_))
    ));
    let mut looping = imap();
    looping.reader.get_mut().scripted = Some("+ a\r\n+ b\r\n+ c\r\n+ d\r\n+ e\r\n".into());
    assert!(matches!(
        looping.authenticate_xoauth2("user", "tok"),
        Err(BrokerError::EmailAuth(_))
    ));

    // 4. Reject oversized IMAP response lines to prevent unbounded allocation.
    let mut oversized = imap();
    oversized
        .reader
        .get_mut()
        .reply
        .extend(std::iter::repeat_n(b'A', MAX_IMAP_LINE_BYTES + 2));
    assert!(matches!(
        oversized.read_line_lossy(),
        Err(BrokerError::EmailAdapter(_))
    ));
}
