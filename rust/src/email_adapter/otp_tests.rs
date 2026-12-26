// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use super::batch_tests::gmail_with_list;
use super::*;
use crate::otp::{poll_with, select_email_auth_code};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const CODE_MAIL: &str = "From: auth@example.test\r\nSubject: Login\r\n\r\nYour code is 123456";
const TARGET: &str = "https://example.test";

fn gmail_message(raw: &str, date: DateTime<Utc>) -> (u16, Value) {
    (
        200,
        json!({"labelIds":["INBOX"], "internalDate":date.timestamp_millis(),
        "raw":URL_SAFE_NO_PAD.encode(raw)}),
    )
}

struct ImapWire {
    reply: VecDeque<u8>,
    uids: Vec<usize>,
    missing: Option<usize>,
    fail: bool,
    delivered: Option<usize>,
    downloads: Vec<usize>,
    searches: usize,
    batches: usize,
}

impl Read for ImapWire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reply.read(buf)
    }
}

impl Write for ImapWire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let cmd = std::str::from_utf8(buf).unwrap();
        let (tag, command) = cmd.split_once(' ').unwrap();
        if command.starts_with("EXAMINE ") {
            // The selection response is preloaded by imap().
        } else if command.starts_with("UID SEARCH SINCE ") {
            self.searches += 1;
            write!(self.reply, "* SEARCH")?;
            for id in &self.uids {
                write!(self.reply, " {id}")?;
            }
            write!(self.reply, "\r\n")?;
        } else {
            let ids = command
                .strip_prefix("UID FETCH ")
                .unwrap()
                .split_once(' ')
                .unwrap()
                .0;
            self.batches += 1;
            if std::mem::take(&mut self.fail) {
                write!(self.reply, "{tag} NO\r\n")?;
                return Ok(buf.len());
            }
            for id in ids.split(',').rev().map(|s| s.parse::<usize>().unwrap()) {
                if self.missing == Some(id) {
                    continue;
                }
                self.downloads.push(id);
                let (raw, date) = if self.delivered == Some(id) {
                    (CODE_MAIL, Utc::now())
                } else {
                    ("\r\nold", Utc::now() - ChronoDuration::hours(2))
                };
                write!(
                    self.reply,
                    "* {id} FETCH (UID {id} INTERNALDATE \"{}\" RFC822 {{{}}}\r\n{raw})\r\n",
                    date.format("%d-%b-%Y %H:%M:%S +0000"),
                    raw.len()
                )?;
            }
        }
        write!(self.reply, "{tag} OK\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn imap(validity: &str, uids: Vec<usize>) -> ImapSession<ImapWire> {
    let mut session = ImapSession::new(ImapWire {
        reply: format!("* OK\r\n{validity}").into_bytes().into(),
        uids,
        missing: None,
        fail: false,
        delivered: None,
        downloads: Vec::new(),
        searches: 0,
        batches: 0,
    })
    .unwrap();
    session.examine("INBOX").unwrap();
    session
}

const EPOCH: &str = "* OK [UIDVALIDITY 7] valid\r\n";

// Virtual transport costs: 10 ms per list and 20 ms per sequential FETCH
// or parallel Gmail GET wave. Delivery is fixed on the same absolute clock.
// Run with cargo test --lib otp_replay -- --nocapture.
fn replay(
    delivery_ms: usize,
    mut read: impl FnMut(bool) -> (Vec<OtpEmail>, usize, usize),
) -> (usize, usize, usize) {
    let clock = Cell::new(0);
    let mut rounds = 0;
    let mut downloads = 0;
    let mut overhead = 0;
    let result = poll_with(
        15,
        || (clock.get() / 1000) as u64,
        |delay| clock.set(clock.get() + delay as usize * 1000),
        || {
            rounds += 1;
            let (rows, bodies, waves) = read(clock.get() >= delivery_ms);
            downloads += bodies;
            let cost = 10 + 20 * waves;
            overhead += cost;
            clock.set(clock.get() + cost);
            select_email_auth_code(rows, "", Some(TARGET), 300, &[])?
                .ok_or_else(|| BrokerError::auth_code("otp_not_found", "missing", "retry"))
        },
    )
    .unwrap();
    assert!(result.1.expose() == "123456");
    assert_eq!(clock.get(), delivery_ms + overhead);
    (rounds, downloads, overhead)
}

fn replay_imap(delivery_ms: usize, incremental: bool) -> (usize, usize, usize) {
    let mut session = imap(EPOCH, (1..=100).collect());
    let mut mail = OtpMail::default();
    let stats = replay(delivery_ms, |delivered| {
        let wire = session.reader.get_mut();
        if delivered {
            wire.uids.push(101);
            wire.delivered = Some(101);
        }
        let before = (wire.downloads.len(), wire.batches);
        let rows = if incremental {
            session.recent_for_otp("", "INBOX", 900, &mut mail).unwrap()
        } else {
            session
                .recent("", 900)
                .unwrap()
                .into_iter()
                .map(OtpEmail::from)
                .collect()
        };
        let wire = session.reader.get_ref();
        (
            rows,
            wire.downloads.len() - before.0,
            wire.batches - before.1,
        )
    });
    assert_eq!(session.reader.get_ref().searches, stats.0);
    stats
}

fn replay_gmail(delivery_ms: usize, incremental: bool) -> (usize, usize, usize) {
    let arrived = Arc::new(AtomicBool::new(false));
    let lists = Arc::new(AtomicUsize::new(0));
    let downloads = Arc::new(AtomicUsize::new(0));
    let adapter = gmail_with_list(
        {
            let arrived = arrived.clone();
            let lists = lists.clone();
            move || {
                lists.fetch_add(1, SeqCst);
                (1..=if arrived.load(SeqCst) { 9 } else { 8 })
                    .rev()
                    .collect()
            }
        },
        {
            let downloads = downloads.clone();
            move |id| {
                downloads.fetch_add(1, SeqCst);
                gmail_message(
                    if id == 9 { CODE_MAIL } else { "\r\nnotice" },
                    Utc::now() - ChronoDuration::seconds(1),
                )
            }
        },
    );
    let mut mail = OtpMail::default();
    let stats = replay(delivery_ms, |delivered| {
        arrived.store(delivered, SeqCst);
        let rows = if incremental {
            adapter.recent_for_otp(900, &mut mail).unwrap()
        } else {
            adapter
                .recent(900)
                .unwrap()
                .into_iter()
                .map(OtpEmail::from)
                .collect()
        };
        let count = downloads.swap(0, SeqCst);
        (rows, count, count.div_ceil(GMAIL_FETCH_CONCURRENCY))
    });
    assert_eq!(lists.load(SeqCst), stats.0);
    stats
}

#[test]
fn otp_replay() {
    for (rounds, delivery) in [(5, 7000), (6, 11000), (4, 4000)] {
        let imap_before = replay_imap(delivery, false);
        let imap_after = replay_imap(delivery, true);
        let gmail_before = replay_gmail(delivery, false);
        let gmail_after = replay_gmail(delivery, true);
        println!(
            "delivery_ms={delivery} (rounds, bodies, overhead_ms) IMAP {imap_before:?} -> {imap_after:?} Gmail {gmail_before:?} -> {gmail_after:?}"
        );
        assert_eq!(imap_before, (rounds, 100 * rounds, 210 * rounds));
        assert_eq!(imap_after, (rounds, 101, 220 + 10 * rounds));
        assert_eq!(gmail_before, (rounds, 8 * rounds + 1, 50 * rounds + 20));
        assert_eq!(gmail_after, (rounds, 9, 60 + 10 * rounds));
    }
}

#[test]
fn imap_missing_failed_and_expunged_uids() {
    let mut mail = OtpMail::default();
    let mut session = imap(EPOCH, vec![1, 2]);
    let wire = session.reader.get_mut();
    wire.missing = Some(2);
    wire.delivered = Some(2);
    wire.fail = true;
    assert!(matches!(
        session.recent_for_otp("a", "INBOX", 900, &mut mail),
        Err(BrokerError::EmailAdapter(_))
    ));
    assert!(
        session
            .recent_for_otp("a", "INBOX", 900, &mut mail)
            .unwrap()
            .is_empty()
    );
    session.reader.get_mut().missing = None;
    let rows = session
        .recent_for_otp("a", "INBOX", 900, &mut mail)
        .unwrap();
    assert_eq!(rows[0].message_id, "2");
    session.reader.get_mut().uids.pop();
    assert!(
        session
            .recent_for_otp("a", "INBOX", 900, &mut mail)
            .unwrap()
            .is_empty()
    );
    assert_eq!(session.reader.get_ref().downloads, [1, 2]);
}

#[test]
fn imap_scopes_uids_to_source_mailbox_and_selection_epoch() {
    let mut mail = OtpMail::default();
    let mut first = imap(EPOCH, vec![1]);
    first.recent_for_otp("a", "INBOX", 900, &mut mail).unwrap();
    let mut reconnect = imap(EPOCH, vec![1]);
    for (account, folder) in [
        ("a", "INBOX"),
        ("b", "INBOX"),
        ("a", "Other"),
        ("a", "INBOX"),
    ] {
        reconnect
            .recent_for_otp(account, folder, 900, &mut mail)
            .unwrap();
    }
    assert_eq!(reconnect.reader.get_ref().downloads, [1, 1]);
    for validity in ["* OK [uidvalidity 8] changed\r\n", "", ""] {
        let mut next = imap(validity, vec![1]);
        next.reader.get_mut().delivered = Some(1);
        let rows = next.recent_for_otp("a", "INBOX", 900, &mut mail).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(next.reader.get_ref().downloads, [1]);
    }
    for status in [
        "* OK [UIDVALIDITY 0]",
        "* OK [UIDVALIDITY x]",
        "* OK [UIDVALIDITY 8]",
    ] {
        assert!(matches!(
            reconnect.observe_uid_validity(status),
            Err(BrokerError::EmailAdapter(_))
        ));
    }
}

#[test]
fn gmail_retries_missing_out_of_label_and_failed_reads() {
    let attempts = AtomicUsize::new(0);
    let adapter = gmail_with_list(
        || vec![1],
        move |_| match attempts.fetch_add(1, SeqCst) {
            0 => (404, Value::Null),
            1 => (200, json!({"labelIds":["OTHER"]})),
            2 => (503, Value::Null),
            3 => (200, json!({"labelIds":["INBOX"], "raw":"!"})),
            4 => gmail_message(CODE_MAIL, Utc::now() - ChronoDuration::seconds(1)),
            _ => panic!("repeated successful GET"),
        },
    );
    let mut mail = OtpMail::default();
    for _ in 0..2 {
        assert!(adapter.recent_for_otp(900, &mut mail).unwrap().is_empty());
    }
    for _ in 0..2 {
        assert!(matches!(
            adapter.recent_for_otp(900, &mut mail),
            Err(BrokerError::EmailAdapter(_))
        ));
    }
    for _ in 0..2 {
        assert_eq!(adapter.recent_for_otp(900, &mut mail).unwrap().len(), 1);
    }
}

#[test]
fn gmail_rechecks_listing_sender_age_order_and_ties() {
    let now = Utc::now() - ChronoDuration::seconds(5);
    let ids = Arc::new(Mutex::new(vec![1, 2, 3, 4, 5]));
    let fetches = Arc::new(AtomicUsize::new(0));
    let adapter = gmail_with_list(
        {
            let ids = ids.clone();
            move || ids.lock().unwrap().clone()
        },
        {
            let fetches = fetches.clone();
            move |id| {
                fetches.fetch_add(1, SeqCst);
                match id {
                    1 => gmail_message(CODE_MAIL, now - ChronoDuration::seconds(30)),
                    2 => gmail_message(
                        &CODE_MAIL.replace("example.test", "sibling.example.test"),
                        now,
                    ),
                    3 | 4 => gmail_message(
                        &CODE_MAIL.replace("Subject: Login", "Subject: Your code is 654321"),
                        now,
                    ),
                    5 => gmail_message(CODE_MAIL, now - ChronoDuration::seconds(400)),
                    _ => unreachable!(),
                }
            }
        },
    );
    let mut mail = OtpMail::default();
    let mut select = |listing: &[usize], domains: &[String]| {
        *ids.lock().unwrap() = listing.to_vec();
        let rows = adapter.recent_for_otp(900, &mut mail).unwrap();
        assert!(
            rows.iter()
                .map(|m| m.message_id.parse::<usize>().unwrap())
                .eq(listing.iter().copied())
        );
        select_email_auth_code(rows, "", Some(TARGET), 300, domains)
    };
    assert!(
        matches!(select(&[1,2,3,4,5], &[]), Err(BrokerError::AuthCode{reason,..}) if reason == "otp_ambiguous")
    );
    let (winner, code) = select(&[3, 2, 1], &[]).unwrap().unwrap();
    assert_eq!(winner.message_id, "3");
    assert!(code.expose() == "123456");
    assert!(
        matches!(select(&[2,5], &[]), Err(BrokerError::AuthCode{reason,..}) if reason == "otp_stale")
    );
    assert!(
        matches!(select(&[2], &[]), Err(BrokerError::AuthCode{reason,..}) if reason == "otp_service_mismatch")
    );
    assert!(
        select(&[2], &["sibling.example.test".into()])
            .unwrap()
            .is_some()
    );
    assert!(select(&[], &[]).unwrap().is_none());
    assert_eq!(fetches.load(SeqCst), 5);
}

#[test]
fn cached_message_enters_and_leaves_window_without_a_second_fetch() {
    let now = Utc::now();
    let mut mail = OtpMail::default();
    let mut count = 0;
    for (offset, expected) in [(0, 0), (1, 1), (901, 1), (902, 0)] {
        let rows = mail
            .collect(
                MailboxKey::Gmail("a".into(), "INBOX".into()),
                &["1"],
                now + ChronoDuration::seconds(offset),
                900,
                4,
                |_| {
                    count += 1;
                    let mut msg = parse_rfc822_message(CODE_MAIL.as_bytes(), "1", "a", None);
                    msg.received_at = Some((now + ChronoDuration::seconds(1)).to_rfc3339());
                    Ok(vec![msg])
                },
            )
            .unwrap();
        assert_eq!(rows.len(), expected);
    }
    assert_eq!(count, 1);
}

#[test]
fn broker_waits_are_independent_and_recipient_scoped() {
    use crate::{broker::Broker, storage::Store};
    let mut broker = Broker::new(Store::open_in_memory(Some(&[b'a'; 32])).unwrap()).unwrap();
    broker.create_agent("reader").unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    for account in ["chosen", "other"] {
        let round = AtomicUsize::new(0);
        let reads = reads.clone();
        let mut adapter = gmail_with_list(
            move || {
                assert_eq!(account, "chosen");
                match round.fetch_add(1, SeqCst) {
                    0 | 2 => vec![1],
                    1 => vec![2, 1],
                    3 => vec![3, 1],
                    _ => panic!("unexpected retry"),
                }
            },
            move |id| {
                reads.fetch_add(1, SeqCst);
                gmail_message(
                    if id == 1 { "\r\nnotice" } else { CODE_MAIL },
                    Utc::now() - ChronoDuration::seconds(1),
                )
            },
        );
        adapter.account_id = account.into();
        broker
            .register_email_adapter(account, Arc::new(adapter), None)
            .unwrap();
        broker
            .store()
            .put(
                "connection",
                account,
                &json!({
                    "kind":"gmail","username":format!("{account}@example.test")
                }),
            )
            .unwrap();
        broker
            .grant(
                "reader",
                "email.otp",
                account,
                Some(TARGET),
                Some("login"),
                60,
            )
            .unwrap();
    }
    let params = json!({"target_origin":TARGET,"purpose":"login","channels":["email"],
        "recipient":"chosen@example.test","wait_seconds":10});
    let args = params.as_object().unwrap();
    let first = broker.request_otp("reader", args).unwrap();
    assert_eq!(first["provenance"]["message_id"], "2");
    assert_eq!(reads.load(SeqCst), 2);
    let second = broker
        .request_auth_code_for_recipient("reader", args)
        .unwrap();
    assert_eq!(second["provenance"]["message_id"], "3");
    assert_eq!(reads.load(SeqCst), 4);
}
