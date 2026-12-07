// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! RFC 2822 / MIME email parsing, RFC 2047 header decoding, and HTML text extraction
//! matching Python `agent_autofill/imap_adapter.py`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::LazyLock;

const MAX_BODY_CHARS: usize = 200_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmailMessage {
    pub message_id: String,
    pub account_id: String,
    pub sender: String,
    pub subject: String,
    pub body: String,
    pub received_at: Option<String>,
}

impl EmailMessage {
    pub fn to_json_with_provenance(&self, account_id: &str) -> Value {
        json!({
            "message_id": self.message_id,
            "account_id": self.account_id,
            "sender": self.sender,
            "subject": self.subject,
            "body": self.body,
            "received_at": self.received_at,
            "provenance": {
                "account_id": account_id,
                "message_id": self.message_id,
            }
        })
    }
}

static RE_SUPPRESSED_HTML_BLOCKS: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(r"(?is)<(style|script|head|title|noscript|svg|template|xml)\b[^>]*>.*?</\1\s*>")
        .unwrap()
});

static RE_UNCLOSED_SUPPRESSED_HTML: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(style|script|head)\b[^>]*>.*$").unwrap());

static RE_ZERO_WIDTH_SPACERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\u{200b}-\u{200f}\u{2060}\u{feff}\u{034f}\u{00ad}\u{061c}\u{180e}]+").unwrap());

static RE_EXCESS_BLANK_LINES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\n{3,}").unwrap());

static RE_ENCODED_WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)=\?([^?]+)\?([BQ])\?([^?]*)\?=").unwrap());

static RE_BETWEEN_ENCODED_WORDS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\?=[ \t]+\=\?").unwrap());

static RE_IMAP_INTERNALDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(\d{1,2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})\s*$")
        .unwrap()
});

static RE_RFC2822_LENIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:[A-Za-z]{3},\s*)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2})(?::(\d{2}))?\s+([+-]\d{4}|GMT|UTC)\s*$")
        .unwrap()
});

const IGNORED_HTML_TAGS: &[&str] = &[
    "head", "noscript", "script", "style", "svg", "template", "title", "xml",
];

const BLOCK_HTML_TAGS: &[&str] = &[
    "address", "article", "aside", "blockquote", "br", "div", "footer", "h1", "h2", "h3", "h4",
    "h5", "h6", "header", "li", "main", "nav", "ol", "p", "pre", "section", "table", "td", "th",
    "tr", "ul",
];

pub fn sanitize_email_text(value: &str) -> String {
    let had_trailing_newline = value.ends_with('\n') || value.ends_with('\r');
    let cleaned = RE_ZERO_WIDTH_SPACERS.replace_all(value, "");
    let cleaned = cleaned.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = cleaned
        .split('\n')
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let mut compacted: Vec<String> = Vec::new();
    let mut previous_blank = true;
    for line in lines {
        if !line.is_empty() {
            compacted.push(line);
            previous_blank = false;
        } else if !previous_blank {
            compacted.push(String::new());
            previous_blank = true;
        }
    }
    while compacted.last().is_some_and(String::is_empty) {
        compacted.pop();
    }
    if compacted.is_empty() {
        return String::new();
    }
    let joined = compacted.join("\n");
    let result = RE_EXCESS_BLANK_LINES.replace_all(&joined, "\n\n");
    if had_trailing_newline {
        format!("{result}\n")
    } else {
        result.into_owned()
    }
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(rel_semi) = input[i + 1..].find(';')
            && rel_semi > 0
            && rel_semi <= 16
        {
            let entity = &input[i + 1..i + 1 + rel_semi];
            if let Some(decoded) = resolve_html_entity(entity) {
                out.push_str(&decoded);
                i += rel_semi + 2;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn resolve_html_entity(entity: &str) -> Option<String> {
    if let Some(hex_part) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex_part, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    if let Some(dec_part) = entity.strip_prefix('#') {
        let code = dec_part.parse::<u32>().ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    let mapped = match entity {
        "amp" | "AMP" => "&",
        "lt" | "LT" => "<",
        "gt" | "GT" => ">",
        "quot" | "QUOT" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00a0}",
        "ndash" => "\u{2013}",
        "mdash" => "\u{2014}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201c}",
        "rdquo" => "\u{201d}",
        "copy" => "\u{00a9}",
        "reg" => "\u{00ae}",
        "trade" => "\u{2122}",
        "bull" => "\u{2022}",
        "hellip" => "\u{2026}",
        "middot" => "\u{00b7}",
        "zwnj" => "\u{200c}",
        "zwj" => "\u{200d}",
        "shy" => "\u{00ad}",
        "ensp" => "\u{2002}",
        "emsp" => "\u{2003}",
        "thinsp" => "\u{2009}",
        _ => return None,
    };
    Some(mapped.to_string())
}

pub fn html_to_text(value: &str) -> String {
    let stripped = RE_SUPPRESSED_HTML_BLOCKS
        .replace_all(value, " ")
        .into_owned();
    let stripped = RE_UNCLOSED_SUPPRESSED_HTML
        .replace_all(&stripped, " ")
        .into_owned();

    let mut chunks: Vec<String> = Vec::new();
    let mut ignored_stack: Vec<String> = Vec::new();
    let bytes = stripped.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip HTML comments
            if stripped[i..].starts_with("<!--") {
                if let Some(end_rel) = stripped[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }
            if let Some(close_rel) = stripped[i + 1..].find('>') {
                let tag_raw = stripped[i + 1..i + 1 + close_rel].trim();
                i = i + 1 + close_rel + 1;
                if tag_raw.is_empty() || tag_raw.starts_with('!') || tag_raw.starts_with('?') {
                    continue;
                }
                let is_end = tag_raw.starts_with('/');
                let is_self_closing = tag_raw.ends_with('/');
                let name_slice = tag_raw
                    .trim_start_matches('/')
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                let lower = name_slice.to_ascii_lowercase();
                if lower.is_empty() {
                    continue;
                }
                if is_end {
                    if IGNORED_HTML_TAGS.contains(&lower.as_str()) {
                        if ignored_stack.iter().any(|t| t == &lower) {
                            while let Some(popped) = ignored_stack.pop() {
                                if popped == lower {
                                    break;
                                }
                            }
                        }
                    } else if ignored_stack.is_empty() && BLOCK_HTML_TAGS.contains(&lower.as_str())
                    {
                        chunks.push("\n".into());
                    }
                } else if is_self_closing {
                    if ignored_stack.is_empty()
                        && !IGNORED_HTML_TAGS.contains(&lower.as_str())
                        && BLOCK_HTML_TAGS.contains(&lower.as_str())
                    {
                        chunks.push("\n".into());
                    }
                } else if IGNORED_HTML_TAGS.contains(&lower.as_str()) {
                    ignored_stack.push(lower);
                } else if ignored_stack.is_empty() && BLOCK_HTML_TAGS.contains(&lower.as_str()) {
                    chunks.push("\n".into());
                }
                continue;
            }
        }
        let next_lt = stripped[i..].find('<').map(|rel| i + rel).unwrap_or(bytes.len());
        let text_seg = if next_lt == i {
            let next_char = stripped[i..].chars().next().unwrap();
            let end = i + next_char.len_utf8();
            let s = &stripped[i..end];
            i = end;
            s
        } else {
            let s = &stripped[i..next_lt];
            i = next_lt;
            s
        };
        if !ignored_stack.is_empty() {
            continue;
        }
        let decoded = decode_html_entities(text_seg);
        let cleaned = RE_ZERO_WIDTH_SPACERS.replace_all(&decoded, "");
        if !cleaned.trim().is_empty() {
            chunks.push(cleaned.into_owned());
        } else if !cleaned.is_empty()
            && chunks
                .last()
                .and_then(|s| s.chars().last())
                .is_some_and(|ch| !ch.is_whitespace())
        {
            chunks.push(" ".into());
        }
    }

    let joined = chunks.concat();
    let raw = RE_ZERO_WIDTH_SPACERS.replace_all(&joined, "");
    raw.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn decode_bytes_with_charset(bytes: &[u8], charset: Option<&str>) -> String {
    let cs = charset.unwrap_or("utf-8").trim().to_ascii_lowercase();
    match cs.as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => String::from_utf8_lossy(bytes).into_owned(),
        "iso-8859-1" | "latin-1" | "latin1" => bytes.iter().map(|&b| b as char).collect(),
        "windows-1252" | "cp1252" => bytes
            .iter()
            .map(|&b| match b {
                0x80 => '\u{20ac}',
                0x82 => '\u{201a}',
                0x83 => '\u{0192}',
                0x84 => '\u{201e}',
                0x85 => '\u{2026}',
                0x86 => '\u{2020}',
                0x87 => '\u{2021}',
                0x88 => '\u{02c6}',
                0x89 => '\u{2030}',
                0x8a => '\u{0160}',
                0x8b => '\u{2039}',
                0x8c => '\u{0152}',
                0x8e => '\u{017d}',
                0x91 => '\u{2018}',
                0x92 => '\u{2019}',
                0x93 => '\u{201c}',
                0x94 => '\u{201d}',
                0x95 => '\u{2022}',
                0x96 => '\u{2013}',
                0x97 => '\u{2014}',
                0x98 => '\u{02dc}',
                0x99 => '\u{2122}',
                0x9a => '\u{0161}',
                0x9b => '\u{203a}',
                0x9c => '\u{0153}',
                0x9e => '\u{017e}',
                0x9f => '\u{0178}',
                other => other as char,
            })
            .collect(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn decode_quoted_printable(input: &[u8], header_q_mode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        if header_q_mode && b == b'_' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if b == b'=' {
            if !header_q_mode {
                if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                    i += 3;
                    continue;
                }
                if i + 1 < input.len() && input[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
            }
            if i + 2 < input.len()
                && let (Some(hi), Some(lo)) =
                    (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_lenient(raw: &[u8]) -> Vec<u8> {
    let compact: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if let Ok(decoded) = STANDARD.decode(&compact) {
        return decoded;
    }
    let mut padded = compact;
    while !padded.len().is_multiple_of(4) {
        padded.push(b'=');
    }
    STANDARD
        .decode(&padded)
        .or_else(|_| URL_SAFE.decode(&padded))
        .unwrap_or(padded)
}

pub fn decode_base64url_strict(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty base64url payload".into());
    }
    URL_SAFE_NO_PAD
        .decode(trimmed.trim_end_matches('='))
        .map_err(|e| format!("base64url decode failed: {e}"))
}

pub fn decode_rfc2047_header(value: &str) -> String {
    if !value.contains("=?") {
        return value.to_string();
    }
    // RFC 2047 Section 6.2: linear whitespace between adjacent encoded-words is ignored.
    let collapsed = RE_BETWEEN_ENCODED_WORDS.replace_all(value, "?==?");
    RE_ENCODED_WORD
        .replace_all(&collapsed, |caps: &regex::Captures<'_>| {
            let charset = caps.get(1).map(|m| m.as_str()).unwrap_or("utf-8");
            let encoding = caps.get(2).map(|m| m.as_str()).unwrap_or("Q");
            let payload = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            let decoded_bytes = if encoding.eq_ignore_ascii_case("B") {
                decode_base64_lenient(payload.as_bytes())
            } else {
                decode_quoted_printable(payload.as_bytes(), true)
            };
            decode_bytes_with_charset(&decoded_bytes, Some(charset))
        })
        .into_owned()
}

pub fn parse_email_date(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    let normalized = if raw.ends_with(" -0000") {
        format!("{}+0000", &raw[..raw.len() - 5])
    } else {
        raw.to_string()
    };

    if let Ok(dt) = DateTime::parse_from_rfc2822(&normalized) {
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
        );
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
        );
    }
    if let Some(caps) = RE_IMAP_INTERNALDATE.captures(&normalized) {
        let day: u32 = caps.get(1)?.as_str().parse().ok()?;
        let mon = month_number(caps.get(2)?.as_str())?;
        let year: i32 = caps.get(3)?.as_str().parse().ok()?;
        let hour: u32 = caps.get(4)?.as_str().parse().ok()?;
        let min: u32 = caps.get(5)?.as_str().parse().ok()?;
        let sec: u32 = caps.get(6)?.as_str().parse().ok()?;
        let tz_str = caps.get(7)?.as_str();
        let offset_secs = parse_tz_offset_seconds(tz_str)?;
        let date = NaiveDate::from_ymd_opt(year, mon, day)?;
        let time = NaiveTime::from_hms_opt(hour, min, sec)?;
        let naive = NaiveDateTime::new(date, time);
        let offset = chrono::FixedOffset::east_opt(offset_secs)?;
        let dt = offset.from_local_datetime(&naive).single()?;
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
        );
    }
    let without_comment = normalized
        .split('(')
        .next()
        .unwrap_or(&normalized)
        .trim();
    if let Ok(dt) = DateTime::parse_from_rfc2822(without_comment) {
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
        );
    }
    if let Some(caps) = RE_RFC2822_LENIENT.captures(without_comment) {
        let day: u32 = caps.get(1)?.as_str().parse().ok()?;
        let mon = month_number(caps.get(2)?.as_str())?;
        let year: i32 = caps.get(3)?.as_str().parse().ok()?;
        let hour: u32 = caps.get(4)?.as_str().parse().ok()?;
        let min: u32 = caps.get(5)?.as_str().parse().ok()?;
        let sec: u32 = caps.get(6).map(|m| m.as_str()).unwrap_or("0").parse().ok()?;
        let tz_raw = caps.get(7)?.as_str();
        let offset_secs = if tz_raw.eq_ignore_ascii_case("GMT") || tz_raw.eq_ignore_ascii_case("UTC")
        {
            0
        } else {
            parse_tz_offset_seconds(tz_raw)?
        };
        let date = NaiveDate::from_ymd_opt(year, mon, day)?;
        let time = NaiveTime::from_hms_opt(hour, min, sec)?;
        let naive = NaiveDateTime::new(date, time);
        let offset = chrono::FixedOffset::east_opt(offset_secs)?;
        let dt = offset.from_local_datetime(&naive).single()?;
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string(),
        );
    }
    None
}

fn month_number(name: &str) -> Option<u32> {
    match name.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_tz_offset_seconds(tz: &str) -> Option<i32> {
    if tz.len() != 5 {
        return None;
    }
    let sign = match tz.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours: i32 = tz[1..3].parse().ok()?;
    let mins: i32 = tz[3..5].parse().ok()?;
    if hours > 23 || mins > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + mins * 60))
}

fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        return (&raw[..pos], &raw[pos + 4..]);
    }
    if let Some(pos) = find_subslice(raw, b"\n\n") {
        return (&raw[..pos], &raw[pos + 2..]);
    }
    (raw, b"")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers(header_bytes: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(ref key) = current_key
                && let Some(val) = headers.get_mut(key)
            {
                val.push(' ');
                val.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let trimmed = val.trim().to_string();
            headers.entry(key.clone()).or_insert(trimmed);
            current_key = Some(key);
        }
    }
    headers
}

fn parse_content_type(raw: Option<&str>) -> (String, HashMap<String, String>) {
    let Some(header) = raw else {
        return ("text/plain".into(), HashMap::new());
    };
    let mut parts = header.split(';');
    let main_type = parts
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "text/plain".into());
    let mut params = HashMap::new();
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            params.insert(key, val);
        }
    }
    (main_type, params)
}

fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    if boundary.is_empty() {
        return Vec::new();
    }
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut positions: Vec<usize> = Vec::new();
    let mut start = 0usize;
    while start + delim_bytes.len() <= body.len() {
        if let Some(rel) = find_subslice(&body[start..], delim_bytes) {
            let abs = start + rel;
            let line_start_ok = abs == 0 || body[abs - 1] == b'\n';
            if line_start_ok {
                positions.push(abs);
            }
            start = abs + delim_bytes.len();
        } else {
            break;
        }
    }
    let mut parts = Vec::new();
    for idx in 0..positions.len() {
        let mut p_start = positions[idx] + delim_bytes.len();
        if body[p_start..].starts_with(b"--") {
            break;
        }
        if body[p_start..].starts_with(b"\r\n") {
            p_start += 2;
        } else if body[p_start..].starts_with(b"\n") {
            p_start += 1;
        } else {
            continue;
        }
        let mut p_end = if idx + 1 < positions.len() {
            positions[idx + 1]
        } else {
            body.len()
        };
        if p_end >= 2 && &body[p_end - 2..p_end] == b"\r\n" {
            p_end -= 2;
        } else if p_end >= 1 && body[p_end - 1] == b'\n' {
            p_end -= 1;
        }
        if p_start <= p_end {
            parts.push(&body[p_start..p_end]);
        }
    }
    parts
}

fn extract_body_parts(raw: &[u8], plain: &mut Vec<String>, html: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return;
    }
    let (hdr_bytes, body_bytes) = split_headers_and_body(raw);
    let headers = parse_headers(hdr_bytes);

    let disposition = headers
        .get("content-disposition")
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();
    let (content_type, ct_params) = parse_content_type(headers.get("content-type").map(String::as_str));

    if disposition == "attachment" || content_type == "message/rfc822" {
        return;
    }
    if content_type.starts_with("multipart/") {
        if let Some(boundary) = ct_params.get("boundary") {
            for part in split_multipart(body_bytes, boundary) {
                extract_body_parts(part, plain, html, depth + 1);
            }
        }
        return;
    }
    if content_type != "text/plain" && content_type != "text/html" {
        return;
    }

    let transfer_encoding = headers
        .get("content-transfer-encoding")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let decoded_bytes = match transfer_encoding.as_str() {
        "base64" => decode_base64_lenient(body_bytes),
        "quoted-printable" => decode_quoted_printable(body_bytes, false),
        _ => body_bytes.to_vec(),
    };
    let charset = ct_params.get("charset").map(String::as_str);
    let text = decode_bytes_with_charset(&decoded_bytes, charset);

    if content_type == "text/plain" {
        let cleaned = sanitize_email_text(&text);
        if !cleaned.is_empty() {
            plain.push(cleaned);
        }
    } else {
        let parsed = html_to_text(&text);
        if !parsed.is_empty() {
            html.push(parsed);
        }
    }
}

pub fn parse_rfc822_message(
    raw: &[u8],
    message_id: &str,
    account_id: &str,
    internal_date: Option<&str>,
) -> EmailMessage {
    let (hdr_bytes, _) = split_headers_and_body(raw);
    let headers = parse_headers(hdr_bytes);
    let sender = headers
        .get("from")
        .map(|v| decode_rfc2047_header(v))
        .unwrap_or_default();
    let subject = headers
        .get("subject")
        .map(|v| decode_rfc2047_header(v))
        .unwrap_or_default();
    let mut plain = Vec::new();
    let mut html = Vec::new();
    extract_body_parts(raw, &mut plain, &mut html, 0);
    let combined = if !plain.is_empty() {
        plain.join("\n")
    } else {
        html.join("\n")
    };
    let body: String = combined.chars().take(MAX_BODY_CHARS).collect();
    let received_at = match internal_date {
        Some(d) => parse_email_date(Some(d)),
        None => parse_email_date(headers.get("date").map(String::as_str)),
    };
    EmailMessage {
        message_id: message_id.to_string(),
        account_id: account_id.to_string(),
        sender,
        subject,
        body,
        received_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multipart_and_html_only_emails() {
        let raw = concat!(
            "From: =?UTF-8?B?T3BlbkFJ?= <noreply@tm.openai.com>\r\n",
            "Subject: =?UTF-8?Q?Your_code_is_482910?=\r\n",
            "Date: Sat, 06 Dec 2026 12:00:00 +0000\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
            "<html><head><style>.hide{display:none}</style></head>",
            "<body><p>Your verification code is <b>482910</b>&nbsp;valid for 10 min.</p></body></html>"
        );
        let msg = parse_rfc822_message(raw.as_bytes(), "101", "mail", None);
        assert_eq!(msg.sender, "OpenAI <noreply@tm.openai.com>");
        assert_eq!(msg.subject, "Your code is 482910");
        assert!(msg.body.contains("482910"));
        assert!(!msg.body.contains("display:none"));
        assert_eq!(msg.received_at.as_deref(), Some("2026-12-06T12:00:00+00:00"));
    }

    #[test]
    fn parses_imap_internaldate_with_negative_zero_tz() {
        assert_eq!(
            parse_email_date(Some("06-Dec-2026 15:30:45 -0000")).as_deref(),
            Some("2026-12-06T15:30:45+00:00")
        );
    }
}
