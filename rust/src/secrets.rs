// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Zeroize-on-drop, non-Debug-leaking wrappers for sensitive material in RAM.

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Raw secret bytes wiped from memory on drop and redacted in Debug/Display.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_slice(slice: &[u8]) -> Self {
        Self(Zeroizing::new(slice.to_vec()))
    }

    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for SecretBytes {}

/// Secret UTF-8 string (password, token, OTP, PAN) wiped from RAM on drop.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretString {}

/// Fixed 32-byte vault master key wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    /// Derive the exact 32-byte key layout used by Python `storage.py`:
    /// `key[:32].ljust(32, b"0")`.
    pub fn from_raw_padded(raw: &[u8]) -> Self {
        let mut buf = [b'0'; 32];
        let copy_len = raw.len().min(32);
        buf[..copy_len].copy_from_slice(&raw[..copy_len]);
        Self(buf)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Wrapper for payment card primary account numbers (PANs); zeroized on drop.
#[derive(Clone)]
pub struct SecretPan(SecretString);

impl SecretPan {
    pub fn new(value: String) -> Self {
        Self(SecretString::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    pub fn digits_only(&self) -> SecretString {
        let digits: String = self
            .0
            .expose()
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        SecretString::new(digits)
    }
}

impl fmt::Debug for SecretPan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPan([REDACTED])")
    }
}

/// Wrapper for transient OTP/verification codes; zeroized on drop.
#[derive(Clone)]
pub struct SecretOtp(SecretString);

impl SecretOtp {
    pub fn new(value: String) -> Self {
        Self(SecretString::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for SecretOtp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretOtp([REDACTED])")
    }
}

/// Constant-time comparison of two UTF-8 hex digests or secret strings.
pub fn ct_eq_str(left: &str, right: &str) -> bool {
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_wrappers_never_leak_in_debug_or_display() {
        let bytes = SecretBytes::from_slice(b"top-secret-master-key");
        let text = SecretString::new("s3cr3t-p@ssword".to_string());
        let pan = SecretPan::new("4111111111114242".to_string());
        let otp = SecretOtp::new("987654".to_string());
        let key = SecretKey::from_raw_padded(b"0123456789abcdef0123456789abcdef");

        assert!(!format!("{bytes:?}").contains("top-secret"));
        assert!(!format!("{bytes}").contains("top-secret"));
        assert!(!format!("{text:?}").contains("s3cr3t"));
        assert!(!format!("{text}").contains("s3cr3t"));
        assert!(!format!("{pan:?}").contains("4111"));
        assert!(!format!("{otp:?}").contains("987654"));
        assert!(!format!("{key:?}").contains("012345"));
    }
}
