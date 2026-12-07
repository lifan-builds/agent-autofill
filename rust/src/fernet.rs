// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

//! Exact Python `cryptography.fernet.Fernet` wire-compatible implementation.
//!
//! Wire format (before URL-safe Base64 encoding with standard padding):
//! `version (0x80) || timestamp (u64 BE) || iv (16B) || AES-128-CBC-PKCS7(pt) || HMAC-SHA256(32B)`
//!
//! Signing key is `key[0..16]`; encryption key is `key[16..32]`.
//! Both keys and decrypted plaintext buffers are wrapped in `Zeroizing` and wiped on drop.

use aes::Aes128;
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::BrokerError;
use crate::secrets::SecretKey;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const FERNET_VERSION: u8 = 0x80;
const MIN_TOKEN_BYTES: usize = 1 + 8 + 16 + 16 + 32; // version + ts + iv + >=1 block + hmac

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FernetCipher {
    signing_key: [u8; 16],
    encryption_key: [u8; 16],
}

impl std::fmt::Debug for FernetCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FernetCipher([REDACTED])")
    }
}

impl FernetCipher {
    /// Construct a cipher matching Python `Fernet(base64.urlsafe_b64encode(key[:32].ljust(32, b"0")))`.
    pub fn from_raw_key(raw: &[u8]) -> Self {
        let key = SecretKey::from_raw_padded(raw);
        let bytes = key.expose();
        let mut signing_key = [0u8; 16];
        let mut encryption_key = [0u8; 16];
        signing_key.copy_from_slice(&bytes[..16]);
        encryption_key.copy_from_slice(&bytes[16..32]);
        Self {
            signing_key,
            encryption_key,
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, BrokerError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BrokerError::Storage("system clock before unix epoch".into()))?
            .as_secs();
        let mut iv = [0u8; 16];
        OsRng.fill_bytes(&mut iv);
        self.encrypt_with_parts(plaintext, timestamp, iv)
    }

    pub fn encrypt_with_parts(
        &self,
        plaintext: &[u8],
        timestamp: u64,
        iv: [u8; 16],
    ) -> Result<String, BrokerError> {
        let pad_len = 16 - (plaintext.len() % 16);
        let ct_len = plaintext.len() + pad_len;
        let mut buf = Zeroizing::new(vec![0u8; ct_len]);
        buf[..plaintext.len()].copy_from_slice(plaintext);

        let ciphertext = Aes128CbcEnc::new(&self.encryption_key.into(), &iv.into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .map_err(|_| BrokerError::Storage("encryption padding error".into()))?;

        let mut token = Vec::with_capacity(1 + 8 + 16 + ciphertext.len() + 32);
        token.push(FERNET_VERSION);
        token.extend_from_slice(&timestamp.to_be_bytes());
        token.extend_from_slice(&iv);
        token.extend_from_slice(ciphertext);

        let mut mac = HmacSha256::new_from_slice(&self.signing_key)
            .map_err(|_| BrokerError::Storage("invalid hmac key".into()))?;
        mac.update(&token);
        let tag = mac.finalize().into_bytes();
        token.extend_from_slice(&tag);

        Ok(URL_SAFE.encode(&token))
    }

    /// Authenticate (constant-time HMAC-SHA256) and decrypt into a zeroize-on-drop buffer.
    pub fn decrypt(&self, envelope: &str) -> Result<Zeroizing<Vec<u8>>, BrokerError> {
        let raw = URL_SAFE
            .decode(envelope.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(envelope.as_bytes()))
            .map_err(|_| BrokerError::Storage("store integrity check failed".into()))?;

        if raw.len() < MIN_TOKEN_BYTES {
            return Err(BrokerError::Storage("store integrity check failed".into()));
        }
        if raw[0] != FERNET_VERSION {
            return Err(BrokerError::Storage("store integrity check failed".into()));
        }

        let payload_len = raw.len() - 32;
        let payload = &raw[..payload_len];
        let tag = &raw[payload_len..];

        let mut mac = HmacSha256::new_from_slice(&self.signing_key)
            .map_err(|_| BrokerError::Storage("store integrity check failed".into()))?;
        mac.update(payload);
        // Constant-time MAC verification before touching AES-CBC (encrypt-then-MAC).
        mac.verify_slice(tag)
            .map_err(|_| BrokerError::Storage("store integrity check failed".into()))?;

        let iv = &payload[9..25];
        let ciphertext = &payload[25..];
        if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
            return Err(BrokerError::Storage("store integrity check failed".into()));
        }

        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(iv);

        let pt_slice = Aes128CbcDec::new(&self.encryption_key.into(), &iv_arr.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| BrokerError::Storage("store integrity check failed".into()))?;
        let pt_len = pt_slice.len();
        buf.truncate(pt_len);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fernet_roundtrip_and_tamper_detection() {
        let cipher = FernetCipher::from_raw_key(b"k".repeat(32).as_slice());
        let token = cipher.encrypt(b"{\"hello\":\"world\"}").unwrap();
        let pt = cipher.decrypt(&token).unwrap();
        assert_eq!(pt.as_slice(), b"{\"hello\":\"world\"}");

        // Wrong key must fail.
        let wrong = FernetCipher::from_raw_key(b"w".repeat(32).as_slice());
        assert!(wrong.decrypt(&token).is_err());

        // Tampered token must fail MAC check.
        let mut bytes = URL_SAFE.decode(token.as_bytes()).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered = URL_SAFE.encode(bytes);
        assert!(cipher.decrypt(&tampered).is_err());
    }

    #[test]
    fn fernet_short_key_pads_with_ascii_zero_like_python() {
        let short = FernetCipher::from_raw_key(b"short");
        let mut expected = b"short".to_vec();
        expected.resize(32, b'0');
        let padded = FernetCipher::from_raw_key(&expected);

        let token = short
            .encrypt_with_parts(b"compat", 1_700_000_000, [7u8; 16])
            .unwrap();
        let pt = padded.decrypt(&token).unwrap();
        assert_eq!(pt.as_slice(), b"compat");
    }
}
