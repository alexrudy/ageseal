//! Value encryption and key wrapping.
//!
//! Each file has a random 64-byte data key (an AES-256-SIV key). The data key
//! is encrypted with age to every recipient and stored in the file's metadata.
//! String values are encrypted with AES-SIV, a deterministic AEAD, using the
//! value's path as associated data. Determinism means an unchanged value
//! always produces the same ciphertext, so git diffs only show values that
//! actually changed. The cost is that equal values at the same path produce
//! equal ciphertexts (revealing "this value did/didn't change"), which git
//! history reveals anyway.

use std::io::{Read, Write};
use std::str::FromStr;

use aes_siv::{KeyInit, siv::Aes256Siv};
use age::secrecy::ExposeSecret;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use zeroize::Zeroizing;

use crate::model::{Result, Seg, display_path, err};

pub const PREFIX: &str = "enc:v1:";
const DOMAIN: &[u8] = b"ageseal v1 value";
const KEY_LEN: usize = 64;
/// AES-SIV accepts at most 126 associated-data components.
const MAX_DEPTH: usize = 100;

pub fn is_encrypted(value: &str) -> bool {
    value.starts_with(PREFIX)
}

pub struct DataKey(Zeroizing<[u8; KEY_LEN]>);

impl DataKey {
    pub fn generate() -> Result<Self> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(&mut k[..]).map_err(|e| err(format!("random number generator failed: {e}")))?;
        Ok(Self(k))
    }

    fn cipher(&self) -> Aes256Siv {
        Aes256Siv::new_from_slice(&self.0[..]).expect("data key is 64 bytes")
    }

    fn headers(path: &[Seg]) -> Result<Vec<Vec<u8>>> {
        if path.len() > MAX_DEPTH {
            return Err(err(format!("{}: nested too deeply", display_path(path))));
        }
        let mut h = Vec::with_capacity(path.len() + 1);
        h.push(DOMAIN.to_vec());
        h.extend(path.iter().map(Seg::encode));
        Ok(h)
    }

    pub fn encrypt_value(&self, path: &[Seg], plaintext: &str) -> Result<String> {
        let ct = self
            .cipher()
            .encrypt(Self::headers(path)?, plaintext.as_bytes())
            .map_err(|_| err(format!("{}: encryption failed", display_path(path))))?;
        Ok(format!("{PREFIX}{}", B64.encode(ct)))
    }

    pub fn decrypt_value(&self, path: &[Seg], value: &str) -> Result<String> {
        let p = display_path(path);
        let b64 = value
            .strip_prefix(PREFIX)
            .ok_or_else(|| err(format!("{p}: not an encrypted value")))?;
        let ct = B64
            .decode(b64)
            .map_err(|_| err(format!("{p}: malformed encrypted value")))?;
        let pt = self.cipher().decrypt(Self::headers(path)?, &ct).map_err(|_| {
            err(format!(
                "{p}: decryption failed (value was modified, copied from another key or file, \
                 or encrypted with a different data key)"
            ))
        })?;
        String::from_utf8(pt).map_err(|_| err(format!("{p}: decrypted value is not UTF-8")))
    }

    /// Encrypt the data key to every recipient; returns base64 of the age file.
    pub fn wrap(&self, recipients: &[String]) -> Result<String> {
        let rs = recipients
            .iter()
            .map(|r| parse_recipient(r))
            .collect::<Result<Vec<_>>>()?;
        let enc = age::Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|e| err(format!("wrapping data key: {e}")))?;
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out)?;
        w.write_all(&self.0[..])?;
        w.finish()?;
        Ok(B64.encode(out))
    }

    pub fn unwrap(wrapped: &str, ids: &Identities) -> Result<Self> {
        let ct = B64
            .decode(wrapped.trim())
            .map_err(|_| err("metadata key is not valid base64"))?;
        let dec = age::Decryptor::new(&ct[..]).map_err(|e| err(format!("metadata key: {e}")))?;
        let mut r = dec
            .decrypt(ids.0.iter().map(|i| i as &dyn age::Identity))
            .map_err(|e| {
                err(format!(
                    "cannot unwrap the file's data key with your identity ({e}); \
                     is your public key one of the file's recipients?"
                ))
            })?;
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        r.read_exact(&mut k[..])?;
        let mut extra = [0u8; 1];
        if r.read(&mut extra)? != 0 {
            return Err(err("metadata key has the wrong length"));
        }
        Ok(Self(k))
    }
}

/// The user's age PQ identities (secret keys).
pub struct Identities(Vec<age::pq::Identity>);

impl Identities {
    /// Parse an age identity file: one AGE-SECRET-KEY-1... per line, `#` comments.
    pub fn parse(text: &str) -> Result<Self> {
        let mut ids = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let id = age::pq::Identity::from_str(line)
                .map_err(|e| err(format!("identity line {}: {e}", n + 1)))?;
            ids.push(id);
        }
        if ids.is_empty() {
            return Err(err("identity file contains no keys"));
        }
        Ok(Self(ids))
    }

    pub fn recipients(&self) -> Vec<String> {
        self.0.iter().map(|i| i.to_public().to_string()).collect()
    }
}

/// Public keys from a key file: each line is either a public key or a secret
/// identity (as written by `keygen`), from which the public key is derived.
/// Errors never quote the line, since it may hold a secret.
pub fn recipients_from_file(text: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(id) = age::pq::Identity::from_str(line) {
            out.push(id.to_public().to_string());
        } else if parse_recipient(line).is_ok() {
            out.push(line.to_string());
        } else {
            return Err(err(format!("line {}: not an age public key or identity", n + 1)));
        }
    }
    if out.is_empty() {
        return Err(err("file contains no keys"));
    }
    Ok(out)
}

/// Returns (secret key, public key).
pub fn generate_identity() -> (String, String) {
    let id = age::pq::Identity::generate();
    (
        id.to_string().expose_secret().to_string(),
        id.to_public().to_string(),
    )
}

pub fn validate_recipient(r: &str) -> Result<()> {
    parse_recipient(r).map(|_| ())
}

fn parse_recipient(r: &str) -> Result<age::pq::Recipient> {
    age::pq::Recipient::from_str(r).map_err(|e| err(format!("invalid recipient {r:?}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(k: &str) -> Vec<Seg> {
        vec![Seg::Key(k.into())]
    }

    #[test]
    fn deterministic_and_path_bound() {
        let k = DataKey::generate().unwrap();
        let a = k.encrypt_value(&path("A"), "secret").unwrap();
        assert_eq!(a, k.encrypt_value(&path("A"), "secret").unwrap());
        assert_ne!(a, k.encrypt_value(&path("B"), "secret").unwrap());
        assert_eq!(k.decrypt_value(&path("A"), &a).unwrap(), "secret");
        assert!(k.decrypt_value(&path("B"), &a).is_err());
        let other = DataKey::generate().unwrap();
        assert!(other.decrypt_value(&path("A"), &a).is_err());
    }

    #[test]
    fn wrap_unwrap() {
        let (sk, pk) = generate_identity();
        let ids = Identities::parse(&sk).unwrap();
        assert_eq!(ids.recipients(), vec![pk.clone()]);
        let k = DataKey::generate().unwrap();
        let w = k.wrap(&[pk]).unwrap();
        let k2 = DataKey::unwrap(&w, &ids).unwrap();
        assert_eq!(&k.0[..], &k2.0[..]);
        let (sk3, _) = generate_identity();
        assert!(DataKey::unwrap(&w, &Identities::parse(&sk3).unwrap()).is_err());
    }
}
