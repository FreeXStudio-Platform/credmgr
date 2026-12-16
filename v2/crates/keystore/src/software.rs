//! The passphrase wrap of the root key — Argon2id over an operator passphrase. `16 §4.4`: "Always present on
//! every platform" as the escrow wrap, not one of the hardware tiers (see `lib.rs` module doc, ADR-041).
//!
//! One primitive: derive a 32-byte key from the passphrase with a freshly-generated salt via Argon2id, then
//! ChaCha20-Poly1305-seal the root key with that key, storing the salt next to the ciphertext. Tampering with
//! either the payload or its salt fails the same AEAD tag check — there is nothing to distinguish "wrong
//! passphrase" from "corrupted blob", consistent with `credmgr_core`'s "deliberately undifferentiated" AEAD
//! error convention.

#[cfg(feature = "test-utils")]
use std::path::PathBuf;

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

#[cfg(feature = "test-utils")]
use credmgr_paths::StatePaths;

use crate::error::{KeystoreError, Result};
use crate::{KeystoreId, WrappedKey};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

fn derive_key(passphrase: &SecretBox<String>, salt: &[u8]) -> [u8; 32] {
    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        crate::kdf::argon2id_params(),
    );
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.expose_secret().as_bytes(), salt, &mut out)
        .expect("fixed-size salt and output are within Argon2id's bounds");
    out
}

/// `salt || nonce || ciphertext‖tag`, sealed under `derive_key(passphrase, salt)`.
fn seal(passphrase: &SecretBox<String>, plaintext: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut key_bytes = derive_key(passphrase, &salt);
    let key = Key::from_slice(&key_bytes);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new(key);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut buffer)
        .expect("ChaCha20Poly1305 encryption of a small fixed-size payload cannot fail");
    buffer.extend_from_slice(&tag);
    key_bytes.zeroize();

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + buffer.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buffer);
    out
}

fn open(passphrase: &SecretBox<String>, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < SALT_LEN + NONCE_LEN + 16 {
        return Err(KeystoreError::Truncated);
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce_bytes, ct_and_tag) = rest.split_at(NONCE_LEN);

    let mut key_bytes = derive_key(passphrase, salt);
    let key = Key::from_slice(&key_bytes);
    let nonce = Nonce::from_slice(nonce_bytes);

    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let mut buffer = ct.to_vec();
    let tag_array = chacha20poly1305::Tag::from_slice(tag);

    let cipher = ChaCha20Poly1305::new(key);
    let result = cipher.decrypt_in_place_detached(nonce, b"", &mut buffer, tag_array);
    key_bytes.zeroize();
    result.map_err(|_| KeystoreError::AuthenticationFailed)?;
    Ok(buffer)
}

/// Wrap the root key under `passphrase` (`16 §4.4`): Argon2id with a fresh salt, then ChaCha20-Poly1305. The
/// bytes are what `keys/root.wrap.pass` has always held for an unbound vault (`salt ‖ nonce ‖ ct ‖ tag`, 76
/// bytes). A plain function since X06 step 2 (design 29 §8): the passphrase is request-scoped, so nothing holds
/// it between calls.
pub fn wrap_root(passphrase: &SecretBox<String>, root: &SecretBox<[u8; 32]>) -> WrappedKey {
    WrappedKey {
        keystore: KeystoreId::Software,
        bytes: seal(passphrase, root.expose_secret()),
    }
}

/// Open a [`wrap_root`] wrap with `passphrase`. A wrong passphrase and a tampered wrap both fail the same AEAD
/// check, undifferentiated ([`KeystoreError::AuthenticationFailed`]).
pub fn unwrap_root(
    passphrase: &SecretBox<String>,
    wrapped: &WrappedKey,
) -> Result<SecretBox<[u8; 32]>> {
    let mut plaintext = open(passphrase, &wrapped.bytes)?;
    if plaintext.len() != 32 {
        plaintext.zeroize();
        return Err(KeystoreError::Truncated);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&plaintext);
    plaintext.zeroize();
    let boxed = SecretBox::new(Box::new(arr));
    arr.zeroize();
    Ok(boxed)
}

/// The in-memory test fixture's passphrase (feature `test-utils` only, never in a release build): what a
/// `BrokerState` that is not backed by disk unwraps its seeded root key with. It holds the passphrase for the
/// fixture's lifetime and does nothing [`wrap_root`] and [`unwrap_root`] do not.
///
/// Until X06 step 2 this was a `PlatformKeystore` with a sealed counter file of its own; the counter had no
/// caller and was deleted (design 29 R17), and the daemon no longer builds one (its inert placeholder went).
#[cfg(feature = "test-utils")]
pub struct SoftwareKeystore {
    passphrase: SecretBox<String>,
}

#[cfg(feature = "test-utils")]
impl SoftwareKeystore {
    /// `state_dir` is accepted so every fixture's call reads as it always has; nothing is written there any
    /// more (the counter it held is gone, R17).
    pub fn new(passphrase: SecretBox<String>, state_dir: PathBuf) -> Self {
        let _ = state_dir;
        SoftwareKeystore { passphrase }
    }

    /// `<state>/keystore`, where `<state>` is `credmgr_paths::default_state_dir()` (ADR-039) — the one
    /// implementation of the rule (X04), Mac App Store flavour included.
    pub fn default_state_dir() -> PathBuf {
        StatePaths::default_location().keystore_dir()
    }

    /// [`wrap_root`] under this fixture's passphrase.
    pub fn wrap_root(&self, root: &SecretBox<[u8; 32]>) -> WrappedKey {
        wrap_root(&self.passphrase, root)
    }

    /// [`unwrap_root`] under this fixture's passphrase. `reason` is accepted for the call shape the fixtures
    /// use; a passphrase wrap shows no prompt.
    pub fn unwrap_root(&self, wrapped: &WrappedKey, reason: &str) -> Result<SecretBox<[u8; 32]>> {
        let _ = reason;
        unwrap_root(&self.passphrase, wrapped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(p: &str) -> SecretBox<String> {
        SecretBox::new(Box::new(p.to_string()))
    }

    #[test]
    fn wrap_unwrap_round_trips() {
        let root = SecretBox::new(Box::new([42u8; 32]));
        let wrapped = wrap_root(&pass("correct horse battery staple"), &root);
        assert_eq!(wrapped.keystore, KeystoreId::Software);
        assert_eq!(
            wrapped.bytes.len(),
            76,
            "the plain wrap's length never changed"
        );
        let unwrapped = unwrap_root(&pass("correct horse battery staple"), &wrapped).unwrap();
        assert_eq!(unwrapped.expose_secret(), root.expose_secret());
    }

    #[test]
    fn wrong_passphrase_fails_authentication() {
        let root = SecretBox::new(Box::new([42u8; 32]));
        let wrapped = wrap_root(&pass("correct horse battery staple"), &root);
        let err = unwrap_root(&pass("a different passphrase entirely"), &wrapped).unwrap_err();
        assert!(matches!(err, KeystoreError::AuthenticationFailed));
    }

    #[test]
    fn tampered_wrapped_blob_fails_authentication() {
        let root = SecretBox::new(Box::new([42u8; 32]));
        let mut wrapped = wrap_root(&pass("correct horse battery staple"), &root);
        let last = wrapped.bytes.len() - 1;
        wrapped.bytes[last] ^= 0xFF;
        let err = unwrap_root(&pass("correct horse battery staple"), &wrapped).unwrap_err();
        assert!(matches!(err, KeystoreError::AuthenticationFailed));
    }

    #[test]
    fn a_truncated_wrap_is_a_named_error_not_a_panic() {
        let wrapped = WrappedKey {
            keystore: KeystoreId::Software,
            bytes: vec![0; 20],
        };
        let err = unwrap_root(&pass("pw"), &wrapped).unwrap_err();
        assert!(matches!(err, KeystoreError::Truncated));
    }

    #[test]
    fn wrapping_is_nondeterministic() {
        let root = SecretBox::new(Box::new([42u8; 32]));
        let w1 = wrap_root(&pass("correct horse battery staple"), &root);
        let w2 = wrap_root(&pass("correct horse battery staple"), &root);
        assert_ne!(w1.bytes, w2.bytes);
    }
}
