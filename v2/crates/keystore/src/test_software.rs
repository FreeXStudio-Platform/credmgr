//! The test `DeviceKey` backend (`BackendId::TestSoftware`, design 29 R8). Feature `test-utils` only: it is
//! the software fake the conformance suite and the broker's tests run in local-fast and PR, never a tier a
//! person is offered (29 §3.2 *Recommended*: no production software `DeviceKey`).
//!
//! It reports `production: false`, `tier: file`, `presence: none`. Its keys live in memory for the life of
//! the instance; a handle is `instance tag (16) ‖ purpose (1) ‖ index (4)`, so a handle from another instance
//! is `WrongDevice` and a cut one is `Malformed`. Unlike the Secure Enclave it does hold P-256 scalars in Rust
//! (`ephemeral` and `ecdh`), which is acceptable only because it never ships.
//!
//! Prompts are simulated: `sign` with a `Presence` key and `ecdh` with a `Wrap` key count one prompt (R4), and
//! [`TestSoftwareDeviceKey::dismiss_next_prompt`] makes the next one answer as dismissed or timed out.
//!
//! [`TestSoftwareDeviceKey::unavailable`] stands for a machine whose chip or helper is gone: its probe says
//! `available: false` with no purposes, and every operation answers `Unavailable` (the conformance suite's
//! `dk_absent_backend_refuses`: a refusal, never a key, a signature or a shared secret made up in its place).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::point::AffineCoordinates;
use rand_core::{OsRng, RngCore};
use secrecy::SecretBox;

use crate::device::{
    BackendId, DeviceKey, DeviceKeyError, DeviceProbe, Enrolled, KeyHandle, KeyPurpose,
    PresenceKind, PublicKey, Tier,
};

const TAG_LEN: usize = 16;
const BLOB_LEN: usize = TAG_LEN + 1 + 4;

/// How the next simulated prompt answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestPrompt {
    /// The person approves (the default).
    Approve,
    /// The person dismisses it.
    Dismiss,
    /// Nobody answers before the timeout; counted as a dismissal (R5).
    TimeOut,
}

/// The test backend. See the module doc.
pub struct TestSoftwareDeviceKey {
    tag: [u8; TAG_LEN],
    purposes: Vec<KeyPurpose>,
    keys: Mutex<Vec<(KeyPurpose, SigningKey)>>,
    next_prompt: Mutex<TestPrompt>,
    prompts: AtomicU64,
    fail_self_test: bool,
    available: bool,
}

impl std::fmt::Debug for TestSoftwareDeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestSoftwareDeviceKey")
            .field("purposes", &self.purposes)
            .field("prompts", &self.prompts.load(Ordering::SeqCst))
            .finish()
    }
}

impl Default for TestSoftwareDeviceKey {
    fn default() -> Self {
        Self::new()
    }
}

impl TestSoftwareDeviceKey {
    /// Presence and wrap keys, as the Secure Enclave offers before F03.
    pub fn new() -> Self {
        Self::with_purposes(vec![KeyPurpose::Presence, KeyPurpose::Wrap])
    }

    pub fn with_purposes(purposes: Vec<KeyPurpose>) -> Self {
        let mut tag = [0u8; TAG_LEN];
        OsRng.fill_bytes(&mut tag);
        TestSoftwareDeviceKey {
            tag,
            purposes,
            keys: Mutex::new(Vec::new()),
            next_prompt: Mutex::new(TestPrompt::Approve),
            prompts: AtomicU64::new(0),
            fail_self_test: false,
            available: true,
        }
    }

    /// A backend that is not on this machine now (the chip, the helper or the service is gone). See the module
    /// doc.
    pub fn unavailable() -> Self {
        TestSoftwareDeviceKey {
            available: false,
            ..Self::with_purposes(Vec::new())
        }
    }

    fn present(&self) -> Result<(), DeviceKeyError> {
        if self.available {
            Ok(())
        } else {
            Err(DeviceKeyError::Unavailable(
                "the test backend stands for a machine without its device key".into(),
            ))
        }
    }

    /// A backend whose `ephemeral` answers the same point and secret every time: the start-up probe's
    /// self-test must report it `failed` (R18 step 2).
    pub fn failing_self_test() -> Self {
        TestSoftwareDeviceKey {
            fail_self_test: true,
            ..Self::new()
        }
    }

    /// The next simulated prompt answers this way; later ones approve again.
    pub fn dismiss_next_prompt(&self, how: TestPrompt) {
        *self.next_prompt.lock().unwrap_or_else(|p| p.into_inner()) = how;
    }

    /// How many prompts this instance has shown.
    pub fn prompts(&self) -> u64 {
        self.prompts.load(Ordering::SeqCst)
    }

    fn prompt(&self) -> Result<(), DeviceKeyError> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        let mut next = self.next_prompt.lock().unwrap_or_else(|p| p.into_inner());
        let how = std::mem::replace(&mut *next, TestPrompt::Approve);
        match how {
            TestPrompt::Approve => Ok(()),
            TestPrompt::Dismiss | TestPrompt::TimeOut => Err(DeviceKeyError::Cancelled),
        }
    }

    fn key(&self, handle: &KeyHandle) -> Result<(KeyPurpose, SigningKey), DeviceKeyError> {
        if handle.backend != BackendId::TestSoftware {
            return Err(DeviceKeyError::WrongDevice);
        }
        if handle.blob.len() != BLOB_LEN {
            return Err(DeviceKeyError::Malformed(
                "the handle has the wrong length".into(),
            ));
        }
        if handle.blob[..TAG_LEN] != self.tag {
            return Err(DeviceKeyError::WrongDevice);
        }
        let purpose = match handle.blob[TAG_LEN] {
            0 => KeyPurpose::Presence,
            1 => KeyPurpose::Wrap,
            2 => KeyPurpose::MachineSeal,
            _ => return Err(DeviceKeyError::Malformed("unknown key purpose".into())),
        };
        let mut index = [0u8; 4];
        index.copy_from_slice(&handle.blob[TAG_LEN + 1..]);
        let keys = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        match keys.get(u32::from_be_bytes(index) as usize) {
            Some((p, k)) if *p == purpose => Ok((purpose, k.clone())),
            _ => Err(DeviceKeyError::WrongDevice),
        }
    }
}

fn public_of(key: &SigningKey) -> PublicKey {
    let point = key.verifying_key().to_encoded_point(false);
    PublicKey::from_slice(point.as_bytes()).expect("an uncompressed P-256 point is 65 bytes")
}

fn shared_x(secret: &SigningKey, peer: &PublicKey) -> Result<SecretBox<[u8; 32]>, DeviceKeyError> {
    let peer = p256::PublicKey::from_sec1_bytes(peer.as_bytes())
        .map_err(|_| DeviceKeyError::Malformed("the peer is not a P-256 point".into()))?;
    let scalar = secret.as_nonzero_scalar();
    let shared = (peer.to_projective() * **scalar).to_affine();
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared.x());
    Ok(SecretBox::new(Box::new(out)))
}

impl DeviceKey for TestSoftwareDeviceKey {
    fn backend(&self) -> BackendId {
        BackendId::TestSoftware
    }

    fn probe(&self) -> Result<DeviceProbe, DeviceKeyError> {
        Ok(DeviceProbe {
            backend: BackendId::TestSoftware,
            tier: Tier::File,
            available: self.available,
            production: false,
            presence: PresenceKind::None,
            purposes: self.purposes.clone(),
        })
    }

    fn enrol(&self, purpose: KeyPurpose) -> Result<Enrolled, DeviceKeyError> {
        self.present()?;
        if !self.purposes.contains(&purpose) {
            return Err(DeviceKeyError::Unsupported(
                "this backend was not given that purpose",
            ));
        }
        let key = SigningKey::random(&mut OsRng);
        let public = public_of(&key);
        let mut keys = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        let index = u32::try_from(keys.len()).map_err(|_| DeviceKeyError::Failed("full".into()))?;
        keys.push((purpose, key));
        let mut blob = Vec::with_capacity(BLOB_LEN);
        blob.extend_from_slice(&self.tag);
        blob.push(match purpose {
            KeyPurpose::Presence => 0,
            KeyPurpose::Wrap => 1,
            KeyPurpose::MachineSeal => 2,
        });
        blob.extend_from_slice(&index.to_be_bytes());
        Ok(Enrolled {
            handle: KeyHandle {
                backend: BackendId::TestSoftware,
                blob,
            },
            public,
        })
    }

    fn sign(
        &self,
        key: &KeyHandle,
        digest: &[u8; 32],
        _reason: &str,
    ) -> Result<[u8; 64], DeviceKeyError> {
        self.present()?;
        let (purpose, key) = self.key(key)?;
        if purpose != KeyPurpose::Presence {
            return Err(DeviceKeyError::Unsupported("only a presence key signs"));
        }
        self.prompt()?;
        // The helper's CryptoKit signs SHA-256 of the message it is given; so does `Signer` here, and
        // `credmgr_core::presence::verify` checks exactly that.
        let sig: Signature = key.sign(digest);
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        Ok(out)
    }

    fn ecdh(
        &self,
        key: &KeyHandle,
        peer: &PublicKey,
        _reason: &str,
    ) -> Result<SecretBox<[u8; 32]>, DeviceKeyError> {
        self.present()?;
        let (purpose, key) = self.key(key)?;
        match purpose {
            KeyPurpose::Presence => {
                return Err(DeviceKeyError::Unsupported(
                    "a presence key does no key agreement",
                ))
            }
            KeyPurpose::Wrap => self.prompt()?,
            KeyPurpose::MachineSeal => {}
        }
        shared_x(&key, peer)
    }

    fn ephemeral(
        &self,
        peer: &PublicKey,
    ) -> Result<(PublicKey, SecretBox<[u8; 32]>), DeviceKeyError> {
        self.present()?;
        let throwaway = if self.fail_self_test {
            SigningKey::from_bytes(&[0x11u8; 32].into()).expect("a fixed valid scalar")
        } else {
            SigningKey::random(&mut OsRng)
        };
        let shared = shared_x(&throwaway, peer)?;
        Ok((public_of(&throwaway), shared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn the_test_backend_is_never_production() {
        let d = TestSoftwareDeviceKey::new();
        let p = d.probe().unwrap();
        assert!(!p.production);
        assert_eq!(p.tier, Tier::File);
        assert_eq!(p.presence, PresenceKind::None);
        assert_eq!(BackendId::TestSoftware.as_str(), "test-software");
    }

    #[test]
    fn ecies_halves_agree() {
        let d = TestSoftwareDeviceKey::new();
        let k = d.enrol(KeyPurpose::Wrap).unwrap();
        let (eph, a) = d.ephemeral(&k.public).unwrap();
        let b = d.ecdh(&k.handle, &eph, "t").unwrap();
        assert_eq!(a.expose_secret(), b.expose_secret());
        assert_eq!(d.prompts(), 1);
    }
}
