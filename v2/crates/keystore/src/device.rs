//! `DeviceKey` — a non-exportable P-256 key held by this machine (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`
//! §3.2, register row X06).
//!
//! One trait for every chip that can hold such a key: the Secure Enclave today
//! ([`crate::secure_enclave::SecureEnclaveDeviceKey`], over the `credmgr-presence` helper), a TPM 2.0 or the
//! Windows Platform Crypto Provider later (`2.1`). The broker and the command line ask for what they need
//! (probe, enrol, sign, ECDH, an ephemeral ECDH) and never name the helper or the chip.
//!
//! What this trait never does: decide whether a person was present. A backend produces a P-256 signature;
//! `credmgr_core::presence::verify` checks it against an enrolled public key (R3). And it never hands a secret
//! P-256 scalar to Rust: the ephemeral half of an ECIES seal runs inside the backend (`core/src/presence.rs`,
//! RUSTSEC-2026-0387).

use std::fmt;

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

use credmgr_core::presence::PUBLIC_LEN;

/// Stable wire names of the device-key backends. The first is the string `keys/root.wrap.se` already carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendId {
    /// `"macos-secure-enclave"` — the Secure Enclave through the `credmgr-presence` helper (ADR-098).
    MacosSecureEnclave,
    /// `"linux-tpm2"` — planned for `2.1` (register X11).
    LinuxTpm2,
    /// `"windows-pcp"` — planned for `2.1` (register X12).
    WindowsPcp,
    /// `"test-software"` — [`crate::test_software::TestSoftwareDeviceKey`]; feature `test-utils` only, never in a
    /// release build (R8).
    #[cfg(feature = "test-utils")]
    TestSoftware,
}

impl BackendId {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            BackendId::MacosSecureEnclave => "macos-secure-enclave",
            BackendId::LinuxTpm2 => "linux-tpm2",
            BackendId::WindowsPcp => "windows-pcp",
            #[cfg(feature = "test-utils")]
            BackendId::TestSoftware => "test-software",
        }
    }

    /// `None` for a name this build does not know: callers fail closed (R22).
    pub fn parse(s: &str) -> Option<BackendId> {
        match s {
            "macos-secure-enclave" => Some(BackendId::MacosSecureEnclave),
            "linux-tpm2" => Some(BackendId::LinuxTpm2),
            "windows-pcp" => Some(BackendId::WindowsPcp),
            #[cfg(feature = "test-utils")]
            "test-software" => Some(BackendId::TestSoftware),
            _ => None,
        }
    }
}

/// What the person is told about where a key or a counter lives. Ordered strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// `"hardware"`: a non-exportable key inside a chip on this machine.
    Hardware,
    /// `"os-protected"`: an OS store bound to this user's login (keychain, DPAPI, Secret Service).
    OsProtected,
    /// `"file"`: a key or counter in a file in the state folder.
    File,
}

impl Tier {
    /// The wire name (`keystore.status`).
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Hardware => "hardware",
            Tier::OsProtected => "os-protected",
            Tier::File => "file",
        }
    }
}

/// Which kind of key; the access policy follows from it and is not a separate knob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    /// Signs presence proofs; every use asks for the person (biometric or device password).
    Presence,
    /// The Touch ID unlock wrap; every ECDH asks for the person.
    Wrap,
    /// Seals the passphrase wrap to this machine; no prompt; usable only on this machine (F03, planned).
    MachineSeal,
}

/// Opaque, persistable, device-bound. Not secret, but useless off the machine that made it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyHandle {
    pub backend: BackendId,
    pub blob: Vec<u8>,
}

/// R6: the blob is never printed, only its length.
impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHandle")
            .field("backend", &self.backend)
            .field("blob_len", &self.blob.len())
            .finish()
    }
}

/// A SEC1 uncompressed P-256 point (`0x04 ‖ x ‖ y`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; PUBLIC_LEN]);

impl PublicKey {
    /// `None` unless `bytes` is exactly 65 bytes long. Whether the point is on the curve is the verifier's
    /// business (`credmgr_core::presence::verify`), not this type's.
    pub fn from_slice(bytes: &[u8]) -> Option<PublicKey> {
        <[u8; PUBLIC_LEN]>::try_from(bytes).ok().map(PublicKey)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_LEN] {
        &self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(16);
        for b in &self.0[1..9] {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        write!(f, "PublicKey({s}…)")
    }
}

/// How a backend asks for the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceKind {
    /// A biometric sensor (`kind`: `touchid`, `faceid`, `other`); `password` says a device password is also set,
    /// so the prompt can fall back to it.
    Biometric { kind: String, password: bool },
    /// No biometric, but a device password the prompt asks for.
    Password,
    /// Nothing that can ask for the person.
    None,
}

/// What a backend says about this machine. Never prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    pub backend: BackendId,
    pub tier: Tier,
    /// The chip is there and answers.
    pub available: bool,
    /// `false` for an unattended test helper or the test backend: it signs without asking anyone.
    pub production: bool,
    pub presence: PresenceKind,
    /// Which [`DeviceKey::enrol`] purposes this machine can satisfy.
    pub purposes: Vec<KeyPurpose>,
}

/// A freshly created key: its handle and its public point.
#[derive(Clone, PartialEq, Eq)]
pub struct Enrolled {
    pub handle: KeyHandle,
    pub public: PublicKey,
}

/// R6: the handle's blob is never printed.
impl fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolled")
            .field("handle", &self.handle)
            .field("public", &self.public)
            .finish()
    }
}

/// A non-exportable P-256 key on this machine (29 §3.2).
///
/// R4: `probe`, `enrol` and `ephemeral` never show a prompt; `sign` with a `Presence` key and `ecdh` with a
/// `Wrap` key show one every time; `ecdh` with a `MachineSeal` key never does. Every call blocks until the
/// backend answers (a Windows Hello backend blocks on its asynchronous API).
pub trait DeviceKey: Send + Sync {
    fn backend(&self) -> BackendId;
    /// Never prompts. Cheap enough to run at every broker start.
    fn probe(&self) -> Result<DeviceProbe, DeviceKeyError>;
    /// Create a key. Never prompts.
    fn enrol(&self, purpose: KeyPurpose) -> Result<Enrolled, DeviceKeyError>;
    /// ECDSA P-256 over a 32-byte digest, raw `r ‖ s`. Prompts for `Presence` keys; `reason` is the sentence
    /// the prompt shows.
    fn sign(
        &self,
        key: &KeyHandle,
        digest: &[u8; 32],
        reason: &str,
    ) -> Result<[u8; 64], DeviceKeyError>;
    /// The raw ECDH x-coordinate with `peer`. Prompts for `Wrap` keys; never for `MachineSeal` keys.
    fn ecdh(
        &self,
        key: &KeyHandle,
        peer: &PublicKey,
        reason: &str,
    ) -> Result<SecretBox<[u8; 32]>, DeviceKeyError>;
    /// A throwaway key does ECDH against `peer` and is dropped. Never prompts.
    fn ephemeral(
        &self,
        peer: &PublicKey,
    ) -> Result<(PublicKey, SecretBox<[u8; 32]>), DeviceKeyError>;
}

/// Why a device-key operation failed. R6: no variant carries a blob or a shared secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceKeyError {
    /// No backend, no helper, no chip, or a helper that is not the production variant.
    Unavailable(String),
    /// This backend cannot do this operation or purpose.
    Unsupported(&'static str),
    /// The person dismissed the prompt, or it timed out (counted as a dismissal, ADR-148 addendum).
    Cancelled,
    /// The OS locked biometry after failures.
    LockedOut,
    /// The handle was made on another machine or by another backend, or the key is gone.
    WrongDevice,
    /// A handle, point or reply that does not parse.
    Malformed(String),
    /// Anything else the backend reported.
    Failed(String),
}

impl DeviceKeyError {
    /// A stable word for logs and answers.
    pub fn code(&self) -> &'static str {
        match self {
            DeviceKeyError::Unavailable(_) => "unavailable",
            DeviceKeyError::Unsupported(_) => "unsupported",
            DeviceKeyError::Cancelled => "cancelled",
            DeviceKeyError::LockedOut => "locked_out",
            DeviceKeyError::WrongDevice => "wrong_device",
            DeviceKeyError::Malformed(_) => "malformed",
            DeviceKeyError::Failed(_) => "failed",
        }
    }
}

impl fmt::Display for DeviceKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceKeyError::Unavailable(why) => write!(f, "the device key is not available: {why}"),
            DeviceKeyError::Unsupported(what) => {
                write!(f, "the device key backend cannot do this: {what}")
            }
            DeviceKeyError::Cancelled => write!(f, "the prompt was dismissed or timed out"),
            DeviceKeyError::LockedOut => write!(f, "biometry is locked out after failed attempts"),
            DeviceKeyError::WrongDevice => {
                write!(f, "the key was made on another machine, or it is gone")
            }
            DeviceKeyError::Malformed(why) => {
                write!(f, "the device key answer is malformed: {why}")
            }
            DeviceKeyError::Failed(why) => write!(f, "the device key backend failed: {why}"),
        }
    }
}

impl std::error::Error for DeviceKeyError {}

/// R8: a release build refuses to enrol a presence key or a Touch ID wrap made by a backend whose probe says
/// `production: false` (the test backend, the unattended test helper), as `Helper::locate` already refuses a
/// non-production helper in a release build. `release_build` is `cfg!(not(debug_assertions))` at the call site;
/// it is a parameter so the rule is tested in every build.
pub fn enrolment_allowed(probe: &DeviceProbe, release_build: bool) -> Result<(), DeviceKeyError> {
    if release_build && !probe.production {
        return Err(DeviceKeyError::Unavailable(
            "this device-key backend is a test backend, which a release build never enrols".into(),
        ));
    }
    Ok(())
}

// ---- the Touch ID unlock wrap over any device key -----------------------------------------------------

/// Seal `root` to the device key whose public point is `public` (ECIES: the backend's throwaway key does the
/// ECDH, HKDF-SHA256, ChaCha20-Poly1305 — `credmgr_core::presence::seal_root_with_shared`). No prompt: only the
/// public half of the device key is used.
///
/// ADR-148 (P3), stated rather than changed: the backend is **trusted** for this ephemeral ECDH. One that lied
/// (returned a shared secret it kept) would learn the root key it is asked to seal. That is why the helper is
/// located only beside the signed binaries, its variant is checked, and its bytes are pinned in the release
/// checksums.
pub fn seal_root(
    device: &dyn DeviceKey,
    public: &PublicKey,
    root: &[u8; 32],
) -> Result<Vec<u8>, DeviceKeyError> {
    let (eph_public, shared) = device.ephemeral(public)?;
    credmgr_core::presence::seal_root_with_shared(&eph_public.0, shared.expose_secret(), root)
        .map_err(|_| {
            DeviceKeyError::Failed("the backend returned an unusable ephemeral key".into())
        })
}

/// Open a [`seal_root`] blob with the device key `handle`. Prompts for a `Wrap` key. `Ok(None)` when `sealed`
/// is not a sealed root, or the key opened something that is not a root sealed to it (a stale or foreign wrap),
/// undifferentiated.
pub fn open_root(
    device: &dyn DeviceKey,
    handle: &KeyHandle,
    sealed: &[u8],
    reason: &str,
) -> Result<Option<SecretBox<[u8; 32]>>, DeviceKeyError> {
    let Some(peer) = credmgr_core::presence::sealed_root_peer(sealed)
        .ok()
        .and_then(PublicKey::from_slice)
    else {
        return Ok(None);
    };
    let shared = device.ecdh(handle, &peer, reason)?;
    let Some(mut arr) = credmgr_core::presence::open_sealed_root(sealed, shared.expose_secret())
    else {
        return Ok(None);
    };
    let boxed = SecretBox::new(Box::new(arr));
    arr.zeroize();
    Ok(Some(boxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_names_round_trip_and_unknown_names_fail_closed() {
        for b in [
            BackendId::MacosSecureEnclave,
            BackendId::LinuxTpm2,
            BackendId::WindowsPcp,
        ] {
            assert_eq!(BackendId::parse(b.as_str()), Some(b));
        }
        assert_eq!(BackendId::parse("software"), None);
        assert_eq!(BackendId::parse("MACOS-SECURE-ENCLAVE"), None);
    }

    #[test]
    fn tiers_are_ordered_strongest_first() {
        assert!(Tier::Hardware < Tier::OsProtected);
        assert!(Tier::OsProtected < Tier::File);
        assert_eq!(Tier::OsProtected.as_str(), "os-protected");
    }

    #[test]
    fn debug_prints_no_blob() {
        let h = KeyHandle {
            backend: BackendId::MacosSecureEnclave,
            blob: vec![0xAB; 40],
        };
        let e = Enrolled {
            handle: h.clone(),
            public: PublicKey([4; PUBLIC_LEN]),
        };
        for text in [format!("{h:?}"), format!("{e:?}")] {
            assert!(!text.contains("171"), "{text}");
            assert!(!text.to_lowercase().contains("ab, ab"), "{text}");
            assert!(text.contains("blob_len: 40"), "{text}");
        }
    }
}
