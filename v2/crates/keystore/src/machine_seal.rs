//! `MachineSeal` — what seals the passphrase wrap to one machine (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`
//! §3.3, register row X06 step 3).
//!
//! The one backend built is [`FileMachineSeal`]: the ADR-165 key file of [`crate::machine_lock`], unchanged
//! (R9). Its bytes are the `CMMLOCK1` bytes that module has always written; with an empty `aad` a file-tier
//! seal is exactly `machine_lock::seal`, and either side opens what the other wrote. A non-empty `aad` is
//! authenticated after the header (`MAGIC ‖ key id ‖ aad`), so the wrap v2 header of design 29 §3.7 can be bound
//! to the seal later without a new file format here.
//!
//! [`SealError`] maps one-to-one onto [`MachineLockError`]'s reasons, so the wire error `machine_lock_refused`
//! and its `reason` words do not change.

use std::path::Path;

use zeroize::Zeroizing;

use crate::device::Tier;
use crate::machine_lock::{self, DeviceKey as FileKey, MachineLockError, KEY_ID_LEN};

/// A machine-seal backend's stable name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealBackend {
    /// `"file"` — ADR-165, built.
    File,
    /// `"macos-secure-enclave"` — F03, planned.
    MacosSecureEnclave,
    /// `"linux-tpm2"` — planned, 2.1.
    LinuxTpm2,
    /// `"windows-dpapi"` — planned, 2.1.
    WindowsDpapi,
}

impl SealBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            SealBackend::File => "file",
            SealBackend::MacosSecureEnclave => "macos-secure-enclave",
            SealBackend::LinuxTpm2 => "linux-tpm2",
            SealBackend::WindowsDpapi => "windows-dpapi",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "file" => SealBackend::File,
            "macos-secure-enclave" => SealBackend::MacosSecureEnclave,
            "linux-tpm2" => SealBackend::LinuxTpm2,
            "windows-dpapi" => SealBackend::WindowsDpapi,
            _ => return None,
        })
    }
}

/// Why a seal or an open failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// The machine's seal key is not there.
    KeyMissing,
    /// The seal key is there but cannot be read (not a 32-byte regular file, a link, an I/O error).
    KeyUnreadable(String),
    /// The bytes were sealed under another key (another machine, or a replaced key).
    WrongKey,
    /// Truncated, or the tag does not verify under the right key (a changed byte, a different `aad`).
    Damaged,
    /// The bytes are not sealed at all (a plain wrap). Kept apart from `Damaged` because ADR-165 answers it
    /// with its own reason word.
    NotSealed,
    /// The backend is not here now (no chip, a helper that will not start). Not produced by the file tier.
    Unavailable(String),
    /// The seal key could not be written.
    Io(String),
}

impl SealError {
    /// The stable wire word, the same as [`MachineLockError::reason`] for the error it maps to.
    pub fn reason(&self) -> &'static str {
        MachineLockError::from(self.clone()).reason()
    }
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::Unavailable(why) => write!(f, "the machine seal is not available: {why}"),
            other => write!(f, "{}", MachineLockError::from(other.clone())),
        }
    }
}

impl std::error::Error for SealError {}

impl From<SealError> for MachineLockError {
    fn from(e: SealError) -> Self {
        match e {
            SealError::KeyMissing => MachineLockError::DeviceKeyMissing,
            SealError::KeyUnreadable(why) => MachineLockError::DeviceKeyUnreadable(why),
            SealError::WrongKey => MachineLockError::WrongDeviceKey,
            SealError::Damaged => MachineLockError::Damaged,
            SealError::NotSealed => MachineLockError::NotSealed,
            // No backend that can be absent is built; when one is (F03), it reads as a key that cannot be
            // read, so the reason word stays one ADR-165 already has.
            SealError::Unavailable(why) => MachineLockError::DeviceKeyUnreadable(why),
            SealError::Io(why) => MachineLockError::Io(why),
        }
    }
}

/// The key-file errors `machine_lock` answers, as seal errors. `PlainWhileBound` is a broker decision about a
/// wrap, never a key-file outcome; it is mapped to `Damaged` only so the match is total.
fn from_file_error(e: MachineLockError) -> SealError {
    match e {
        MachineLockError::NotSealed => SealError::NotSealed,
        MachineLockError::Damaged | MachineLockError::PlainWhileBound => SealError::Damaged,
        MachineLockError::WrongDeviceKey => SealError::WrongKey,
        MachineLockError::DeviceKeyMissing => SealError::KeyMissing,
        MachineLockError::DeviceKeyUnreadable(why) => SealError::KeyUnreadable(why),
        MachineLockError::Io(why) => SealError::Io(why),
    }
}

/// Seals bytes so that only this machine opens them.
pub trait MachineSeal: Send + Sync {
    fn backend(&self) -> SealBackend;
    fn tier(&self) -> Tier;
    /// First 8 bytes of a domain-separated SHA-256 of the key's public or secret material. Not secret.
    fn key_id(&self) -> [u8; KEY_ID_LEN];
    fn seal(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError>;
    fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError>;
}

/// The file tier: the ADR-165 key file at `<state>/machine/lock.key` (R9).
pub struct FileMachineSeal {
    key: FileKey,
}

impl std::fmt::Debug for FileMachineSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileMachineSeal")
            .field("key_id", &machine_lock::key_id_hex(&self.key.id()))
            .finish()
    }
}

impl FileMachineSeal {
    pub fn new(key: FileKey) -> Self {
        FileMachineSeal { key }
    }

    /// The key file at `path`; `Ok(None)` when none is there (`machine_lock::DeviceKey::load`).
    pub fn load(path: &Path) -> Result<Option<Self>, SealError> {
        Ok(FileKey::load(path).map_err(from_file_error)?.map(Self::new))
    }

    /// The key file at `path`, made when none is there; `true` when this call made it
    /// (`machine_lock::DeviceKey::load_or_create`).
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), SealError> {
        let (key, created) = FileKey::load_or_create(path).map_err(from_file_error)?;
        Ok((Self::new(key), created))
    }

    /// The key itself, for the ADR-174 file chores (retiring a key that may be in Time Machine).
    pub fn file_key(&self) -> &FileKey {
        &self.key
    }
}

impl MachineSeal for FileMachineSeal {
    fn backend(&self) -> SealBackend {
        SealBackend::File
    }

    fn tier(&self) -> Tier {
        Tier::File
    }

    fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key.id()
    }

    fn seal(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
        Ok(machine_lock::seal_with_aad(&self.key, plain, aad))
    }

    fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        machine_lock::open_with_aad(&self.key, sealed, aad)
            .map(Zeroizing::new)
            .map_err(from_file_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_names_round_trip() {
        for b in [
            SealBackend::File,
            SealBackend::MacosSecureEnclave,
            SealBackend::LinuxTpm2,
            SealBackend::WindowsDpapi,
        ] {
            assert_eq!(SealBackend::parse(b.as_str()), Some(b));
        }
        assert_eq!(SealBackend::parse("FILE"), None);
    }

    #[test]
    fn seal_errors_keep_the_adr_165_reason_words() {
        let cases = [
            (SealError::KeyMissing, "device_key_missing"),
            (
                SealError::KeyUnreadable("x".into()),
                "device_key_unreadable",
            ),
            (SealError::WrongKey, "device_key_mismatch"),
            (SealError::Damaged, "sealed_wrap_damaged"),
            (SealError::NotSealed, "not_sealed"),
            (SealError::Io("x".into()), "device_key_unwritable"),
        ];
        for (e, word) in cases {
            assert_eq!(e.reason(), word);
            assert_eq!(from_file_error(MachineLockError::from(e.clone())), e);
        }
    }

    #[test]
    fn debug_shows_the_key_id_only() {
        let seal = FileMachineSeal::new(FileKey::from_bytes(&[0x42; 32]));
        let shown = format!("{seal:?}");
        assert!(shown.contains("key_id"));
        assert!(!shown.contains("66, 66"), "{shown}");
        assert!(
            !shown.to_lowercase().contains("4242424242424242424242"),
            "{shown}"
        );
    }
}
