//! `CounterAnchor` — a monotonic counter held outside the vault folder, so an older copy of the vault can be
//! told from the current one (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §3.4, register row X06 step 4).
//!
//! No production backend is built: macOS 2.0.0 has no hardware rollback counter (ADR-183), and the TPM NV
//! counters of Linux and Windows are 2.1 (X11, X12). What this module holds today is the contract, the test
//! backend [`TestFileAnchor`] (feature `test-utils` only), and the conformance suite in
//! `crates/keystore/tests/conformance/` that every future backend runs.
//!
//! R11: an anchor never decreases. `increment` fails with `Mismatch` and changes nothing when the current value is
//! not `expected`; there is no "set".

use crate::device::Tier;

/// A counter-anchor backend's stable name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnchorBackend {
    /// `"macos-keychain"` — candidate only (29 §4); needs a measurement and a signed build.
    MacosKeychain,
    /// `"linux-tpm-nv"` — planned, 2.1.
    LinuxTpmNv,
    /// `"windows-tpm-nv"` — planned, 2.1.
    WindowsTpmNv,
    /// `"test-file"` — [`TestFileAnchor`]; feature `test-utils` only.
    #[cfg(feature = "test-utils")]
    TestFile,
}

impl AnchorBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            AnchorBackend::MacosKeychain => "macos-keychain",
            AnchorBackend::LinuxTpmNv => "linux-tpm-nv",
            AnchorBackend::WindowsTpmNv => "windows-tpm-nv",
            #[cfg(feature = "test-utils")]
            AnchorBackend::TestFile => "test-file",
        }
    }

    /// `None` for a name this build does not know: callers fail closed.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "macos-keychain" => AnchorBackend::MacosKeychain,
            "linux-tpm-nv" => AnchorBackend::LinuxTpmNv,
            "windows-tpm-nv" => AnchorBackend::WindowsTpmNv,
            #[cfg(feature = "test-utils")]
            "test-file" => AnchorBackend::TestFile,
            _ => return None,
        })
    }
}

/// Which anchor, on which backend. Not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorHandle {
    pub backend: AnchorBackend,
    pub id: Vec<u8>,
}

/// Which rollbacks the anchor survives, stated so the UI can say it in words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resists {
    /// An older copy of the vault folder put back.
    pub folder_copy: bool,
    /// The state folder (where a file counter lives) restored from a backup as well.
    pub state_folder_restore: bool,
    /// A snapshot of the whole disk restored.
    pub disk_snapshot: bool,
}

/// Why an anchor operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnchorError {
    /// No anchor with this handle (destroyed, never made here, or another machine's).
    NotFound,
    /// `increment` was called with an `expected` that is not the current value; nothing changed.
    Mismatch { current: u64 },
    /// The backend is not here now (no chip, busy, the service is down).
    Unavailable(String),
    /// The stored counter does not verify (edited, cut, or swapped for another vault's).
    Tampered,
    /// Anything else the backend reported.
    Failed(String),
}

impl AnchorError {
    /// A stable word for logs and answers.
    pub fn code(&self) -> &'static str {
        match self {
            AnchorError::NotFound => "not_found",
            AnchorError::Mismatch { .. } => "mismatch",
            AnchorError::Unavailable(_) => "unavailable",
            AnchorError::Tampered => "tampered",
            AnchorError::Failed(_) => "failed",
        }
    }
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnchorError::NotFound => write!(f, "no such rollback anchor on this machine"),
            AnchorError::Mismatch { current } => {
                write!(
                    f,
                    "the rollback anchor is at {current}, not the expected value"
                )
            }
            AnchorError::Unavailable(why) => {
                write!(f, "the rollback anchor is not available: {why}")
            }
            AnchorError::Tampered => write!(f, "the rollback anchor does not verify"),
            AnchorError::Failed(why) => write!(f, "the rollback anchor failed: {why}"),
        }
    }
}

impl std::error::Error for AnchorError {}

/// A monotonic counter outside the vault folder (29 §3.4).
pub trait CounterAnchor: Send + Sync {
    fn backend(&self) -> AnchorBackend;
    fn tier(&self) -> Tier;
    fn resists(&self) -> Resists;
    /// A new counter for one vault; returns its handle and starting value (not necessarily 0).
    fn create(&self, vault_id: &str) -> Result<(AnchorHandle, u64), AnchorError>;
    /// The anchor this machine holds for `vault_id`, if any — learned from the backend, never from the registry
    /// being checked (R14a).
    fn find(&self, vault_id: &str) -> Result<Option<AnchorHandle>, AnchorError>;
    fn read(&self, h: &AnchorHandle) -> Result<u64, AnchorError>;
    /// Raise by exactly one, only if the current value is `expected`. Returns the new value.
    /// There is no "set": a TPM NV counter cannot be set, and neither can this.
    fn increment(&self, h: &AnchorHandle, expected: u64) -> Result<u64, AnchorError>;
    fn destroy(&self, h: &AnchorHandle) -> Result<(), AnchorError>;
}

#[cfg(feature = "test-utils")]
pub use test_file::{TestAnchorFault, TestFileAnchor};

#[cfg(feature = "test-utils")]
mod test_file {
    //! The test backend: one authenticated file per vault in a directory of its own, so it persists across
    //! instances (a broker restart) and an edited file is `Tampered`. Its key is a file in the same directory,
    //! so it resists nothing a real anchor must; it exists to run the contract.

    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use hkdf::Hkdf;
    use rand_core::{OsRng, RngCore};
    use sha2::{Digest, Sha256};

    use super::{AnchorBackend, AnchorError, AnchorHandle, CounterAnchor, Resists};
    use crate::device::Tier;

    const MAGIC: &[u8; 8] = b"CMANCHT1";
    const ID_LEN: usize = 16;
    const VAULT_LEN: usize = 16;
    const TAG_LEN: usize = 32;
    const RECORD_LEN: usize = MAGIC.len() + ID_LEN + VAULT_LEN + 8 + TAG_LEN;
    const TAG_INFO: &[u8] = b"credmgr/v2/test-anchor/tag";

    /// Where the next `increment` stops, as if the process died there.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TestAnchorFault {
        /// The new value is written to a temporary file, which is never renamed into place.
        BeforeRename,
        /// The new value is renamed into place, and the call then fails before answering.
        AfterRename,
    }

    /// See the module doc.
    pub struct TestFileAnchor {
        dir: PathBuf,
        key: [u8; 32],
        fault: Mutex<Option<TestAnchorFault>>,
    }

    impl std::fmt::Debug for TestFileAnchor {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TestFileAnchor").finish_non_exhaustive()
        }
    }

    fn failed(e: std::io::Error) -> AnchorError {
        AnchorError::Failed(e.to_string())
    }

    fn vault_hash(vault_id: &str) -> [u8; VAULT_LEN] {
        let d = Sha256::new()
            .chain_update(b"credmgr/v2/test-anchor/vault\0")
            .chain_update(vault_id.as_bytes())
            .finalize();
        let mut out = [0u8; VAULT_LEN];
        out.copy_from_slice(&d[..VAULT_LEN]);
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    impl TestFileAnchor {
        /// The anchors in `dir`, made (with its key) when it is not there.
        pub fn open(dir: &Path) -> Result<Self, AnchorError> {
            fs::create_dir_all(dir).map_err(failed)?;
            let key_path = dir.join("anchor.key");
            let key = match fs::read(&key_path) {
                Ok(bytes) => {
                    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| AnchorError::Tampered)?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut key = [0u8; 32];
                    OsRng.fill_bytes(&mut key);
                    fs::write(&key_path, key).map_err(failed)?;
                    key
                }
                Err(e) => return Err(failed(e)),
            };
            Ok(TestFileAnchor {
                dir: dir.to_path_buf(),
                key,
                fault: Mutex::new(None),
            })
        }

        /// The next `increment` stops at `fault`.
        pub fn inject_fault(&self, fault: TestAnchorFault) {
            *self.fault.lock().unwrap_or_else(|p| p.into_inner()) = Some(fault);
        }

        /// The file that holds `h`'s counter (for tamper tests).
        pub fn file_of(&self, h: &AnchorHandle) -> Option<PathBuf> {
            (h.id.len() == ID_LEN + VAULT_LEN).then(|| self.path(&h.id[ID_LEN..]))
        }

        fn path(&self, vault: &[u8]) -> PathBuf {
            self.dir.join(format!("{}.anchor", hex(vault)))
        }

        fn tag(&self, body: &[u8]) -> [u8; TAG_LEN] {
            let mut tag = [0u8; TAG_LEN];
            Hkdf::<Sha256>::new(Some(&self.key), body)
                .expand(TAG_INFO, &mut tag)
                .expect("32 bytes is a valid HKDF-SHA256 output length");
            tag
        }

        fn record(&self, id: &[u8], vault: &[u8], value: u64) -> Vec<u8> {
            let mut out = Vec::with_capacity(RECORD_LEN);
            out.extend_from_slice(MAGIC);
            out.extend_from_slice(id);
            out.extend_from_slice(vault);
            out.extend_from_slice(&value.to_be_bytes());
            let tag = self.tag(&out);
            out.extend_from_slice(&tag);
            out
        }

        /// `(id, value)` from the file for `vault`; `Ok(None)` when there is none.
        fn load(&self, vault: &[u8]) -> Result<Option<([u8; ID_LEN], u64)>, AnchorError> {
            let bytes = match fs::read(self.path(vault)) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(failed(e)),
            };
            if bytes.len() != RECORD_LEN || &bytes[..MAGIC.len()] != MAGIC {
                return Err(AnchorError::Tampered);
            }
            let (body, tag) = bytes.split_at(RECORD_LEN - TAG_LEN);
            if self.tag(body) != tag
                || &body[MAGIC.len() + ID_LEN..MAGIC.len() + ID_LEN + VAULT_LEN] != vault
            {
                return Err(AnchorError::Tampered);
            }
            let mut id = [0u8; ID_LEN];
            id.copy_from_slice(&body[MAGIC.len()..MAGIC.len() + ID_LEN]);
            let mut value = [0u8; 8];
            value.copy_from_slice(&body[MAGIC.len() + ID_LEN + VAULT_LEN..]);
            Ok(Some((id, u64::from_be_bytes(value))))
        }

        fn store(
            &self,
            vault: &[u8],
            record: &[u8],
            fault: Option<TestAnchorFault>,
        ) -> Result<(), AnchorError> {
            let path = self.path(vault);
            let tmp = path.with_extension("anchor.tmp");
            let mut f = fs::File::create(&tmp).map_err(failed)?;
            f.write_all(record).map_err(failed)?;
            f.sync_all().map_err(failed)?;
            if fault == Some(TestAnchorFault::BeforeRename) {
                return Err(AnchorError::Failed(
                    "injected fault before the rename".into(),
                ));
            }
            fs::rename(&tmp, &path).map_err(failed)?;
            if fault == Some(TestAnchorFault::AfterRename) {
                return Err(AnchorError::Failed(
                    "injected fault after the rename".into(),
                ));
            }
            Ok(())
        }

        fn current(&self, h: &AnchorHandle) -> Result<([u8; VAULT_LEN], u64), AnchorError> {
            if h.backend != AnchorBackend::TestFile || h.id.len() != ID_LEN + VAULT_LEN {
                return Err(AnchorError::NotFound);
            }
            let mut vault = [0u8; VAULT_LEN];
            vault.copy_from_slice(&h.id[ID_LEN..]);
            match self.load(&vault)? {
                Some((id, value)) if id[..] == h.id[..ID_LEN] => Ok((vault, value)),
                _ => Err(AnchorError::NotFound),
            }
        }
    }

    impl CounterAnchor for TestFileAnchor {
        fn backend(&self) -> AnchorBackend {
            AnchorBackend::TestFile
        }

        fn tier(&self) -> Tier {
            Tier::File
        }

        fn resists(&self) -> Resists {
            Resists {
                folder_copy: true,
                state_folder_restore: false,
                disk_snapshot: false,
            }
        }

        fn create(&self, vault_id: &str) -> Result<(AnchorHandle, u64), AnchorError> {
            let vault = vault_hash(vault_id);
            if self.load(&vault)?.is_some() {
                return Err(AnchorError::Failed(
                    "this machine already holds an anchor for that vault".into(),
                ));
            }
            let mut id = [0u8; ID_LEN];
            OsRng.fill_bytes(&mut id);
            // Not 0, so no caller can come to rely on a counter starting there.
            let start = u64::from(OsRng.next_u32() & 0xffff);
            self.store(&vault, &self.record(&id, &vault, start), None)?;
            let mut handle_id = id.to_vec();
            handle_id.extend_from_slice(&vault);
            Ok((
                AnchorHandle {
                    backend: AnchorBackend::TestFile,
                    id: handle_id,
                },
                start,
            ))
        }

        fn find(&self, vault_id: &str) -> Result<Option<AnchorHandle>, AnchorError> {
            let vault = vault_hash(vault_id);
            Ok(self.load(&vault)?.map(|(id, _)| {
                let mut handle_id = id.to_vec();
                handle_id.extend_from_slice(&vault);
                AnchorHandle {
                    backend: AnchorBackend::TestFile,
                    id: handle_id,
                }
            }))
        }

        fn read(&self, h: &AnchorHandle) -> Result<u64, AnchorError> {
            self.current(h).map(|(_, value)| value)
        }

        fn increment(&self, h: &AnchorHandle, expected: u64) -> Result<u64, AnchorError> {
            let (vault, current) = self.current(h)?;
            if current != expected {
                return Err(AnchorError::Mismatch { current });
            }
            let next = current
                .checked_add(1)
                .ok_or_else(|| AnchorError::Failed("the counter is at its end".into()))?;
            let fault = self.fault.lock().unwrap_or_else(|p| p.into_inner()).take();
            self.store(&vault, &self.record(&h.id[..ID_LEN], &vault, next), fault)?;
            Ok(next)
        }

        fn destroy(&self, h: &AnchorHandle) -> Result<(), AnchorError> {
            let (vault, _) = self.current(h)?;
            fs::remove_file(self.path(&vault)).map_err(failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_names_round_trip() {
        for b in [
            AnchorBackend::MacosKeychain,
            AnchorBackend::LinuxTpmNv,
            AnchorBackend::WindowsTpmNv,
            AnchorBackend::TestFile,
        ] {
            assert_eq!(AnchorBackend::parse(b.as_str()), Some(b));
        }
        assert_eq!(AnchorBackend::parse("file"), None);
    }
}
