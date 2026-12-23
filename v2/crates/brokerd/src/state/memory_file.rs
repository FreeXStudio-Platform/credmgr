//! ADR-193 — the two files of a project's memory (`merge.env`, `merge.env.prev`) and the one rule that makes a
//! crash unable to lose its text: **the file whose digest the manifest on disk records is never the only copy
//! touched.** What is in the files is `ops/node_memory.rs`'s; this module sees sealed bytes and digests only.
//!
//! A write, under the node's write lock and the persist lock (so no write-through runs between a file and its
//! digest): (1) the committed file is kept as `merge.env.prev`; (2) `merge.env` is written, or removed; (3) the
//! digest goes into the manifest in memory; (4) the ordinary write-through commits it. Whatever step a crash
//! stops at, one of the two files has the digest the next load finds, and [`BrokerState::memory_bytes`] reads
//! that one and no other.
//!
//! `merge.env.prev` is removed, or put back in place, by [`BrokerState::settle_memories`]: at load, and before a
//! re-key, a root rotation, a seal and a backup, so none of them has to know a second file.

use std::sync::MutexGuard;

use secrecy::ExposeSecret;

use credmgr_core::registry::{is_path_safe_node_id, ORPHAN_ID};
use credmgr_store::error::StoreError;
use credmgr_store::{atomic, manifest};

use super::{hex_encode, sha256_of, BrokerState};

/// A step of a memory write after which the test suite can make the process "die".
#[cfg(feature = "test-utils")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryFault {
    /// After step 1: `merge.env.prev` is written, `merge.env` untouched.
    AfterPrev,
    /// After step 2: `merge.env` is the new file (or gone), the manifest still names the old one.
    AfterFile,
    /// After step 3: memory has the new digest, nothing of it is on disk.
    AfterDigest,
}

/// The manifest records a memory that neither file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemoryUnreadable;

fn digest(bytes: &[u8]) -> String {
    hex_encode(&sha256_of(bytes))
}

/// The file's bytes, `None` when there is no such file; any other failure is an error, never "no file".
fn read_if_present(path: &std::path::Path) -> Result<Option<Vec<u8>>, StoreError> {
    match atomic::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(StoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl BrokerState {
    /// The sealed memory the manifest names: `merge.env`, or `merge.env.prev`, whichever has the recorded digest.
    /// `Ok(None)` when none is recorded, whatever file lies there: an unrecorded file was never committed.
    pub(crate) fn memory_bytes(&self, node: &str) -> Result<Option<Vec<u8>>, MemoryUnreadable> {
        // A write or a settle can move the files between the digest and the read; the next look sees it whole.
        for _ in 0..4 {
            let Some(recorded) = self.manifest_merge_digest(node) else {
                return Ok(None);
            };
            for path in [self.paths.merge_env(node), self.paths.merge_env_prev(node)] {
                if let Ok(Some(bytes)) = read_if_present(&path) {
                    if digest(&bytes) == recorded {
                        return Ok(Some(bytes));
                    }
                }
            }
            std::thread::yield_now();
        }
        Err(MemoryUnreadable)
    }

    /// The memory digest in the node's manifest **on disk** and that manifest's generation; `None` when the node
    /// has no manifest file yet. A manifest that is there and does not verify is an error.
    fn committed_memory(
        &self,
        root_key: &[u8; 32],
        node: &str,
    ) -> Result<Option<(u64, Option<String>)>, StoreError> {
        if !atomic::exists(&self.paths.manifest(node)) {
            return Ok(None);
        }
        let doc = manifest::load(&self.paths, root_key, node)?;
        Ok(Some((doc.body.generation, doc.body.merge_sha256)))
    }

    /// Steps 1 and 2 of a memory write (module docs): keep the committed file, then write `sealed` as
    /// `merge.env`, or remove it when there is nothing to remember. The caller holds the node's write lock and
    /// the persist lock, and records the digest (step 3) before it lets go of the latter.
    pub(crate) fn lay_down_memory(
        &self,
        _held: &MutexGuard<'_, ()>,
        node: &str,
        sealed: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let path = self.paths.merge_env(node);
        let prev = self.paths.merge_env_prev(node);
        let in_memory = self.manifest_merge_digest(node);
        // What a crash right now would come back to. Not always what memory says: an earlier write-through may
        // have failed, and then the file the disk still names is the one that must survive.
        let committed = if self.is_durable() {
            let root = self
                .reauth_root_key("project memory")
                .map_err(|_| StoreError::VaultLocked)?;
            self.committed_memory(root.expose_secret(), node)?
                .and_then(|(_, d)| d)
        } else {
            in_memory.clone()
        };
        let current = read_if_present(&path)?;
        let current_digest = current.as_deref().map(digest);
        let prev_is_the_committed_one = committed.is_some()
            && current_digest != committed
            && read_if_present(&prev)?.as_deref().map(digest) == committed;
        if let (Some(bytes), false) = (&current, prev_is_the_committed_one) {
            if current_digest == committed || current_digest == in_memory {
                atomic::write(&prev, bytes)?;
            }
        }
        #[cfg(feature = "test-utils")]
        self.memory_fault_point(MemoryFault::AfterPrev)?;
        match sealed {
            Some(bytes) => atomic::write(&path, bytes)?,
            None => atomic::remove_durable(&path)?,
        }
        #[cfg(feature = "test-utils")]
        self.memory_fault_point(MemoryFault::AfterFile)?;
        Ok(())
    }

    /// Leave each live project with one memory file, the committed one: `merge.env.prev` goes back over
    /// `merge.env` when only it has the recorded digest, and is removed when it is not needed. Takes the persist
    /// lock; the caller must not hold it. A no-op on a vault that is not on disk. `maintenance.backup` calls it before
    /// it makes the archive, so that holds one file per project (it would restore with both, too), and
    /// so that the disk is level: an archive over manifests further ahead of the registry would not open (ADR-196).
    pub(crate) fn settle_memories(&self) -> Result<(), StoreError> {
        if !self.is_durable() {
            return Ok(());
        }
        // The time is only what a project that no save has recorded yet gets as its creation.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.level_on_disk(now)?;
        let root = self
            .reauth_root_key("project memory")
            .map_err(|_| StoreError::VaultLocked)?;
        let held = self.lock_persist();
        self.settle_memories_locked(&held, root.expose_secret(), None)
    }

    /// [`BrokerState::settle_memories`] for a caller that holds the persist lock; `only` narrows it to one node.
    pub(super) fn settle_memories_locked(
        &self,
        _held: &MutexGuard<'_, ()>,
        root_key: &[u8; 32],
        only: Option<&str>,
    ) -> Result<(), StoreError> {
        let nodes: Vec<String> = self
            .registry
            .read()
            .expect("registry poisoned")
            .nodes
            .keys()
            .filter(|id| only.is_none_or(|o| o == id.as_str()))
            .filter(|id| id.as_str() != ORPHAN_ID && is_path_safe_node_id(id))
            .cloned()
            .collect();
        let mut first_error = None;
        for node in nodes {
            // One project's trouble does not leave the others unsettled.
            if let Err(e) = self.settle_memory(root_key, &node) {
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn settle_memory(&self, root_key: &[u8; 32], node: &str) -> Result<(), StoreError> {
        let path = self.paths.merge_env(node);
        let prev = self.paths.merge_env_prev(node);
        let Some(kept) = read_if_present(&prev)?.as_deref().map(digest) else {
            return Ok(());
        };
        let recorded = self.manifest_merge_digest(node);
        let committed = self.committed_memory(root_key, node)?;
        let committed_digest = committed.as_ref().and_then(|(_, d)| d.clone());
        let current = read_if_present(&path)?.as_deref().map(digest);
        // Only the kept file is the recorded one, and the other is nobody's: a write that did not commit.
        if recorded.as_ref() == Some(&kept)
            && current != recorded
            && (current.is_none() || current != committed_digest)
        {
            return atomic::move_file(&prev, &path);
        }
        // Until the manifest on disk is the one in memory, either file may be the one a crash comes back to.
        let level = committed.is_some_and(|(generation, _)| {
            Some(generation) == self.manifest_generation(node) && committed_digest == recorded
        });
        if level && (recorded.is_none() || current == recorded) {
            return atomic::remove_durable(&prev);
        }
        // Neither is the recorded one: the memory is unreadable, and both files stay as evidence.
        Ok(())
    }

    // --- test seams ---------------------------------------------------------------------

    /// Arm a crash for the next memory write (test seam).
    #[cfg(feature = "test-utils")]
    pub fn set_memory_fault_for_test(&self, fault: Option<MemoryFault>) {
        *self
            .stable
            .memory_fault
            .lock()
            .expect("memory fault poisoned") = fault;
    }

    /// [`BrokerState::settle_memories`], for a test to call as a backup does.
    #[cfg(feature = "test-utils")]
    pub fn settle_memories_for_test(&self) -> Result<(), StoreError> {
        self.settle_memories()
    }

    #[cfg(feature = "test-utils")]
    pub(crate) fn memory_fault_point(&self, at: MemoryFault) -> Result<(), StoreError> {
        let mut armed = self
            .stable
            .memory_fault
            .lock()
            .expect("memory fault poisoned");
        if *armed == Some(at) {
            *armed = None;
            self.crash_injected
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(super::durable::corrupt(
                self.paths.root().to_path_buf(),
                "injected crash (test seam): the process died in a memory write",
            ));
        }
        Ok(())
    }
}
