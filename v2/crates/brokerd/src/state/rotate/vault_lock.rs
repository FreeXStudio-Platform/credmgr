//! ADR-076 — the per-vault rotation lock.
//!
//! `credmgr_store::rotation::recover` deletes an uncommitted stage, because an
//! uncommitted stage is what a crashed rotation leaves. It cannot tell that
//! from a stage a *live* process is still writing. Two processes over one
//! vault — a second `credmgrd` starting while the first is mid-rotation, or two
//! broker states in one test — would therefore let the second delete the
//! first's staged files; the first would carry on, commit a record naming files
//! that no longer exist, and roll forward over a vault whose registry and node
//! keys stayed under the old root while `root.wrap.pass` moved to the new one:
//! a vault that opens with neither (the P2 finding of the ADR-076 review).
//!
//! The cure is exclusion, not cleverness: **one exclusive advisory lock per
//! vault, held across `recover` and across the whole of a rotation.** `flock(2)`
//! on `<vault>/run/rotation.lock`:
//!
//! * it belongs to an open file description, so two `VaultLock`s in one
//!   process (two broker states) exclude each other exactly as two processes do
//!   — unlike `fcntl` record locks, which are per-process;
//! * the kernel releases it when its holder dies, however it dies, so a crashed
//!   rotation can never leave a lock behind to wedge the vault — the very case
//!   `recover` exists for;
//! * it carries no data, so there is nothing in the file to forge or leak.
//!
//! This is one of the crate's two modules (with `locked_key.rs`) that need
//! `unsafe`: `flock` is called through `libc` here. `File::try_lock` is stable since 1.89, the
//! MSRV floor under ADR-178, and replaces it in row X02. The crate-wide `deny` is relaxed here only, for two
//! calls whose preconditions are a valid descriptor owned by the `File` they are
//! made on.
//!
//! **Not a replacement for the socket guard.** The listener's bind still refuses to
//! start a second broker over a live socket (Review M4). This lock only makes
//! the one thing a second process *does* do before that check — recovery —
//! safe.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::time::{Duration, Instant};

use credmgr_store::atomic;
use credmgr_store::error::StoreError;
use credmgr_store::paths::VaultPaths;

/// How long recovery waits for another holder before giving up. A rotation
/// holds the lock for seconds (fsyncs, a handful of renames); recovery has to
/// outlast it, because the alternative to waiting is reading a vault that is
/// being replaced.
pub const RECOVER_LOCK_WAIT: Duration = Duration::from_secs(30);

/// How long a rotation waits for the lock. Shorter on purpose: it is an
/// operator's interactive request, and "another credmgr process is recovering
/// this vault right now, try again" is a better answer than a long hang.
pub const ROTATE_LOCK_WAIT: Duration = Duration::from_secs(2);

/// How often a waiting acquirer tries again.
const POLL: Duration = Duration::from_millis(20);

/// The held lock. Dropping it closes the descriptor, which releases it.
#[derive(Debug)]
pub struct VaultLock {
    // Held open for its lifetime; never read.
    _file: File,
}

impl VaultLock {
    /// Take the exclusive lock for `paths`' vault, waiting up to `wait` for a
    /// current holder to let go. Creates `<vault>/run/` (`0700`) and the
    /// (empty, `0600`) lock file if they are missing. A symlink at the lock
    /// path is refused, not followed.
    ///
    /// `Err` is either an I/O failure or `TimedOut` — "another credmgr process
    /// holds this vault's rotation lock" — and in both cases nothing has been
    /// touched, so the caller can simply report it.
    pub fn acquire(paths: &VaultPaths, wait: Duration) -> Result<VaultLock, StoreError> {
        let path = paths.rotation_lock();
        let fail = |source: io::Error| StoreError::Io {
            path: path.clone(),
            source,
        };
        atomic::ensure_dir(&paths.run_dir())?;
        let file = open_lock_file(&path).map_err(fail)?;
        let deadline = Instant::now() + wait;
        loop {
            match try_lock_exclusive(&file) {
                Ok(()) => return Ok(VaultLock { _file: file }),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(fail(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "another credmgr process holds this vault's rotation lock — a \
                             root-key rotation, or the recovery of one, is in progress; \
                             try again in a moment",
                        )));
                    }
                    std::thread::sleep(POLL);
                }
                Err(e) => return Err(fail(e)),
            }
        }
    }
}

#[cfg(unix)]
fn open_lock_file(path: &std::path::Path) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` owns a valid, open descriptor for the whole call, and
    // `flock` only reads that integer and the two flag bits — it touches no
    // memory of ours. `LOCK_NB` keeps it from blocking, so the caller's own
    // deadline governs how long we wait.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Windows before 2.1 (`docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`): opening the lock file refuses, because the
// open cannot refuse a link at the lock path without our own Windows declarations (register row X12). A stub that
// "locked" nothing would let two rotations run at once; this one never hands out a lock. No Windows process reaches
// it: `credmgrd` and `credmgr` refuse to start there.
#[cfg(windows)]
fn open_lock_file(_path: &std::path::Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the exclusive vault lock: not implemented on Windows before CredMgr 2.1 (register row X12)",
    ))
}

// The real exclusion where std has it (`LockFileEx` behind `File::try_lock`, Rust 1.89, ADR-178); unreachable
// before 2.1 because `open_lock_file` refuses first.
#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> io::Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(not(any(unix, windows)))]
compile_error!(
    "the exclusive vault lock (flock) is not implemented for this platform (register row X12)"
);
