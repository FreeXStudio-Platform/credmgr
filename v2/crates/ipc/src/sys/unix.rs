//! Shared Unix: the owner, the socket's bind sequence, accept, the probe, and the entry to the per-OS credential
//! read (`macos.rs`, `linux.rs`).

use std::fmt;
use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::endpoint::{RUN_DIR, SOCKET_NAME};
use crate::error::IpcError;

#[cfg(test)]
pub(crate) use super::platform::moment_for_test;
#[cfg(any(test, feature = "test-utils"))]
pub(crate) use super::platform::start_for_test;
pub(crate) use super::platform::{now_moment, started_after, Moment, StartRepr, SOCKET_PATH_MAX};

pub(crate) type EndpointRepr = PathBuf;
pub(crate) type OwnerRepr = u32;
pub(crate) type ListenerRepr = UnixListener;
pub(crate) type Stream = UnixStream;

pub(crate) const ENDPOINT_KIND: &str = "unix socket";

/// E-1: `<vault_dir>/run/broker.sock`, as `credmgr_store::paths::VaultPaths::run_socket` builds it. E-2 (X03
/// PR-6): no longer than [`SOCKET_PATH_MAX`] bytes.
pub(crate) fn endpoint_for_vault_dir(vault_dir: &Path) -> Result<EndpointRepr, IpcError> {
    let socket = vault_dir.join(RUN_DIR).join(SOCKET_NAME);
    let len = socket.as_os_str().len();
    if len > SOCKET_PATH_MAX {
        return Err(IpcError::PathTooLong {
            len,
            max: SOCKET_PATH_MAX,
        });
    }
    Ok(socket)
}

pub(crate) fn fmt_endpoint(path: &EndpointRepr, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(&path.display(), f)
}

/// The owning uid — `getuid()` of this (the broker's own) process. `02 §3`
/// point 1: "Reject anything not the owning uid. Hard gate."
pub(crate) fn current_owner() -> Result<OwnerRepr, IpcError> {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    Ok(unsafe { libc::getuid() })
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn owner_for_test(n: u32) -> OwnerRepr {
    n
}

/// The peer's owner and pid, read from the kernel before a byte of the request (`02 §3`, I-1). A pid the OS
/// reports as 0 or less is 0.
pub(crate) fn peer_credentials(stream: &Stream) -> io::Result<(OwnerRepr, u32)> {
    let (uid, pid) = super::platform::credentials(stream.as_raw_fd())?;
    Ok((uid, u32::try_from(pid).unwrap_or(0)))
}

/// A pid the platform calls take; `None` for 0 and for anything that does not fit.
fn os_pid(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|&p| p > 0)
}

/// `value` when the process at `pid` still started at `start` once it was read: every answer of the process
/// table is about that process, not a later one that reused the pid (doc 28 §6.1).
fn checked<T>(pid: libc::pid_t, start: StartRepr, value: Option<T>) -> Option<T> {
    let value = value?;
    (super::platform::start_of(pid) == Some(start)).then_some(value)
}

/// Best effort, never proof (AR-5): macOS strict UTF-8, Linux lossy (I-4).
pub(crate) fn cwd_of(pid: u32) -> Option<String> {
    super::platform::cwd_of(os_pid(pid)?)
}

pub(crate) fn start_of(pid: u32) -> Option<StartRepr> {
    super::platform::start_of(os_pid(pid)?)
}

pub(crate) fn parent_of(pid: u32, start: StartRepr) -> Option<(u32, StartRepr)> {
    let ppid = super::platform::parent_pid(os_pid(pid)?, start)?;
    let ppid = u32::try_from(ppid).ok().filter(|&p| p > 0)?;
    Some((ppid, start_of(ppid)?))
}

pub(crate) fn owner_of(pid: u32, start: StartRepr) -> Option<OwnerRepr> {
    let p = os_pid(pid)?;
    checked(p, start, super::platform::owner_of(p))
}

pub(crate) fn exe_path(pid: u32, start: StartRepr) -> Option<PathBuf> {
    let p = os_pid(pid)?;
    checked(p, start, super::platform::exe_path(p))
}

pub(crate) fn arg1(pid: u32, start: StartRepr) -> Option<String> {
    let p = os_pid(pid)?;
    checked(p, start, super::platform::arg1(p))
}

pub(crate) fn display_name(pid: u32, start: StartRepr) -> Option<String> {
    let p = os_pid(pid)?;
    checked(p, start, super::platform::display_name(p))
}

pub(crate) fn session_leader(pid: u32, start: StartRepr) -> Option<(u32, StartRepr)> {
    let p = os_pid(pid)?;
    let sid = checked(p, start, super::platform::session_pid(p))?;
    let sid = u32::try_from(sid).ok().filter(|&s| s > 0)?;
    Some((sid, start_of(sid)?))
}

/// The broker-lifetime lock's name inside the run folder (doc 36 §4.4).
const LOCK_NAME: &str = "broker.lock";

/// The open, not yet locked, `run/broker.lock`.
pub(crate) type LockRepr = std::fs::File;

/// The run folder and the vault folder of a socket path.
fn run_and_vault_dirs(socket: &Path) -> Result<(&Path, &Path), IpcError> {
    let run = socket
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or(IpcError::RunDirUnsafe("the socket path has no run folder"))?;
    let vault = run
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((run, vault))
}

/// P-2: the vault folder, followed if it is a link (the owner may point `CREDMGR_VAULT_DIR` through one), must
/// belong to `owner` and be writable by nobody else. Otherwise another account could swap `run/` between the checks
/// below and the `bind`.
pub(crate) fn vault_dir_verdict(
    meta: &std::fs::Metadata,
    owner: OwnerRepr,
) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    if !meta.is_dir() {
        return Err("the vault folder is not a directory");
    }
    if meta.uid() != owner {
        return Err("the vault folder belongs to another account");
    }
    if meta.mode() & 0o022 != 0 {
        return Err("the vault folder is writable by group or others");
    }
    Ok(())
}

/// P-1: the run folder, read with `lstat`, must be a directory (not a link to one) that belongs to `owner`.
pub(crate) fn run_dir_verdict(
    meta: &std::fs::Metadata,
    owner: OwnerRepr,
) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;
    if meta.file_type().is_symlink() {
        return Err("the run folder is a symbolic link");
    }
    if !meta.is_dir() {
        return Err("the run folder is not a directory");
    }
    if meta.uid() != owner {
        return Err("the run folder belongs to another account");
    }
    Ok(())
}

fn lstat_run_dir(run: &Path, owner: OwnerRepr) -> Result<std::fs::Metadata, IpcError> {
    let meta = std::fs::symlink_metadata(run)?;
    run_dir_verdict(&meta, owner).map_err(IpcError::RunDirUnsafe)?;
    Ok(meta)
}

/// `BrokerLock::acquire`'s checks and open, before any attempt to lock (doc 36 §4.4, §8.1):
/// P-2 the vault folder; P-1 the run folder, created `0700` if missing; P-3 `chmod 0700` and `lstat` again; then
/// `run/broker.lock`, opened without following a link, created `0600`, and checked to be this account's regular
/// file.
pub(crate) fn open_broker_lock(
    socket: &EndpointRepr,
    owner: OwnerRepr,
) -> Result<LockRepr, IpcError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    let (run, vault) = run_and_vault_dirs(socket)?;
    let vault_meta = std::fs::metadata(vault)?;
    vault_dir_verdict(&vault_meta, owner).map_err(IpcError::RunDirUnsafe)?;

    match std::fs::symlink_metadata(run) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match std::fs::DirBuilder::new().mode(0o700).create(run) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(IpcError::Io(e)),
            }
        }
        Err(e) => return Err(IpcError::Io(e)),
    }
    lstat_run_dir(run, owner)?;
    // P-3 (L-2): owner-only, whatever mode it had, then the same checks again: the chmod followed nothing that the
    // `lstat` before it did not see, and what is there now is still this account's directory.
    std::fs::set_permissions(run, std::fs::Permissions::from_mode(0o700))?;
    let meta = lstat_run_dir(run, owner)?;
    if meta.mode() & 0o777 != 0o700 {
        return Err(IpcError::RunDirUnsafe(
            "the run folder could not be made owner-only",
        ));
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(run.join(LOCK_NAME))
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                IpcError::RunDirUnsafe("a symbolic link sits at the lock file's path")
            } else {
                IpcError::Io(e)
            }
        })?;
    let lock_meta = file.metadata()?;
    if !lock_meta.is_file() || lock_meta.uid() != owner {
        return Err(IpcError::RunDirUnsafe(
            "the lock file is not a regular file of this account",
        ));
    }
    Ok(file)
}

/// One non-blocking attempt at the exclusive lock (`File::try_lock`, std 1.89): `false` while another open file
/// holds it.
pub(crate) fn try_lock(file: &LockRepr) -> Result<bool, IpcError> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(e)) => Err(IpcError::Io(e)),
    }
}

/// The temporary name [`bind_owner_only`] binds at, beside the socket. Shorter than the socket's own name, so a
/// socket path that fits the platform's limit still fits while it is bound here.
const BIND_TMP_NAME: &str = ".bind";

/// L-3 (amended 2026-12-04): the socket never appears at its path looser than `0600`. It is bound at
/// [`BIND_TMP_NAME`] beside that path, set `0600`, then renamed into place; a bound socket keeps listening across
/// a rename. The process umask is not touched: it is process-wide, and changing it around the bind gave every
/// other thread's new directories mode `0600` for that moment (seen as `EACCES` in parallel tests). The folder
/// holding the socket is the run folder, checked and made `0700` before the bind, and the broker lock keeps a
/// second binder out, so the temporary name is reachable by no other account and used by no other broker.
pub(crate) fn bind_owner_only(socket: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let dir = socket.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the socket path has no folder")
    })?;
    let tmp = dir.join(BIND_TMP_NAME);
    match std::fs::symlink_metadata(&tmp) {
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a directory sits at the socket's temporary name",
            ))
        }
        // A leftover from an interrupted bind (a socket, a file or a link, never followed).
        Ok(_) => std::fs::remove_file(&tmp)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&tmp)?;
    let placed = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .and_then(|()| std::fs::rename(&tmp, socket));
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(listener)
}

/// The broker's bind sequence from X03 PR-6, with the vault's [`LockRepr`] held by the caller (doc 36 §4.4, §8.2).
/// A broker older than PR-6 takes no lock, so a connect test still comes first and refuses with
/// [`IpcError::AlreadyServing`] if one answers. Then whatever non-directory sits at the socket path (a dead
/// socket, a file, a link — never followed) is removed, and a directory refuses; the bind is
/// [`bind_owner_only`], and the socket is set `0600`.
pub(crate) fn bind_listener(socket_path: &EndpointRepr) -> Result<ListenerRepr, IpcError> {
    use std::os::unix::fs::PermissionsExt;
    if UnixStream::connect(socket_path).is_ok() {
        return Err(IpcError::AlreadyServing);
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.is_dir() => {
            return Err(IpcError::RunDirUnsafe(
                "a directory sits at the socket path",
            ))
        }
        Ok(_) => std::fs::remove_file(socket_path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(IpcError::Io(e)),
    }
    let listener = bind_owner_only(socket_path)?;
    // `0600`, owner-only (`02 §2`); already so from the bind, and set again so no umask quirk can widen it.
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// One `accept`, as `UnixListener::incoming` makes it.
pub(crate) fn accept(listener: &ListenerRepr) -> io::Result<Stream> {
    listener.accept().map(|(stream, _)| stream)
}

/// What a failed `accept` calls for (X03 PR-6, doc 36 §4.4, §8.5): `EINTR` and `ECONNABORTED` at once, the four
/// out-of-resource errors after a pause, anything else ends the broker.
pub(crate) fn accept_retry(e: &io::Error) -> crate::listener::AcceptRetry {
    use crate::listener::AcceptRetry;
    match e.raw_os_error() {
        Some(libc::EINTR | libc::ECONNABORTED) => AcceptRetry::Now,
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) => AcceptRetry::AfterPause,
        _ => AcceptRetry::Fail,
    }
}

/// Tests only: lowers this process's soft limit on open descriptors, so a test child can run out of them fast.
#[cfg(test)]
pub(crate) fn lower_fd_limit_for_test(soft: libc::rlim_t) -> io::Result<()> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable rlimit for the duration of the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(io::Error::last_os_error());
    }
    lim.rlim_cur = soft.min(lim.rlim_max);
    // SAFETY: `lim` is a valid rlimit; lowering the soft limit needs no privilege.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A client's connection to the broker.
pub(crate) fn connect(socket: &EndpointRepr) -> Result<Stream, IpcError> {
    UnixStream::connect(socket).map_err(IpcError::Io)
}

pub(crate) fn set_read_timeout(
    stream: &Stream,
    timeout: Option<std::time::Duration>,
) -> Result<(), IpcError> {
    stream.set_read_timeout(timeout).map_err(IpcError::Io)
}

pub(crate) fn set_write_timeout(
    stream: &Stream,
    timeout: Option<std::time::Duration>,
) -> Result<(), IpcError> {
    stream.set_write_timeout(timeout).map_err(IpcError::Io)
}

/// Whether a broker serves `socket`'s vault: something answers on the socket, or (X03 PR-6) another open file
/// holds `run/broker.lock` — a broker that has the lock but has not bound yet, or a broker in rotation recovery.
/// The shared lock is taken and dropped at once, so a broker starting in that instant retries and is not refused.
/// A lock file that is there but cannot be opened or tested reads as serving: the callers refuse on a doubt.
pub(crate) fn broker_is_serving(socket: &EndpointRepr) -> Result<bool, IpcError> {
    use std::os::unix::fs::OpenOptionsExt;
    if UnixStream::connect(socket).is_ok() {
        return Ok(true);
    }
    let Ok((run, _)) = run_and_vault_dirs(socket) else {
        return Ok(false);
    };
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(run.join(LOCK_NAME))
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Ok(true),
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(_) => Ok(true),
    }
}

/// The process [`forward_signals`] passes signals on to; 0 before it is called.
static FORWARD_TO: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = FORWARD_TO.load(std::sync::atomic::Ordering::SeqCst);
    if pid > 1 {
        // SAFETY: `kill` is async-signal-safe and takes plain integers.
        unsafe { libc::kill(pid, sig) };
    }
}

/// `credmgr session` (`30_TOKENS_AND_AGENT_SCOPE.md` §4.4): SIGINT, SIGTERM and SIGHUP sent to this process are sent
/// on to `child` and no longer end this process, which must outlive the child: it is the anchor of the child's
/// login (B-3).
pub(crate) fn forward_signals(child: u32) -> Result<(), IpcError> {
    let pid = libc::pid_t::try_from(child)
        .ok()
        .filter(|&p| p > 1)
        .ok_or_else(|| IpcError::Io(io::Error::other("not a child process id")))?;
    FORWARD_TO.store(pid, std::sync::atomic::Ordering::SeqCst);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: an all-zero `sigaction` is a valid empty one; the handler only calls `kill`.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = forward_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `sa_mask` is a valid, owned `sigset_t`.
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        // SAFETY: `action` is fully initialised; the old action is not asked for.
        if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } != 0 {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::listener::AcceptRetry;

    /// Doc 36 §4.4 (X03 PR-6): which `accept` errors are retried, and how.
    #[test]
    fn accept_errors_are_sorted_as_doc_36_names_them() {
        let kind = |n| accept_retry(&io::Error::from_raw_os_error(n));
        assert_eq!(kind(libc::EINTR), AcceptRetry::Now);
        assert_eq!(kind(libc::ECONNABORTED), AcceptRetry::Now);
        for n in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(kind(n), AcceptRetry::AfterPause, "errno {n}");
        }
        for n in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK, libc::EPERM] {
            assert_eq!(kind(n), AcceptRetry::Fail, "errno {n}");
        }
        assert_eq!(
            accept_retry(&io::Error::other("not from the OS")),
            AcceptRetry::Fail
        );
    }

    use super::*;

    /// P-1, with the owner given rather than read: a run folder is refused when it belongs to any account but the
    /// broker's. A second account cannot be made in CI, so the folder's real metadata (owned by the test's own
    /// account) is judged against an owner that is not the test's — the real `lstat` and the real comparison,
    /// as I-33 does for the peer.
    #[test]
    fn a_run_folder_of_another_owner_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let meta = std::fs::symlink_metadata(dir.path()).unwrap();
        let me = meta.uid();
        assert_eq!(run_dir_verdict(&meta, me), Ok(()));
        for other in [me.wrapping_add(1), me ^ 1, u32::MAX - 1] {
            assert_eq!(
                run_dir_verdict(&meta, other),
                Err("the run folder belongs to another account"),
                "owner {other}"
            );
            assert_eq!(
                vault_dir_verdict(&std::fs::metadata(dir.path()).unwrap(), other),
                Err("the vault folder belongs to another account")
            );
        }
    }

    /// L-3: the socket appears at its path already `0600` (it is set before the rename that puts it there), it
    /// answers there, nothing is left at the temporary name, and the process umask is never changed.
    #[test]
    fn the_socket_is_never_looser_than_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("broker.sock");
        // A leftover from an interrupted bind is replaced.
        std::fs::write(dir.path().join(BIND_TMP_NAME), b"stale").unwrap();
        let listener = bind_owner_only(&socket).unwrap();
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "appeared {mode:o}");
        assert!(
            !dir.path().join(BIND_TMP_NAME).exists(),
            "nothing left at the temporary name"
        );
        UnixStream::connect(&socket).expect("the renamed socket still listens");
        assert!(BIND_TMP_NAME.len() < "broker.sock".len());
        drop(listener);
    }

    /// The fix for the race the umask bind had: binds in other threads never change the mode of directories this
    /// thread creates meanwhile.
    #[test]
    fn binding_never_changes_other_threads_new_directories() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let binder_root = root.path().to_path_buf();
        let binder = std::thread::spawn(move || {
            for i in 0..200 {
                let d = binder_root.join(format!("b{i}"));
                std::fs::create_dir(&d).unwrap();
                drop(bind_owner_only(&d.join("broker.sock")).unwrap());
            }
        });
        for i in 0..2000 {
            let d = root.path().join(format!("d{i}"));
            std::fs::create_dir(&d).unwrap();
            let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o700;
            assert_eq!(
                mode, 0o700,
                "a directory made during a bind is still usable by its owner"
            );
            std::fs::create_dir(d.join("child")).unwrap();
        }
        binder.join().unwrap();
    }
}
