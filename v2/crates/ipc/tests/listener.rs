//! The listener's bind sequence and the broker lock (`docs/36_IPC_CRATE.md §4.4`, §7.2, §7.7, §8.1, §8.2; doc 28
//! §14). From X03 PR-6 the broker holds `run/broker.lock` for its life, checks the vault and run folders before it
//! binds (P-1…P-3), and binds owner-only (L-3).
#![cfg(unix)]

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use credmgr_ipc::{
    broker_is_serving, BrokerLock, Endpoint, IpcError, Listener, ListenerOptions, OwnerId, RUN_DIR,
    SOCKET_NAME,
};

fn vault_with_run_dir() -> (tempfile::TempDir, Endpoint, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let socket = dir.path().join(RUN_DIR).join(SOCKET_NAME);
    (dir, endpoint, socket)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn lock(endpoint: &Endpoint) -> BrokerLock {
    BrokerLock::acquire(endpoint, Duration::ZERO).expect("the vault's lock")
}

fn bind(endpoint: &Endpoint) -> Listener {
    Listener::bind(endpoint, lock(endpoint), ListenerOptions::unlimited()).expect("bind")
}

/// Wiring audit 2026-11-20: a `run/` folder that already existed with a looser mode was left as it was,
/// so the socket did not sit in the `0700` folder `10 §1.1` promises. (Moved from the broker's `server.rs`; from
/// X03 PR-6 the lock's P-3 makes it `0700`, before anything binds.)
#[test]
fn a_pre_existing_loose_run_folder_is_made_owner_only_before_the_bind() {
    let (dir, endpoint, _socket) = vault_with_run_dir();
    let run = dir.path().join(RUN_DIR);
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    let held = lock(&endpoint);
    let mode = mode(&run);
    assert_eq!(mode, 0o700, "run/ is {mode:o} once the lock is held");
    let _listener = Listener::bind(&endpoint, held, ListenerOptions::unlimited()).unwrap();
}

#[test]
fn run_folder_0700_and_socket_0600_after_bind() {
    let (dir, endpoint, socket) = vault_with_run_dir();
    let _listener = bind(&endpoint);
    assert_eq!(mode(&dir.path().join(RUN_DIR)), 0o700);
    assert_eq!(mode(&socket), 0o600);
}

/// L-3: the socket is `0600` at its path. That it never appears there looser (it is set `0600` at a temporary name
/// and renamed into place, the umask untouched) is the crate's unit test of the bind itself
/// (`sys::unix::tests::the_socket_is_never_looser_than_0600`).
#[test]
fn the_socket_is_never_looser_than_0600() {
    use std::os::unix::fs::FileTypeExt;
    let (_dir, endpoint, socket) = vault_with_run_dir();
    let _listener = bind(&endpoint);
    assert_eq!(mode(&socket), 0o600);
    let meta = std::fs::symlink_metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
}

/// A broker that holds the lock is not displaced: a second one is refused at the lock, and the first one's socket
/// keeps answering. `AlreadyServing` is the `AddrInUse` kind `main.rs` maps to `another_broker_serving`.
#[test]
fn a_second_lock_is_refused_while_a_broker_holds_it() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    let first = bind(&endpoint);
    let second = BrokerLock::acquire(&endpoint, Duration::from_millis(120));
    assert!(
        matches!(second, Err(IpcError::AlreadyServing)),
        "{second:?}"
    );
    let as_io: std::io::Error = IpcError::AlreadyServing.into();
    assert_eq!(as_io.kind(), std::io::ErrorKind::AddrInUse);
    assert!(
        !as_io.to_string().contains(&socket.display().to_string()),
        "no path in the text (ADR-159)"
    );
    let _client = UnixStream::connect(&socket).unwrap();
    let incoming = first.accept().unwrap();
    assert!(incoming.identify(&OwnerId::current().unwrap()).is_ok());
}

/// Review M4, kept for a broker older than PR-6 that takes no lock: with the lock free but a listener still
/// answering on the socket, the bind refuses rather than steal it, and the live socket keeps answering.
#[test]
fn bind_refuses_when_a_broker_without_the_lock_still_answers() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    let old = UnixListener::bind(&socket).unwrap();
    let refused = Listener::bind(&endpoint, lock(&endpoint), ListenerOptions::unlimited());
    assert!(matches!(refused, Err(IpcError::AlreadyServing)));
    let _client = UnixStream::connect(&socket).unwrap();
    assert!(old.accept().is_ok(), "the old broker still serves");
}

/// A socket file nobody answers on (a broker that died) is removed and bound again.
#[test]
fn bind_replaces_a_dead_socket_file() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    drop(UnixListener::bind(&socket).unwrap());
    assert!(socket.exists(), "the dead socket file is left behind");
    assert!(UnixStream::connect(&socket).is_err());
    let listener = bind(&endpoint);
    let _client = UnixStream::connect(&socket).unwrap();
    assert!(listener.accept().is_ok());
}

/// §8.2: whatever non-directory sits at the socket path is removed under the lock — a dangling link included,
/// which `exists()` used to read as "no socket" — and is never followed; a directory refuses.
#[test]
fn a_link_or_a_file_at_the_socket_path_is_replaced_and_a_directory_refuses() {
    let (dir, endpoint, socket) = vault_with_run_dir();
    let target = dir.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, &socket).unwrap();
    let listener = bind(&endpoint);
    assert!(!target.exists(), "the link was not followed");
    drop(listener);

    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, b"not a socket").unwrap();
    drop(bind(&endpoint));

    std::fs::remove_file(&socket).unwrap();
    std::fs::create_dir(&socket).unwrap();
    let refused = Listener::bind(&endpoint, lock(&endpoint), ListenerOptions::unlimited());
    assert!(matches!(refused, Err(IpcError::RunDirUnsafe(_))));
}

/// From PR-6 the lock creates a missing run folder, `0700` (before, the bind needed the broker's
/// `atomic::ensure_dir` to have made it).
#[test]
fn the_lock_creates_a_missing_run_folder_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let _listener = bind(&endpoint);
    assert_eq!(mode(&dir.path().join(RUN_DIR)), 0o700);
}

/// P-1: a run folder that is a link to a folder elsewhere is refused before anything is created or bound there.
#[test]
fn a_symlinked_run_folder_is_refused_before_bind() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let err = BrokerLock::acquire(&endpoint, Duration::ZERO).unwrap_err();
    assert!(
        matches!(err, IpcError::RunDirUnsafe(why) if why.contains("symbolic link")),
        "{err:?}"
    );
    assert_eq!(err.code(), "run_dir_unsafe");
    assert!(
        std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
        "nothing was created through the link"
    );
    assert_eq!(
        mode(&elsewhere),
        0o755,
        "the link's target was not chmodded"
    );
}

/// P-2: a vault folder that group or others can write is refused, before the run folder is even created in it.
#[test]
fn a_group_writable_vault_folder_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let err = BrokerLock::acquire(&endpoint, Duration::ZERO).unwrap_err();
    assert!(
        matches!(err, IpcError::RunDirUnsafe(why) if why.contains("writable by group or others")),
        "{err:?}"
    );
    assert!(
        !err.to_string().contains(&dir.path().display().to_string()),
        "no path in the text (ADR-159): {err}"
    );
    assert!(!dir.path().join(RUN_DIR).exists(), "no run folder was made");
    // The owner fixes the mode, and the same vault starts.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(BrokerLock::acquire(&endpoint, Duration::ZERO).is_ok());
}

/// P-3: the lock file is opened without following a link, so a link planted at its path is refused and its target
/// is not created.
#[test]
fn a_symlink_at_the_lock_path_is_refused() {
    let (dir, endpoint, _socket) = vault_with_run_dir();
    let target = dir.path().join("planted");
    std::os::unix::fs::symlink(&target, dir.path().join(RUN_DIR).join("broker.lock")).unwrap();
    let err = BrokerLock::acquire(&endpoint, Duration::ZERO).unwrap_err();
    assert!(
        matches!(err, IpcError::RunDirUnsafe(why) if why.contains("lock file")),
        "{err:?}"
    );
    assert!(!target.exists(), "the link's target was not created");
}

/// The probe the CLI's restore runs: a live listener is serving; no socket, or a dead socket file with no lock
/// held, is not.
#[test]
fn broker_is_serving_sees_a_live_listener_and_not_a_dead_socket() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    assert!(!broker_is_serving(&endpoint).unwrap(), "no socket");
    drop(UnixListener::bind(&socket).unwrap());
    assert!(!broker_is_serving(&endpoint).unwrap(), "a dead socket file");
    let _listener = bind(&endpoint);
    assert!(broker_is_serving(&endpoint).unwrap(), "a live listener");
}

/// §4.5: a broker that holds the lock is serving before it binds (it may be in rotation recovery), so a restore
/// is refused then too; once the lock is released, it is not. The probe's own shared lock is dropped at once and
/// does not stop a broker taking the lock.
#[test]
fn the_restore_probe_sees_a_broker_that_holds_the_lock_but_has_not_bound() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    let held = lock(&endpoint);
    assert!(!socket.exists(), "nothing is bound");
    assert!(broker_is_serving(&endpoint).unwrap(), "the lock is held");
    drop(held);
    assert!(!broker_is_serving(&endpoint).unwrap(), "the lock is free");
    assert!(
        BrokerLock::acquire(&endpoint, Duration::ZERO).is_ok(),
        "the probe left no lock behind"
    );
}

/// A connection from another owner is closed before a byte is read or written: the client reads end of stream.
#[test]
fn a_stranger_is_closed_with_no_byte_written() {
    let (_dir, endpoint, socket) = vault_with_run_dir();
    let listener = bind(&endpoint);
    let mut client = UnixStream::connect(&socket).unwrap();
    // Before the refusal closes the other end: macOS refuses a timeout after that (`EINVAL`).
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let incoming = listener.accept().unwrap();
    let refusal = incoming
        .identify(&OwnerId::for_test(u32::MAX - 1))
        .err()
        .expect("another owner is refused");
    assert_eq!(refusal, credmgr_ipc::Refusal::NotOwner);
    assert_eq!(refusal.code(), "not_owner");
    let mut got = Vec::new();
    assert_eq!(
        client.read_to_end(&mut got).unwrap(),
        0,
        "zero bytes, then EOF"
    );
}
