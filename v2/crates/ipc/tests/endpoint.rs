//! The endpoint (`docs/36_IPC_CRATE.md §4.1`; doc 28 §4.2 E-1…E-3).
#![cfg(unix)]

use std::path::PathBuf;
use std::time::Duration;

use credmgr_ipc::{
    round_trip, BrokerLock, ClientOptions, Endpoint, IpcError, RUN_DIR, SOCKET_NAME,
    SOCKET_PATH_MAX,
};

/// A vault folder whose socket path is exactly `len` bytes long.
fn vault_whose_socket_is(len: usize) -> PathBuf {
    let tail = format!("/{RUN_DIR}/{SOCKET_NAME}").len();
    PathBuf::from(format!("/{}", "v".repeat(len - tail - 1)))
}

/// E-2 (X03 PR-6): a socket path longer than the system's `sun_path` takes is refused when the endpoint is built,
/// so neither the broker's lock and bind nor a client's connect is ever tried with it; the text names the lengths
/// and the fix, never the path. One byte shorter is accepted.
#[test]
fn a_socket_path_over_the_limit_is_refused_before_bind_and_connect() {
    let fits = vault_whose_socket_is(SOCKET_PATH_MAX);
    let endpoint = Endpoint::for_vault_dir(&fits).expect("a path at the limit fits");
    assert_eq!(endpoint.to_string().len(), SOCKET_PATH_MAX);

    let over = vault_whose_socket_is(SOCKET_PATH_MAX + 1);
    let err = Endpoint::for_vault_dir(&over).unwrap_err();
    assert!(
        matches!(err, IpcError::PathTooLong { len, max } if len == SOCKET_PATH_MAX + 1 && max == SOCKET_PATH_MAX),
        "{err:?}"
    );
    assert_eq!(err.code(), "path_too_long");
    let text = err.to_string();
    assert!(text.contains("shorter path"), "{text}");
    assert!(
        !text.contains(over.to_str().unwrap()),
        "no path in the text (ADR-159)"
    );

    // No endpoint exists for the long path, so there is nothing to lock, bind or connect to; the short one still
    // reaches those steps (here: nothing listens).
    let err = round_trip(&endpoint, b"{}", &ClientOptions::default()).unwrap_err();
    assert!(matches!(err, IpcError::NotRunning(_)), "{err:?}");
    assert!(
        BrokerLock::acquire(&endpoint, Duration::ZERO).is_err(),
        "no such vault folder"
    );
}
