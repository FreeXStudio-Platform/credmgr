//! The client's round trip over a real socket (`docs/36_IPC_CRATE.md §4.5`, §7.4; doc 28 §14), against a listener
//! from this crate playing the broker.
#![cfg(unix)]

use std::time::Duration;

use credmgr_ipc::{
    round_trip, BrokerLock, ClientOptions, Endpoint, IpcError, LineRead, Listener, ListenerOptions,
    OwnerId, RUN_DIR,
};

fn vault() -> (tempfile::TempDir, Endpoint) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    (dir, endpoint)
}

/// Serves one connection: reads one request line, hands it to `answer`, and writes back what it returns (nothing
/// written when it returns `None`; the connection is then held for `hold` before it closes).
fn serve_one(
    endpoint: &Endpoint,
    answer: impl FnOnce(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    hold: Duration,
) -> std::thread::JoinHandle<()> {
    let listener = Listener::bind(
        endpoint,
        BrokerLock::acquire(endpoint, Duration::ZERO).unwrap(),
        ListenerOptions::unlimited(),
    )
    .unwrap();
    std::thread::spawn(move || {
        let mut conn = listener
            .accept()
            .unwrap()
            .identify(&OwnerId::current().unwrap())
            .unwrap();
        let mut buf = zeroize::Zeroizing::new(Vec::new());
        assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Line);
        match answer(&buf) {
            Some(reply) => conn.write_reply(&reply).unwrap(),
            None => std::thread::sleep(hold),
        }
    })
}

#[test]
fn one_request_line_out_one_reply_line_back() {
    let (_dir, endpoint) = vault();
    let server = serve_one(
        &endpoint,
        |line| {
            assert_eq!(line, b"{\"id\":\"7\",\"op\":\"vault.status\"}\n");
            Some(b"{\"id\":\"7\",\"ok\":true}".to_vec())
        },
        Duration::ZERO,
    );
    let reply = round_trip(
        &endpoint,
        b"{\"id\":\"7\",\"op\":\"vault.status\"}",
        &ClientOptions::default(),
    )
    .unwrap();
    assert_eq!(reply.as_slice(), b"{\"id\":\"7\",\"ok\":true}\n");
    server.join().unwrap();
}

#[test]
fn no_broker_is_not_running() {
    let (_dir, endpoint) = vault();
    let err = round_trip(&endpoint, b"{}", &ClientOptions::default()).unwrap_err();
    assert!(matches!(err, IpcError::NotRunning(_)), "{err:?}");
    assert_eq!(err.code(), "not_running");
    assert!(
        !err.to_string().contains(&endpoint.to_string()),
        "no path in the text (ADR-159): {err}"
    );
}

#[test]
fn a_broker_that_closes_without_answering_is_closed() {
    let (_dir, endpoint) = vault();
    let server = serve_one(&endpoint, |_| None, Duration::ZERO);
    let err = round_trip(&endpoint, b"{}", &ClientOptions::default()).unwrap_err();
    assert!(matches!(err, IpcError::Closed), "{err:?}");
    server.join().unwrap();
}

#[test]
fn round_trip_times_out_when_asked_and_says_the_op_may_have_run() {
    let (_dir, endpoint) = vault();
    let server = serve_one(&endpoint, |_| None, Duration::from_secs(2));
    let opts = ClientOptions {
        read_timeout: Some(Duration::from_millis(200)),
        ..ClientOptions::default()
    };
    let err = round_trip(&endpoint, b"{}", &opts).unwrap_err();
    assert!(
        matches!(err, IpcError::TimedOut(d) if d == Duration::from_millis(200)),
        "{err:?}"
    );
    assert!(err.to_string().contains("may still have done"), "{err}");
    server.join().unwrap();
}
