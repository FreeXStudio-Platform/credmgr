//! The listener's limits (`docs/36_IPC_CRATE.md §4.4`, §4.7, §7.7, §8.5; X03 PR-6): a deadline per request line
//! (TO-2), a deadline per reply, and at most `max_connections` connections at once. Each test sets its own short
//! timeouts through `ListenerOptions`, and every bound it checks has seconds of margin, so a slow machine makes a
//! test slower, never wrong.
#![cfg(unix)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use credmgr_ipc::{BrokerLock, Connection, Endpoint, LineRead, Listener, ListenerOptions, OwnerId};
use zeroize::Zeroizing;

/// A vault folder, its endpoint and a listener bound with `opts`.
fn listening(opts: ListenerOptions) -> (tempfile::TempDir, Endpoint, Listener) {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let lock = BrokerLock::acquire(&endpoint, Duration::ZERO).unwrap();
    let listener = Listener::bind(&endpoint, lock, opts).unwrap();
    (dir, endpoint, listener)
}

fn socket(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path()
        .join(credmgr_ipc::RUN_DIR)
        .join(credmgr_ipc::SOCKET_NAME)
}

fn accept_one(listener: &Listener) -> Connection {
    let me = OwnerId::current().unwrap();
    listener
        .accept()
        .unwrap()
        .identify(&me)
        .expect("our own process is the owner")
}

fn idle(timeout: Duration) -> ListenerOptions {
    ListenerOptions {
        idle_timeout: Some(timeout),
        ..ListenerOptions::unlimited()
    }
}

/// A client that sends nothing is closed once the idle timeout has passed, and not before.
#[test]
fn an_idle_connection_is_closed_after_the_idle_timeout() {
    let timeout = Duration::from_millis(300);
    let (dir, _endpoint, listener) = listening(idle(timeout));
    let mut client = UnixStream::connect(socket(&dir)).unwrap();
    // Now, while both ends are open: macOS refuses a timeout on a socket whose peer has closed (`EINVAL`).
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut conn = accept_one(&listener);

    let started = Instant::now();
    let mut buf = Zeroizing::new(Vec::new());
    let err = conn
        .read_request(&mut buf)
        .expect_err("the idle line times out");
    let waited = started.elapsed();
    assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
    assert!(
        waited >= timeout,
        "closed after {waited:?}, before the timeout"
    );
    assert!(
        waited < Duration::from_secs(20),
        "closed only after {waited:?}"
    );
    drop(conn);

    let mut rest = Vec::new();
    assert_eq!(client.read_to_end(&mut rest).unwrap(), 0, "closed, no byte");
}

/// TO-2's point (§8.5): a peer that sends one byte at a time would reset a per-read timeout for ever. The deadline
/// is for the whole line, so the drip is cut off at it — long before the 20 s the client would drip for.
#[test]
fn a_slow_drip_line_is_closed_at_the_deadline() {
    let timeout = Duration::from_secs(1);
    let (dir, _endpoint, listener) = listening(idle(timeout));
    let path = socket(&dir);
    let dripper = std::thread::spawn(move || {
        let mut client = UnixStream::connect(path).unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while Instant::now() < until {
            if client.write_all(b"x").is_err() {
                return true; // the server closed the connection
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    });
    let mut conn = accept_one(&listener);

    let started = Instant::now();
    let mut buf = Zeroizing::new(Vec::new());
    let err = conn.read_request(&mut buf).expect_err("the drip times out");
    let waited = started.elapsed();
    assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
    assert!(waited >= timeout, "closed after {waited:?}");
    assert!(
        waited < Duration::from_secs(10),
        "a per-read timeout would have let the drip run: closed after {waited:?}"
    );
    assert!(!buf.is_empty(), "the drip did arrive, byte by byte");
    drop(conn);
    assert!(
        dripper.join().unwrap(),
        "the client saw the connection close"
    );
}

/// The broker is not timed while it works on a request (a Touch ID prompt can take minutes): only the wait for a
/// line is. A reply written long after the idle timeout arrives, and the next line gets a deadline of its own.
#[test]
fn a_touch_id_wait_is_not_timed() {
    let timeout = Duration::from_millis(300);
    let (dir, _endpoint, listener) = listening(idle(timeout));
    let mut client = UnixStream::connect(socket(&dir)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut conn = accept_one(&listener);

    client.write_all(b"{\"id\":\"1\"}\n").unwrap();
    let mut buf = Zeroizing::new(Vec::new());
    assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Line);
    // The "prompt": four idle timeouts with the request in hand.
    std::thread::sleep(timeout * 4);
    conn.write_reply(b"{\"id\":\"1\",\"ok\":true}").unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let mut reply = String::new();
    reader.read_line(&mut reply).unwrap();
    assert_eq!(reply, "{\"id\":\"1\",\"ok\":true}\n");

    // A second request on the same connection is read normally: its deadline starts with its own wait.
    client.write_all(b"{\"id\":\"2\"}\n").unwrap();
    buf.clear();
    assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Line);
    assert_eq!(&buf[..], b"{\"id\":\"2\"}\n");
    // And a third that never comes is timed out.
    buf.clear();
    let err = conn.read_request(&mut buf).expect_err("nothing more comes");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
}

/// A reply the client never reads cannot be written within the write timeout: `write_reply` gives up with
/// `TimedOut` (a deadline for the whole reply, so a trickle of acknowledgements cannot stretch it), and the caller
/// drops the connection, so the client gets only what the socket buffer held, then the end. The broker's
/// `serve_connection` wipes its copies of the reply on that path too.
#[test]
fn a_client_that_never_reads_is_dropped_and_the_reply_wiped() {
    let timeout = Duration::from_millis(300);
    let opts = ListenerOptions {
        write_timeout: Some(timeout),
        ..ListenerOptions::unlimited()
    };
    let (dir, _endpoint, listener) = listening(opts);
    let mut client = UnixStream::connect(socket(&dir)).unwrap();
    // Now, while both ends are open: macOS refuses a timeout on a socket whose peer has closed (`EINVAL`).
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut conn = accept_one(&listener);

    client.write_all(b"{\"id\":\"1\"}\n").unwrap();
    let mut buf = Zeroizing::new(Vec::new());
    assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Line);

    let reply = Zeroizing::new(vec![b'a'; 64 * 1024 * 1024]);
    let started = Instant::now();
    let err = conn
        .write_reply(&reply)
        .expect_err("nobody reads the reply");
    let waited = started.elapsed();
    assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
    assert!(waited >= timeout, "gave up after {waited:?}");
    assert!(
        waited < Duration::from_secs(20),
        "gave up only after {waited:?}"
    );
    drop(conn);
    drop(reply);

    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    assert!(
        got.len() < 64 * 1024 * 1024,
        "the reply was dropped, not delivered ({} bytes reached the client)",
        got.len()
    );
    assert!(!got.contains(&b'\n'), "no complete reply line arrived");
}

/// 129 connections at once can fill the kernel's own queue before the listener's thread has run, and macOS then refuses instead of
/// waiting: that is a busy machine, not the listener's limit, so it is tried again.
fn connect_when_there_is_room(path: &std::path::Path) -> UnixStream {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return s,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("connecting: {e}"),
        }
    }
}

/// At 128 connections (the default) `accept` waits: the 129th client queues in the kernel's backlog, and is
/// accepted as soon as one of the 128 closes.
#[test]
fn the_129th_connection_waits_for_a_slot() {
    let (dir, _endpoint, listener) = listening(ListenerOptions::default());
    let (accepted, arrivals) = mpsc::channel::<Connection>();
    std::thread::spawn(move || {
        let me = OwnerId::current().unwrap();
        while let Ok(incoming) = listener.accept() {
            let Ok(conn) = incoming.identify(&me) else {
                return;
            };
            if accepted.send(conn).is_err() {
                return;
            }
        }
    });

    let path = socket(&dir);
    let clients: Vec<UnixStream> = (0..129)
        .map(|_| connect_when_there_is_room(&path))
        .collect();
    let mut held = Vec::new();
    for n in 0..128 {
        let conn = arrivals
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("connection {} was not accepted", n + 1));
        held.push(conn);
    }
    assert!(
        matches!(
            arrivals.recv_timeout(Duration::from_millis(500)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "the 129th connection must wait while 128 are open"
    );

    drop(held.pop());
    let late = arrivals
        .recv_timeout(Duration::from_secs(30))
        .expect("the 129th is accepted once a slot is free");
    held.push(late);
    assert_eq!(held.len(), 128);
    drop(clients);
}
