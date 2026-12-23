//! Peer identity over a real socket (`docs/36_IPC_CRATE.md §7.2`, §7.3; doc 28 §14), as `peer.rs` read it before
//! X03: the kernel's credentials for the owner and pid, the process table for the working folder; and, from PR-2,
//! the start time that ties the pid to one process.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use credmgr_ipc::{
    BrokerLock, Endpoint, LineRead, Listener, ListenerOptions, OwnerId, ProcRef, ProcStart,
    ProcessTable, SystemProcessTable, RUN_DIR, SOCKET_NAME,
};

/// Set in the environment of a child copy of this test binary: the socket the child connects to before it exits.
const CONNECT_ENV: &str = "CREDMGR_IPC_TEST_CONNECT_TO";

/// Not a test of its own: run as a child by `cwd_and_start_are_none_for_an_exited_peer`, it connects to the socket
/// named in [`CONNECT_ENV`] and exits. Without that variable it does nothing.
#[test]
fn child_connects_and_exits() {
    if let Some(socket) = std::env::var_os(CONNECT_ENV) {
        let _ = UnixStream::connect(Path::new(&socket)).expect("the child connects");
    }
}

#[test]
fn identifies_its_own_peer_owner_pid_start_and_cwd() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let listener = Listener::bind(
        &endpoint,
        BrokerLock::acquire(&endpoint, std::time::Duration::ZERO).unwrap(),
        ListenerOptions::unlimited(),
    )
    .unwrap();
    let mut client = UnixStream::connect(dir.path().join(RUN_DIR).join(SOCKET_NAME)).unwrap();

    let me = OwnerId::current().unwrap();
    let mut conn = listener
        .accept()
        .unwrap()
        .identify(&me)
        .expect("the test's own process is the owner");
    let peer = conn.peer().clone();
    assert_eq!(peer.owner(), &me);
    assert_eq!(peer.pid(), std::process::id(), "the client is this process");
    // I-3: the start time is read right after the credentials, and it is this process's.
    let start = SystemProcessTable
        .start_of(std::process::id())
        .expect("this process's start time");
    assert_eq!(peer.start(), Some(start));
    assert_eq!(
        peer.proc_ref(),
        Some(ProcRef {
            pid: std::process::id(),
            start
        })
    );
    // The table answers about this process.
    let me_ref = peer.proc_ref().unwrap();
    assert_eq!(SystemProcessTable.owner_of(me_ref), Some(me.clone()));
    let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
    assert_eq!(SystemProcessTable.exe_path(me_ref), Some(exe.clone()));
    assert_eq!(
        SystemProcessTable.exe_name(me_ref).as_deref(),
        exe.file_name().and_then(|n| n.to_str())
    );
    assert_eq!(
        SystemProcessTable.arg1(me_ref),
        std::env::args().nth(1),
        "argv[1] as the OS records it"
    );
    let parent = SystemProcessTable
        .parent_of(me_ref)
        .expect("the test runner has a parent");
    assert_eq!(
        Some(parent.start),
        SystemProcessTable.start_of(parent.pid),
        "the parent is a live process, by its own start time"
    );
    assert!(SystemProcessTable.session_leader(me_ref).is_some());
    // macOS reads the folder strictly as UTF-8, Linux lossily (I-4); a temporary test folder is plain ASCII.
    // The kernel reports the resolved folder, so compare with the canonical form of the test's own.
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert_eq!(peer.cwd(), Some(cwd.to_str().unwrap()));
    let debug = format!("{peer:?}");
    assert!(
        !debug.contains(cwd.to_str().unwrap()),
        "Debug never prints the folder: {debug}"
    );
    assert!(debug.contains("cwd_known: true"), "{debug}");

    // One request line in, one reply line out.
    client.write_all(b"{\"id\":\"1\"}\n").unwrap();
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Line);
    assert_eq!(buf.as_slice(), b"{\"id\":\"1\"}\n");
    conn.write_reply(b"{\"id\":\"1\",\"ok\":true}").unwrap();
    let mut reply = String::new();
    BufReader::new(&client).read_line(&mut reply).unwrap();
    assert_eq!(reply, "{\"id\":\"1\",\"ok\":true}\n");

    // The client closes: end of stream.
    drop(client);
    buf.clear();
    assert_eq!(conn.read_request(&mut buf).unwrap(), LineRead::Eof);
}

/// A peer that connected and then exited before the broker identified it: on Linux the kernel still reports its owner and
/// pid, but the process table no longer has it, so neither its start time nor its working folder is known.
#[test]
fn cwd_and_start_are_none_for_an_exited_peer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
    let listener = Listener::bind(
        &endpoint,
        BrokerLock::acquire(&endpoint, std::time::Duration::ZERO).unwrap(),
        ListenerOptions::unlimited(),
    )
    .unwrap();
    let socket = dir.path().join(RUN_DIR).join(SOCKET_NAME);

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_connects_and_exits", "--test-threads=1"])
        .env(CONNECT_ENV, &socket)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = status.id();
    let mut child = status;
    assert!(
        child.wait().unwrap().success(),
        "the child connected and exited"
    );
    // `wait` reaped it: its pid is no longer in the process table.

    let me = OwnerId::current().unwrap();
    let identified = listener.accept().unwrap().identify(&me);
    // macOS drops the peer's credentials with the peer, so nothing says whose connection it was: refused, never served.
    if cfg!(target_os = "macos") {
        assert_eq!(
            identified.err().expect("no owner is known"),
            credmgr_ipc::Refusal::Unidentified
        );
        return;
    }
    let conn = identified.expect("the child ran as this owner");
    let peer = conn.peer();
    assert_eq!(peer.owner(), &me);
    assert_eq!(peer.pid(), child_pid);
    assert_eq!(peer.start(), None);
    assert_eq!(peer.cwd(), None);
    assert_eq!(peer.proc_ref(), None);
}

/// A `ProcRef` names one process: the real table answers nothing for this process's pid with another start time
/// (the shape of a pid that was reused), and a fake table that holds a newcomer at the pid answers about the
/// newcomer only when asked by the newcomer's start.
#[test]
fn a_reused_pid_is_not_the_process_it_replaced() {
    let pid = std::process::id();
    let real = SystemProcessTable.start_of(pid).unwrap();
    let stale = ProcStart::for_test(1);
    assert_ne!(real, stale);
    let gone = ProcRef { pid, start: stale };
    assert_eq!(SystemProcessTable.owner_of(gone), None);
    assert_eq!(SystemProcessTable.exe_path(gone), None);
    assert_eq!(SystemProcessTable.exe_name(gone), None);
    assert_eq!(SystemProcessTable.arg1(gone), None);
    assert_eq!(SystemProcessTable.parent_of(gone), None);
    assert_eq!(SystemProcessTable.session_leader(gone), None);
    assert_eq!(SystemProcessTable.display_name(gone), None);
    let live = ProcRef { pid, start: real };
    assert!(SystemProcessTable.owner_of(live).is_some());

    /// pid 7 was a process that started at 1; it exited and a newcomer started at 2 under the same pid.
    struct Reused;
    impl ProcessTable for Reused {
        fn start_of(&self, pid: u32) -> Option<ProcStart> {
            (pid == 7).then(|| ProcStart::for_test(2))
        }
        fn parent_of(&self, _: ProcRef) -> Option<ProcRef> {
            None
        }
        fn owner_of(&self, p: ProcRef) -> Option<OwnerId> {
            (self.start_of(p.pid) == Some(p.start)).then(|| OwnerId::for_test(0))
        }
        fn exe_path(&self, p: ProcRef) -> Option<std::path::PathBuf> {
            (self.start_of(p.pid) == Some(p.start)).then(|| "/newcomer".into())
        }
        fn exe_name(&self, p: ProcRef) -> Option<String> {
            self.exe_path(p).map(|_| "newcomer".to_string())
        }
        fn arg1(&self, _: ProcRef) -> Option<String> {
            None
        }
        fn session_leader(&self, _: ProcRef) -> Option<ProcRef> {
            None
        }
    }
    let old = ProcRef {
        pid: 7,
        start: ProcStart::for_test(1),
    };
    assert_eq!(
        Reused.owner_of(old),
        None,
        "the newcomer's owner is not the old process's"
    );
    assert_eq!(Reused.exe_name(old), None);
    assert_eq!(
        Reused.display_name(old),
        None,
        "the default name is exe_name's"
    );
    // The peer the broker saw carried the old start: the who-asked line names nothing for it.
    let peer_of_old = credmgr_ipc::PeerIdentity::for_test(OwnerId::for_test(0), 7, None);
    assert_eq!(peer_of_old.start(), None);
    assert_eq!(
        credmgr_ipc::describe(&Reused, &peer_of_old),
        "pid 7 (not found)"
    );
}
