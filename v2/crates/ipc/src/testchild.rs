//! Tests only: a server in a child process, so a test can talk to a listener that is not itself
//! (`docs/36_IPC_CRATE.md §7.7`). The child is this unit-test binary run again with the one test
//! [`child_entry`] selected and [`ROLE_ENV`] set; without that variable the test does nothing.
#![cfg(all(test, unix))]

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::{BrokerLock, Endpoint, LineRead, Listener, ListenerOptions, OwnerId};

/// Set in the child's environment: the vault folder whose endpoint it serves.
const ROLE_ENV: &str = "CREDMGR_IPC_TEST_CHILD_SERVES";
/// Set in the child's environment as well: it uses up its descriptors once it is listening (X03 PR-6, doc 36
/// §8.5), and gives them back when the parent writes `free` on its stdin.
const HOARD_ENV: &str = "CREDMGR_IPC_TEST_CHILD_HOARDS";
/// Each line the child prints for the parent starts with this.
const MARK: &str = "IPC-CHILD ";

/// The child's body. It takes the vault's lock, binds its endpoint, says `ready`, then for each connection
/// identifies the peer and reads one request line: `eof` when the client sent nothing, otherwise it answers one
/// line and says `line`. It serves until the parent kills it.
///
/// With [`HOARD_ENV`] set it first lowers its descriptor limit and opens files until none is left, so every
/// `accept` runs out of descriptors. On its stdin, `count` makes it say `pauses=<n>` (the times `accept` paused
/// for a descriptor) and `free` makes it close the files and say `freed`.
#[test]
fn child_entry() {
    let Some(vault) = std::env::var_os(ROLE_ENV) else {
        return;
    };
    let endpoint = Endpoint::for_vault_dir(Path::new(&vault)).expect("endpoint");
    let lock = BrokerLock::acquire(&endpoint, std::time::Duration::from_secs(2)).expect("lock");
    let listener = Listener::bind(&endpoint, lock, ListenerOptions::unlimited()).expect("bind");
    if std::env::var_os(HOARD_ENV).is_some() {
        hoard_descriptors();
    }
    println!("{MARK}ready");
    let me = OwnerId::current().expect("owner");
    loop {
        let Ok(incoming) = listener.accept() else {
            return;
        };
        let Ok(mut conn) = incoming.identify(&me) else {
            println!("{MARK}refused");
            continue;
        };
        let mut buf = Zeroizing::new(Vec::new());
        match conn.read_request(&mut buf) {
            Ok(LineRead::Line) => {
                let _ = conn.write_reply(b"{\"id\":\"1\",\"ok\":true}");
                println!("{MARK}line");
            }
            Ok(_) => println!("{MARK}eof"),
            Err(_) => println!("{MARK}error"),
        }
    }
}

/// Lowers the descriptor limit and opens `/dev/null` until the open fails for want of a descriptor, then serves
/// the parent's `count` and `free` on a thread started before the limit, which needs none of its own.
fn hoard_descriptors() {
    let hoard: Arc<Mutex<Vec<File>>> = Arc::new(Mutex::new(Vec::new()));
    let freed = Arc::clone(&hoard);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            match line.as_deref().unwrap_or("") {
                "count" => println!(
                    "{MARK}pauses={}",
                    crate::listener::ACCEPT_PAUSES.load(std::sync::atomic::Ordering::SeqCst)
                ),
                "free" => {
                    freed.lock().unwrap().clear();
                    println!("{MARK}freed");
                }
                _ => return,
            }
        }
    });
    crate::sys::lower_fd_limit_for_test(64).expect("lower the descriptor limit");
    let mut files = hoard.lock().unwrap();
    let last = loop {
        match File::open("/dev/null") {
            Ok(f) => files.push(f),
            Err(e) => break e,
        }
    };
    assert_eq!(
        crate::sys::accept_retry(&last),
        crate::listener::AcceptRetry::AfterPause,
        "the open failed for want of a descriptor: {last}"
    );
}

/// A child process serving `vault`'s endpoint; killed when dropped.
pub(crate) struct ChildServer {
    child: Child,
    out: BufReader<ChildStdout>,
    input: ChildStdin,
}

impl ChildServer {
    /// Starts the child and waits until it is listening.
    pub(crate) fn spawn(vault: &Path) -> ChildServer {
        ChildServer::start(vault, false)
    }

    /// Starts a child that has used up its descriptors by the time it says `ready` (see [`child_entry`]).
    pub(crate) fn spawn_hoarding(vault: &Path) -> ChildServer {
        ChildServer::start(vault, true)
    }

    fn start(vault: &Path, hoard: bool) -> ChildServer {
        let exe = std::env::current_exe().expect("the test binary");
        let mut cmd = Command::new(exe);
        cmd.args([
            "testchild::child_entry",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE_ENV, vault)
        .env_remove(HOARD_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        if hoard {
            cmd.env(HOARD_ENV, "1");
        }
        let mut child = cmd.spawn().expect("start the child server");
        let out = BufReader::new(child.stdout.take().expect("piped stdout"));
        let input = child.stdin.take().expect("piped stdin");
        let mut server = ChildServer { child, out, input };
        assert_eq!(server.next_event(), "ready", "the child is listening");
        server
    }

    /// Writes one line on the child's stdin.
    pub(crate) fn send(&mut self, line: &str) {
        writeln!(self.input, "{line}").expect("write to the child");
        self.input.flush().expect("flush to the child");
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The child's next report: `ready`, `eof`, `line`, `refused` or `error`.
    pub(crate) fn next_event(&mut self) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.out.read_line(&mut line).expect("read the child");
            assert!(n > 0, "the child exited");
            // The harness may print the test's name on the same line first.
            if let Some(at) = line.find(MARK) {
                return line[at + MARK.len()..].trim_end().to_string();
            }
        }
    }
}

impl Drop for ChildServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
