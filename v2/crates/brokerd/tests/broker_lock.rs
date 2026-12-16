//! X03 PR-6 (`docs/36_IPC_CRATE.md §4.4`, §5, §7.7, §8.2; ADR-182 point 4): the real `credmgrd` holds
//! `run/broker.lock` for its life, taken before rotation recovery. A second broker of the same vault exits
//! `another_broker_serving` before it touches the vault, whatever order the two start in.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use credmgr_ipc::{BrokerLock, ClientOptions, Endpoint};

/// One broker's folders, under a short root in `/tmp` (a socket path must stay under ~104 bytes).
struct Home {
    root: tempfile::TempDir,
}

impl Home {
    fn new() -> Home {
        let root = tempfile::Builder::new()
            .prefix("cmbl")
            .tempdir_in("/tmp")
            .expect("temp root");
        Home { root }
    }

    fn vault(&self) -> PathBuf {
        self.root.path().join("v")
    }

    /// A `credmgrd` over this vault, with its diagnostic log in `log-<tag>/`.
    fn broker(&self, tag: &str) -> Child {
        Command::new(env!("CARGO_BIN_EXE_credmgrd"))
            .env("HOME", self.root.path())
            .env("CREDMGR_VAULT_DIR", self.vault())
            .env("CREDMGR_STATE_DIR", self.root.path().join("s"))
            .env("CREDMGR_LOG_DIR", self.log_dir(tag))
            .env("CREDMGR_DIAG_LOG", "1")
            .env_remove("CREDMGR_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn credmgrd")
    }

    fn log_dir(&self, tag: &str) -> PathBuf {
        self.root.path().join(format!("log-{tag}"))
    }

    fn diag_log(&self, tag: &str) -> String {
        std::fs::read_to_string(self.log_dir(tag).join(credmgr_brokerd::diag_log::FILE_NAME))
            .unwrap_or_default()
    }
}

/// Waits (at most `within`) for the child to exit and returns what it printed.
fn exited_within(child: Child, within: Duration) -> Option<Output> {
    let mut child = child;
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if child.try_wait().expect("try_wait").is_some() {
            return Some(child.wait_with_output().expect("output"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn socket_of(vault: &Path) -> PathBuf {
    vault
        .join(credmgr_ipc::RUN_DIR)
        .join(credmgr_ipc::SOCKET_NAME)
}

/// A broker that holds the lock (here the test itself, in the moment before it would bind) makes a second one exit
/// before rotation recovery: its log has no `recovery` line, it binds nothing, and it says why without a path.
#[test]
fn a_second_broker_exits_before_recovery() {
    let home = Home::new();
    std::fs::create_dir_all(home.vault()).unwrap();
    let endpoint = Endpoint::for_vault_dir(&home.vault()).unwrap();
    let held = BrokerLock::acquire(&endpoint, Duration::ZERO).expect("the test holds the lock");

    let second = home.broker("second");
    let out = exited_within(second, Duration::from_secs(30)).expect("the second broker exits");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("another credmgrd is already serving this vault"),
        "{stderr}"
    );
    assert!(
        !stderr.contains(home.root.path().to_str().unwrap()),
        "no path in the message (ADR-159): {stderr}"
    );
    let log = home.diag_log("second");
    assert!(
        log.contains("event=exit reason=another_broker_serving"),
        "{log}"
    );
    assert!(!log.contains("event=recovery"), "recovery never ran: {log}");
    assert!(
        !socket_of(&home.vault()).exists(),
        "the second broker bound nothing"
    );
    drop(held);
}

/// Two brokers started at the same moment over one vault: exactly one serves, and the other exits
/// `another_broker_serving` without having run recovery or replaced the winner's socket.
#[test]
fn two_brokers_started_together_leave_one_serving() {
    let home = Home::new();
    let mut a = Some(home.broker("a"));
    let mut b = Some(home.broker("b"));
    // Wait for one of them to exit (the loser waits up to 2 s for the lock, then stops).
    let deadline = Instant::now() + Duration::from_secs(30);
    let (loser_tag, loser, winner) = loop {
        assert!(Instant::now() < deadline, "neither broker exited");
        if a.as_mut().unwrap().try_wait().unwrap().is_some() {
            break ("a", a.take().unwrap(), b.take().unwrap());
        }
        if b.as_mut().unwrap().try_wait().unwrap().is_some() {
            break ("b", b.take().unwrap(), a.take().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut winner = winner;
    let out = loser.wait_with_output().unwrap();
    assert!(!out.status.success(), "the loser fails");
    let log = home.diag_log(loser_tag);
    assert!(
        log.contains("event=exit reason=another_broker_serving"),
        "{log}"
    );
    assert!(
        !log.contains("event=recovery"),
        "the loser ran no recovery: {log}"
    );

    // The winner serves: its socket answers a real request.
    let endpoint = Endpoint::for_vault_dir(&home.vault()).unwrap();
    // IPC-9a (X03 PR-6): this test binary is not beside the `credmgrd` it started, so it names it.
    let opts = ClientOptions {
        read_timeout: Some(Duration::from_secs(20)),
        also_trust: vec![env!("CARGO_BIN_EXE_credmgrd").into()],
        ..ClientOptions::default()
    };
    let mut answered = None;
    for _ in 0..500 {
        if let Ok(reply) = credmgr_ipc::round_trip(
            &endpoint,
            b"{\"id\":\"1\",\"op\":\"vault.status\",\"params\":{}}",
            &opts,
        ) {
            answered = Some(reply);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let reply = answered.expect("the winner answers");
    let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["id"], "1");
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(
        winner.try_wait().unwrap().is_none(),
        "the winner still runs"
    );
    let _ = winner.kill();
    let _ = winner.wait();
}
