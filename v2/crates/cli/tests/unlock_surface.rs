//! `credmgr unlock`, `credmgr unlock --export`, `CREDMGR_LEGACY_UNLOCK=1` and `credmgr gate verify --export`
//! (`30_TOKENS_AND_AGENT_SCOPE.md` §4.4, M-1, X08), against a scripted stand-in for `credmgrd` that records exactly
//! what the binary sends: which login it asks for (none, or a `terminal` one), and what it prints for each answer,
//! with §4.4's texts. The broker side of binding is `crates/brokerd/tests/login_binding.rs` and `isolation.rs` I-38;
//! `credmgr session` end to end is `broker_integration.rs`. Passphrases, codes and tokens here are made up.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::process::Stdio;
use std::sync::mpsc;

use credmgr_store::paths::VaultPaths;
use serde_json::{json, Value};

struct Fake {
    _dir: tempfile::TempDir,
    vault_dir: std::path::PathBuf,
    seen: mpsc::Receiver<Value>,
}

/// A broker that answers each connection with the next scripted response and
/// reports every request it received.
fn fake_broker(script: Vec<Value>) -> Fake {
    // /tmp, not $TMPDIR: a Unix socket path must stay under ~104 bytes.
    let dir = tempfile::Builder::new()
        .prefix("cus")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let vault_dir = dir.path().to_path_buf();
    let paths = VaultPaths::new(vault_dir.clone());
    std::fs::create_dir_all(paths.run_dir()).unwrap();
    std::fs::set_permissions(paths.run_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(paths.run_socket()).expect("bind the stand-in broker");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for reply in script {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut writer = stream.try_clone().unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            let _ = tx.send(request);
            writeln!(writer, "{reply}").unwrap();
        }
    });
    Fake {
        _dir: dir,
        vault_dir,
        seen: rx,
    }
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(fx: &Fake, args: &[&str], stdin: Option<&str>, legacy: bool) -> Out {
    let mut command = common::credmgr();
    if legacy {
        command.env("CREDMGR_LEGACY_UNLOCK", "1");
    } else {
        command.env_remove("CREDMGR_LEGACY_UNLOCK");
    }
    let mut child = command
        .args(args)
        .env("CREDMGR_VAULT_DIR", &fx.vault_dir)
        .env_remove("CREDMGR_TOKEN")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch credmgr");
    if let Some(text) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        let _ = pipe.write_all(text.as_bytes());
    }
    let out = child.wait_with_output().unwrap();
    Out {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

const LOGIN: &str = "cmt_0123456789abcdef0123456789abcdef";

fn opened(login: Option<&str>, binding: Option<&str>) -> Value {
    let mut value = json!({ "locked": false });
    if let Some(token) = login {
        value["token"] = json!(token);
    }
    if let Some(kind) = binding {
        value["binding"] = json!(kind);
        value["session"] = json!("s_00112233aabbccdd");
    }
    json!({ "id": "1", "ok": true, "value": value })
}

#[test]
fn unlock_asks_for_no_login_prints_none_and_names_the_two_ways_to_one() {
    let fx = fake_broker(vec![opened(None, None)]);
    let out = run(&fx, &["unlock"], Some("made-up passphrase\n"), false);
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    let req = fx.seen.try_recv().expect("one request");
    assert_eq!(req["op"], "vault.unlock");
    assert_eq!(req["params"]["login"], false, "{req}");
    assert!(req["params"].get("bind").is_none(), "{req}");
    assert_eq!(out.stdout.trim(), "locked: false");
    assert!(
        out.stderr.contains(
            "# The vault is unlocked. No login was printed: since 2.0.0 `credmgr unlock` does not export CREDMGR_TOKEN."
        ),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("credmgr session -- <command>")
            && out.stderr.contains("eval \"$(credmgr unlock --export)\""),
        "{}",
        out.stderr
    );
}

#[test]
fn unlock_export_asks_for_a_terminal_login_and_says_where_it_works() {
    let fx = fake_broker(vec![opened(Some(LOGIN), Some("terminal"))]);
    let out = run(
        &fx,
        &["unlock", "--export"],
        Some("made-up passphrase\n"),
        false,
    );
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    let req = fx.seen.try_recv().unwrap();
    assert_eq!(req["params"]["bind"], "terminal", "{req}");
    assert!(req["params"].get("login").is_none(), "{req}");
    // stdout is what `eval` runs: the status line and the export, nothing else.
    assert_eq!(
        out.stdout,
        format!("locked: false\nexport CREDMGR_TOKEN={LOGIN}\n")
    );
    assert!(
        out.stderr
            .starts_with("# This login works only in this terminal session, for at most 8 hours"),
        "{}",
        out.stderr
    );
    assert!(!out.stderr.contains(LOGIN));
}

#[test]
fn an_older_broker_that_binds_nothing_is_named() {
    let fx = fake_broker(vec![opened(Some(LOGIN), None)]);
    let out = run(
        &fx,
        &["unlock", "--export"],
        Some("made-up passphrase\n"),
        false,
    );
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("this broker does not bind logins"),
        "{}",
        out.stderr
    );
    assert!(!out.stderr.contains("works only in this terminal session"));
}

#[test]
fn the_legacy_switch_keeps_the_old_output_bound_to_the_terminal_and_warns() {
    let fx = fake_broker(vec![opened(Some(LOGIN), Some("terminal"))]);
    let out = run(&fx, &["unlock"], Some("made-up passphrase\n"), true);
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    assert_eq!(fx.seen.try_recv().unwrap()["params"]["bind"], "terminal");
    assert!(out
        .stdout
        .contains(&format!("export CREDMGR_TOKEN={LOGIN}")));
    assert!(
        out.stderr.contains(
            "credmgr: CREDMGR_LEGACY_UNLOCK=1 is deprecated and is removed in 3.0.0; use \"credmgr unlock --export\" or \"credmgr session -- <command>\"."
        ),
        "{}",
        out.stderr
    );
}

#[test]
fn unlock_refuses_an_unknown_flag_without_calling_the_broker() {
    let fx = fake_broker(vec![opened(None, None)]);
    let out = run(
        &fx,
        &["unlock", "--exported"],
        Some("made-up passphrase\n"),
        false,
    );
    assert!(!out.ok);
    assert!(
        out.stderr
            .contains("usage: credmgr unlock [--touch-id] [--export]"),
        "{}",
        out.stderr
    );
    assert!(fx.seen.try_recv().is_err());
}

#[test]
fn gate_verify_export_asks_for_a_terminal_login_and_plain_gate_verify_for_none() {
    let fx = fake_broker(vec![opened(None, None)]);
    let out = run(&fx, &["gate", "verify"], Some("246810\n"), false);
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    let req = fx.seen.try_recv().unwrap();
    assert_eq!(req["op"], "vault.gate_verify");
    assert_eq!(req["params"]["login"], false, "{req}");
    assert!(!out.stdout.contains("CREDMGR_TOKEN"));

    let fx = fake_broker(vec![opened(Some(LOGIN), Some("terminal"))]);
    let out = run(
        &fx,
        &["gate", "verify", "--export"],
        Some("246810\n"),
        false,
    );
    assert!(out.ok, "{}{}", out.stdout, out.stderr);
    assert_eq!(fx.seen.try_recv().unwrap()["params"]["bind"], "terminal");
    assert!(out
        .stdout
        .contains(&format!("export CREDMGR_TOKEN={LOGIN}")));
}
