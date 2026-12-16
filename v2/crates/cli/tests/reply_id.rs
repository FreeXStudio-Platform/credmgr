//! F-3 (`docs/36_IPC_CRATE.md §7.4`, X03 PR-3): every request the CLI sends carries an id of its own, and a reply
//! is believed only when it echoes that id, or answers `"?"` (the broker's id for a request line it could not
//! read). A scripted stand-in for `credmgrd` answers with the id the test chooses.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::mpsc;

use credmgr_store::paths::VaultPaths;
use serde_json::{json, Value};

/// Runs `credmgr status` against a stand-in broker that answers its one request with `reply(request id)`.
/// Returns whether the command succeeded, its stderr and the request the stand-in saw.
fn status_against(reply: impl FnOnce(&str) -> Value + Send + 'static) -> (bool, String, Value) {
    // /tmp, not $TMPDIR: a Unix socket path must stay under ~104 bytes.
    let dir = tempfile::Builder::new()
        .prefix("rid")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = VaultPaths::new(dir.path().to_path_buf());
    std::fs::create_dir_all(paths.run_dir()).unwrap();
    std::fs::set_permissions(paths.run_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(paths.run_socket()).expect("bind the stand-in broker");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut writer = stream.try_clone().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let answer = reply(request["id"].as_str().unwrap_or_default());
        let _ = tx.send(request);
        writeln!(writer, "{answer}").unwrap();
    });
    let out = common::credmgr()
        .arg("status")
        .env("CREDMGR_VAULT_DIR", dir.path())
        .env_remove("CREDMGR_TOKEN")
        .output()
        .expect("launch credmgr");
    let request = rx.recv().expect("the stand-in saw one request");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        request,
    )
}

#[test]
fn the_cli_refuses_a_reply_whose_id_is_not_its_own() {
    let (ok, stderr, request) =
        status_against(|_| json!({ "id": "2", "ok": true, "value": { "locked": false } }));
    assert_eq!(request["op"], "vault.status");
    assert_eq!(request["id"], "1", "the first request of a process is id 1");
    assert!(!ok, "a reply to another request is not believed");
    assert!(
        stderr.contains("does not match request id"),
        "the refusal says why: {stderr}"
    );
}

#[test]
fn a_reply_that_echoes_the_id_or_answers_question_mark_is_believed() {
    let (ok, stderr, _) =
        status_against(|id| json!({ "id": id, "ok": true, "value": { "locked": false } }));
    assert!(ok, "{stderr}");

    // The broker's answer to a line it could not read: a real denial, adjudicated as one.
    let (ok, stderr, _) = status_against(
        |_| json!({ "id": "?", "ok": false, "error": "malformed_request", "message": "expected value" }),
    );
    assert!(!ok);
    assert!(stderr.contains("malformed_request"), "{stderr}");
    assert!(!stderr.contains("does not match request id"), "{stderr}");
}
