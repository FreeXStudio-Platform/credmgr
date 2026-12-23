//! What the CLI says about answers the real broker gives only when something has gone wrong: a damaged file in a
//! backup, a part-finished undo, a connection lost after a move was sent. A stand-in for `credmgrd` answers each
//! request with what the test scripts.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use credmgr_store::paths::VaultPaths;
use serde_json::{json, Value};

/// What the stand-in does with one request.
enum Reply {
    Ok(Value),
    Refuse(&'static str),
    /// Read the request and close: the client cannot know whether it was carried out.
    Hang,
}

struct StandIn {
    dir: tempfile::TempDir,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl StandIn {
    fn new(script: impl Fn(&str, &Value) -> Reply + Send + 'static) -> StandIn {
        // /tmp, not $TMPDIR: a Unix socket path must stay under ~104 bytes.
        let dir = tempfile::Builder::new()
            .prefix("stb")
            .tempdir_in("/tmp")
            .expect("tempdir");
        let paths = VaultPaths::new(dir.path().to_path_buf());
        std::fs::create_dir_all(paths.run_dir()).unwrap();
        std::fs::set_permissions(paths.run_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = UnixListener::bind(paths.run_socket()).expect("bind the stand-in broker");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut writer = stream.try_clone().unwrap();
                let mut line = String::new();
                if BufReader::new(stream).read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let request: Value = serde_json::from_str(&line).unwrap();
                log.lock().unwrap().push(request.clone());
                let id = request["id"].clone();
                let answer = match script(
                    request["op"].as_str().unwrap_or_default(),
                    &request["params"],
                ) {
                    Reply::Ok(value) => json!({ "id": id, "ok": true, "value": value }),
                    Reply::Refuse(code) => {
                        json!({ "id": id, "ok": false, "error": code, "message": "refused" })
                    }
                    Reply::Hang => continue,
                };
                writeln!(writer, "{answer}").ok();
            }
        });
        StandIn { dir, seen }
    }

    /// `(succeeded, stdout, stderr)` of `credmgr <args>` with `stdin`.
    fn run(&self, args: &[&str], stdin: &str) -> (bool, String, String) {
        let mut child = common::credmgr()
            .args(args)
            .env("CREDMGR_VAULT_DIR", self.dir.path())
            .env("CREDMGR_STATE_DIR", self.dir.path().join("state"))
            .env_remove("CREDMGR_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("launch credmgr");
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).ok();
        let out = child.wait_with_output().expect("credmgr ran");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn ops(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r["op"].as_str().unwrap_or_default().to_string())
            .collect()
    }
}

fn backup(warnings: Option<Value>) -> StandIn {
    StandIn::new(move |_, _| {
        let mut value = json!({
            "file": "credmgr-backup-1.enc", "createdAt": 0, "restorable": true, "complete": true,
            "problems": [], "projects": 2, "entries": 3,
        });
        if let Some(warnings) = &warnings {
            value["warnings"] = warnings.clone();
        }
        Reply::Ok(value)
    })
}

#[test]
fn backup_check_shows_the_warnings_beside_a_restorable_backup() {
    let broker = backup(Some(json!(["acme: the descriptions file is damaged"])));
    let (ok, out, err) = broker.run(&["backup", "--check"], "a passphrase\n");
    assert!(ok, "{err}");
    assert!(out.contains("complete and undamaged"), "{out}");
    assert!(
        out.contains("warning: acme: the descriptions file is damaged"),
        "{out}"
    );
    // A broker that says nothing of warnings is the ordinary case.
    let (ok, out, err) = backup(None).run(&["backup", "--check"], "a passphrase\n");
    assert!(ok && !out.contains("warning"), "{out}{err}");
}

#[test]
fn set_aside_names_other_fixes_as_found_and_not_part_of_it() {
    for (flag, first) in [
        (None, "would-set-aside-memory"),
        (Some("--apply"), "memory-set-aside"),
    ] {
        let broker = StandIn::new(move |_, _| {
            Reply::Ok(json!({ "fixes": [
                { "node": "acme", "type": first, "files": [] },
                { "node": "beta", "type": "cross-binding-resync" },
            ]}))
        });
        let mut args = vec!["doctor", "--set-aside-memory", "acme"];
        args.extend(flag);
        let (ok, out, err) = broker.run(&args, "");
        assert!(ok, "{err}");
        assert!(
            out.contains("found, not part of this: beta: cross-binding-resync"),
            "{out}"
        );
        assert!(!out.contains("also "), "{out}");
    }
}

fn one_move_scan() -> Value {
    json!({ "findings": [{
        "kind": "misplaced",
        "entries": [{ "node": "global", "entry": "e1", "name": "ONE" }],
        "proposal": { "op": "entry.move", "move": { "node": "global", "entry": "e1", "to": "acme", "generation": 4 } },
    }]})
}

#[test]
fn the_undo_file_is_deleted_on_a_refusal_and_kept_when_no_answer_came() {
    for answered in [true, false] {
        let broker = StandIn::new(move |op, _| match op {
            "vault.doctor_scan" => Reply::Ok(one_move_scan()),
            _ if answered => Reply::Refuse("conflict"),
            _ => Reply::Hang,
        });
        let file = broker.dir.path().join("undo.json");
        let path = file.to_str().unwrap();
        let (ok, out, err) = broker.run(
            &["doctor", "--scan", "--apply", "--yes", "--save-undo", path],
            "",
        );
        assert!(!ok, "{out}");
        if answered {
            assert!(!file.exists(), "nothing moved, nothing to keep: {err}");
            assert!(!err.contains("may have moved"), "{err}");
        } else {
            let kept = std::fs::read_to_string(&file).expect("kept");
            assert!(kept.contains("\"e1\""), "what was asked for: {kept}");
            assert!(err.contains("may have moved"), "{err}");
            assert!(err.contains("credmgr doctor --scan"), "{err}");
        }
    }
}

fn undo_moves() -> Value {
    json!({ "moves": [
        { "node": "acme", "entry": "e2", "to": "global", "generation": 7 },
        { "node": "acme", "entry": "e1", "to": "global", "generation": 7 },
    ]})
}

fn names() -> Reply {
    Reply::Ok(json!({ "ids": ["e1", "e2"], "names": ["ONE", "TWO WORDS"] }))
}

#[test]
fn a_part_finished_undo_names_what_is_left_and_the_same_command_finishes_it() {
    let tries = Arc::new(Mutex::new(0));
    let count = Arc::clone(&tries);
    let broker = StandIn::new(move |op, params| match op {
        "entry.list" => names(),
        "vault.doctor_apply" => {
            let mut n = count.lock().unwrap();
            *n += 1;
            if *n == 1 {
                Reply::Ok(json!({
                    "complete": false, "notApplied": 1, "stopped": { "index": 1, "code": "locked" },
                    "applied": [{ "name": "TWO WORDS", "entry": "e2", "from": "acme", "node": "global", "generation": 8, "toGeneration": 3 }],
                }))
            } else {
                // The second run must ask for what is left, at the generation the first one left behind.
                assert_eq!(
                    params["moves"],
                    json!([{ "node": "acme", "entry": "e1", "to": "global", "generation": 8 }])
                );
                Reply::Ok(json!({ "complete": true, "notApplied": 0, "applied": [] }))
            }
        }
        _ => Reply::Refuse("malformed_request"),
    });
    let file = broker.dir.path().join("undo.json");
    std::fs::write(&file, undo_moves().to_string()).unwrap();
    let path = file.to_str().unwrap();
    let (ok, out, err) = broker.run(&["doctor", "--undo", path, "--yes"], "");
    assert!(!ok, "{out}");
    assert!(err.contains("not moved back: ONE"), "{err}");
    assert!(
        err.contains("credmgr move ONE --node acme --to global"),
        "{err}"
    );
    assert!(err.contains("credmgr doctor --undo"), "{err}");
    let (ok, out, err) = broker.run(&["doctor", "--undo", path, "--yes"], "");
    assert!(ok, "{out}{err}");
    assert_eq!(
        broker
            .ops()
            .iter()
            .filter(|o| *o == "vault.doctor_apply")
            .count(),
        2
    );
}

#[test]
fn a_conflict_on_undo_says_how_to_move_each_entry_back() {
    let broker = StandIn::new(|op, _| match op {
        "entry.list" => names(),
        _ => Reply::Refuse("conflict"),
    });
    let file = broker.dir.path().join("undo.json");
    std::fs::write(&file, undo_moves().to_string()).unwrap();
    let (ok, out, err) = broker.run(&["doctor", "--undo", file.to_str().unwrap(), "--yes"], "");
    assert!(!ok, "{out}");
    assert!(
        err.contains("credmgr move 'TWO WORDS' --node acme --to global"),
        "{err}"
    );
    assert!(
        file.exists(),
        "the plan is the person's until it has been carried out"
    );
}
