//! `credmgr agent connect <client> --project <node>` and `credmgr mcp --agent <public id>`
//! (`30_TOKENS_AND_AGENT_SCOPE.md` A-6 to A-9), against a fake HOME and state folder. Issuing a token needs the
//! owner's presence (Touch ID), which this machine cannot give, so these tests prove what happens **before** a token
//! exists: every refusal that can be made without one is made without one, and nothing is ever written that holds a
//! bearer. The broker side of issuing is `crates/brokerd/tests/agent_tokens.rs`; the token file itself is
//! `credmgr_paths::agent_token_file` and `credmgr_mcp::token_file`.

use std::path::Path;
use std::process::{Command, Output};

const BIN: &str = "/opt/credmgr-test/credmgr";
const NODE: &str = "n_0123456789abcdef";

fn credmgr(home: &Path, state: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credmgr"))
        .args(args)
        .env("HOME", home)
        .env("CREDMGR_STATE_DIR", state)
        // No broker answers here: a command that tried to issue a token would fail on the socket, not succeed.
        .env("CREDMGR_VAULT_DIR", home.join("no-vault"))
        .env_remove("CREDMGR_AGENT_TOKEN")
        .env_remove("CREDMGR_TOKEN")
        .current_dir(cwd)
        .output()
        .expect("run credmgr")
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Every file under `dir`, with its contents, so a test can say nothing holding a bearer was written.
fn files_under(dir: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            found.push((path.display().to_string(), text));
        }
    }
    found
}

fn assert_no_bearer(dir: &Path) {
    for (path, text) in files_under(dir) {
        assert!(
            !text.contains("cma_") && !text.contains("cmt_"),
            "{path} holds a bearer"
        );
    }
}

#[test]
fn connect_never_writes_a_bearer_into_a_config_or_a_git_tree() {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let project = t.path().join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(project.join(".git")).unwrap();
    // The state folder is inside the project's git working tree: refused before any token is issued, so the
    // refusal names the git tree, not the broker.
    let state = project.join(".credmgr-state");
    let o = credmgr(
        &home,
        &state,
        &project,
        &[
            "agent",
            "connect",
            "cursor",
            "--project",
            NODE,
            "--yes",
            "--binary",
            BIN,
        ],
    );
    assert!(!o.status.success());
    let e = err(&o);
    assert!(e.contains("git working tree"), "{e}");
    assert!(!state.join("agents").exists());
    assert!(!project.join(".cursor").join("mcp.json").exists());
    assert_no_bearer(t.path());
}

#[test]
fn connect_refuses_a_state_folder_inside_the_vault_folder() {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let project = t.path().join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_credmgr"))
        .args([
            "agent",
            "connect",
            "vscode",
            "--project",
            NODE,
            "--yes",
            "--binary",
            BIN,
        ])
        .env("HOME", &home)
        .env("CREDMGR_VAULT_DIR", home.join("vault"))
        .env("CREDMGR_STATE_DIR", home.join("vault").join("state"))
        .current_dir(&project)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(err(&o).contains("vault folder"), "{}", err(&o));
    assert_no_bearer(t.path());
}

#[test]
fn a_client_without_a_project_form_is_refused_before_a_token_exists() {
    let t = tempfile::tempdir().unwrap();
    for client in ["codex", "gemini", "zed"] {
        let o = credmgr(
            t.path(),
            &t.path().join("state"),
            t.path(),
            &[
                "agent",
                "connect",
                client,
                "--project",
                NODE,
                "--yes",
                "--binary",
                BIN,
            ],
        );
        assert!(!o.status.success(), "{client}");
        assert!(
            err(&o).contains("no per-project form"),
            "{client}: {}",
            err(&o)
        );
    }
    assert_no_bearer(t.path());
}

#[test]
fn an_unreadable_project_config_is_refused_before_a_token_exists() {
    let t = tempfile::tempdir().unwrap();
    let project = t.path().join("project");
    std::fs::create_dir_all(project.join(".cursor")).unwrap();
    std::fs::write(project.join(".cursor").join("mcp.json"), "{ not json").unwrap();
    let o = credmgr(
        t.path(),
        &t.path().join("state"),
        &project,
        &[
            "agent",
            "connect",
            "cursor",
            "--project",
            NODE,
            "--yes",
            "--binary",
            BIN,
        ],
    );
    assert!(!o.status.success());
    // The file is left exactly as it was, and no token file was written.
    assert_eq!(
        std::fs::read_to_string(project.join(".cursor").join("mcp.json")).unwrap(),
        "{ not json"
    );
    assert!(!t.path().join("state").join("agents").exists());
}

#[test]
fn mcp_agent_without_its_token_file_names_the_id_and_the_remedy() {
    let t = tempfile::tempdir().unwrap();
    let id = "a_0f1e2d3c4b5a6978";
    let o = credmgr(
        t.path(),
        &t.path().join("state"),
        t.path(),
        &["mcp", "--agent", id],
    );
    assert!(!o.status.success());
    let e = err(&o);
    assert!(e.contains(id) && e.contains("credmgr agent connect"), "{e}");
    // A bad id never becomes a path.
    let o = credmgr(
        t.path(),
        &t.path().join("state"),
        t.path(),
        &["mcp", "--agent", "../x"],
    );
    assert!(!o.status.success());
    assert!(err(&o).contains("not an agent token id"), "{}", err(&o));
}
