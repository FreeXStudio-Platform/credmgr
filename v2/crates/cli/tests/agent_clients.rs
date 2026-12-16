//! `credmgr agent detect|connect` and `credmgr mcp --print-config` for every client, against a fake
//! HOME. No vault, no broker: these commands only read and write client config files.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = "/opt/credmgr-test/credmgr";

fn credmgr(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credmgr"))
        .args(args)
        .env("HOME", home)
        .env_remove("CREDMGR_VAULT_DIR")
        .current_dir(cwd)
        .output()
        .expect("run credmgr")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn detect(home: &Path) -> Value {
    let o = credmgr(home, home, &["agent", "detect", "--json", "--binary", BIN]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_str(&out(&o)).expect("json")
}

fn state_of(v: &Value, client: &str) -> String {
    v["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client"] == client)
        .unwrap_or_else(|| panic!("{client} missing"))["state"]
        .as_str()
        .unwrap()
        .to_string()
}

const ALL: [&str; 11] = [
    "claude-code",
    "claude-desktop",
    "cursor",
    "vscode",
    "windsurf",
    "codex",
    "gemini",
    "zed",
    "cline",
    "continue",
    "lmstudio",
];

#[test]
fn print_config_is_valid_for_every_client_and_names_the_path_of_each_os() {
    let t = tempfile::tempdir().unwrap();
    for client in ALL {
        for os in ["macos", "linux", "windows"] {
            let o = credmgr(
                t.path(),
                t.path(),
                &["mcp", "--print-config", client, "--binary", BIN, "--os", os],
            );
            assert!(
                o.status.success(),
                "{client} {os}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            let text = out(&o);
            if client == "codex" {
                assert!(
                    text.starts_with(
                        "[mcp_servers.credmgr]\ncommand = \"/opt/credmgr-test/credmgr\"\n"
                    ),
                    "{text}"
                );
            } else {
                let v: Value =
                    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{client}: {e}\n{text}"));
                let servers = v.as_object().unwrap().values().next().unwrap();
                assert_eq!(servers["credmgr"]["command"], BIN);
            }
            let hint = String::from_utf8_lossy(&o.stderr).into_owned();
            if client == "vscode" {
                assert_eq!(
                    hint.contains("Library/Application Support"),
                    os == "macos",
                    "{os}: {hint}"
                );
                assert_eq!(
                    hint.contains(".config/Code/User/mcp.json"),
                    os == "linux",
                    "{os}: {hint}"
                );
            }
        }
    }
}

#[test]
fn chatgpt_desktop_is_recorded_as_unsupported_with_its_reason() {
    let t = tempfile::tempdir().unwrap();
    let o = credmgr(
        t.path(),
        t.path(),
        &["mcp", "--print-config", "chatgpt-desktop"],
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("not supported") && err.contains("no documented config file"),
        "{err}"
    );
    assert!(out(&o).is_empty());
    let v = detect(t.path());
    assert_eq!(v["unsupported"][0]["client"], "chatgpt-desktop");
}

#[test]
fn detect_with_a_fake_home_finds_ready_connected_and_absent_clients() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path();
    for c in ALL {
        assert_eq!(
            state_of(&detect(h), c),
            if c == "claude-code" {
                "ready"
            } else {
                "not_found"
            },
            "{c}"
        );
    }
    std::fs::create_dir_all(h.join(".codex")).unwrap();
    std::fs::create_dir_all(h.join(".continue")).unwrap();
    std::fs::create_dir_all(h.join(".gemini")).unwrap();
    std::fs::write(
        h.join(".gemini/settings.json"),
        format!("{{\"mcpServers\":{{\"credmgr\":{{\"command\":\"{BIN}\",\"args\":[\"mcp\"]}}}}}}"),
    )
    .unwrap();
    std::fs::create_dir_all(h.join(".lmstudio")).unwrap();
    std::fs::write(
        h.join(".lmstudio/mcp.json"),
        "{\"mcpServers\":{\"credmgr\":{\"command\":\"/other\",\"args\":[\"mcp\"]}}}",
    )
    .unwrap();
    let v = detect(h);
    assert_eq!(state_of(&v, "codex"), "ready");
    assert_eq!(state_of(&v, "continue"), "ready");
    assert_eq!(state_of(&v, "gemini"), "connected");
    assert_eq!(state_of(&v, "lmstudio"), "other_entry");
    assert_eq!(state_of(&v, "zed"), "not_found");
    if cfg!(target_os = "linux") {
        // The macOS folder is not looked at on Linux, and the XDG one is.
        std::fs::create_dir_all(h.join("Library/Application Support/Code/User")).unwrap();
        assert_eq!(state_of(&detect(h), "vscode"), "not_found");
        std::fs::create_dir_all(h.join(".config/Code/User")).unwrap();
        assert_eq!(state_of(&detect(h), "vscode"), "ready");
        assert!(v["clients"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| !c["path"].as_str().unwrap().contains("Library")));
    }
}

#[test]
fn connect_writes_codex_toml_with_a_backup_and_is_idempotent() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path();
    std::fs::create_dir_all(h.join(".codex")).unwrap();
    let cfg = h.join(".codex/config.toml");
    std::fs::write(&cfg, "model = \"x\"\n").unwrap();
    let o = credmgr(
        h,
        h,
        &["agent", "connect", "codex", "--yes", "--binary", BIN],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = std::fs::read_to_string(&cfg).unwrap();
    assert!(
        text.starts_with("model = \"x\"\n\n[mcp_servers.credmgr]\n"),
        "{text}"
    );
    let backups: Vec<_> = std::fs::read_dir(h.join(".codex"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".credmgr-backup-"))
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(
        std::fs::read_to_string(backups[0].path()).unwrap(),
        "model = \"x\"\n"
    );
    assert_eq!(state_of(&detect(h), "codex"), "connected");
    let again = credmgr(
        h,
        h,
        &["agent", "connect", "codex", "--yes", "--binary", BIN],
    );
    assert!(out(&again).contains("already connected"));
    let off = credmgr(h, h, &["agent", "disconnect", "codex", "--yes"]);
    assert!(
        off.status.success(),
        "{}",
        String::from_utf8_lossy(&off.stderr)
    );
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "model = \"x\"\n");
}

#[test]
fn zed_and_claude_code_are_printed_never_written() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path();
    for c in ["zed", "claude-code"] {
        let o = credmgr(h, h, &["agent", "connect", c, "--yes", "--binary", BIN]);
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("never edits"));
    }
    assert!(!h.join(".config/zed").exists() && !h.join(".claude.json").exists());
}

#[test]
fn the_skill_pack_writes_the_skill_and_agents_block_idempotently_and_backs_up_changes() {
    let t = tempfile::tempdir().unwrap();
    let h = t.path().join("home");
    let proj = t.path().join("proj");
    std::fs::create_dir_all(&h).unwrap();
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("AGENTS.md"), "# Mine\n\nkeep this\n").unwrap();
    let args = [
        "agent",
        "connect",
        "claude-code",
        "--skill-pack",
        "--dir",
        proj.to_str().unwrap(),
        "--yes",
        "--binary",
        BIN,
    ];
    let o = credmgr(&h, t.path(), &args);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let skill = std::fs::read_to_string(h.join(".claude/skills/credmgr/SKILL.md")).unwrap();
    assert!(
        skill.starts_with("---\nname: credmgr\n")
            && skill.contains("planned (S01) and is not available yet")
    );
    let agents = std::fs::read_to_string(proj.join("AGENTS.md")).unwrap();
    assert!(agents.starts_with("# Mine\n\nkeep this\n") && agents.contains("<!-- credmgr:begin"));
    // The existing AGENTS.md was backed up before the write.
    let n = |d: &Path| {
        std::fs::read_dir(d)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".credmgr-backup-"))
            .count()
    };
    assert_eq!(n(&proj), 1);
    // Second run: nothing changes, no new backup.
    let o = credmgr(&h, t.path(), &args);
    assert!(out(&o).contains("already up to date"), "{}", out(&o));
    assert_eq!(
        std::fs::read_to_string(proj.join("AGENTS.md")).unwrap(),
        agents
    );
    assert_eq!(n(&proj), 1);
    // A hand-edited skill is replaced only with --yes, and its old text is kept in a backup.
    std::fs::write(
        h.join(".claude/skills/credmgr/SKILL.md"),
        "edited by hand\n",
    )
    .unwrap();
    let no = credmgr(
        &h,
        t.path(),
        &[
            "agent",
            "connect",
            "claude-code",
            "--skill-pack",
            "--dir",
            proj.to_str().unwrap(),
            "--binary",
            BIN,
        ],
    );
    assert!(!no.status.success());
    assert_eq!(
        std::fs::read_to_string(h.join(".claude/skills/credmgr/SKILL.md")).unwrap(),
        "edited by hand\n"
    );
    assert!(credmgr(&h, t.path(), &args).status.success());
    assert_eq!(n(&h.join(".claude/skills/credmgr")), 1);
}
