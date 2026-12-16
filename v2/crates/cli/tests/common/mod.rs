//! Shared by the CLI test files that host the broker (or a stand-in listener) in their own process and run
//! `credmgr` as a child (X03 PR-6, `docs/36_IPC_CRATE.md §7.7`).

use std::process::Command;

/// `credmgr`, with `CREDMGR_BROKER_PATH` set to this test binary. The program answering on the broker socket is
/// this test process, which is not the `credmgrd` beside `credmgr`; a debug build of `credmgr` also trusts the
/// path in that variable (IPC-9a, §4.5.1), and a release build ignores it.
pub fn credmgr() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_credmgr"));
    command.env(
        "CREDMGR_BROKER_PATH",
        std::env::current_exe().expect("the test binary's path"),
    );
    command
}

/// Doc 30 B-1 (X08): a login for the `credmgr` children this test starts, minted by this test process itself over
/// the broker socket and bound `wrapper` to it. Each `credmgr` the test starts is its direct child, which the
/// broker pre-approves, as it does the command `credmgr session` starts. (`credmgr unlock` prints no login since
/// 2.0.0, and a login it printed with `--export` would be bound to the terminal the tests run in, if any.)
#[allow(dead_code)] // shared by the test files that mint a login; the others only start `credmgr`
pub fn login_for_children(vault_dir: &std::path::Path, passphrase: &str) -> Result<String, String> {
    let endpoint = credmgr_ipc::Endpoint::for_vault_dir(vault_dir).map_err(|e| e.to_string())?;
    let request = serde_json::json!({
        "id": "test-login",
        "op": "vault.unlock",
        "token": null,
        "params": { "passphrase": passphrase, "bind": "wrapper" },
    });
    let options = credmgr_ipc::ClientOptions {
        also_trust: vec![std::env::current_exe().map_err(|e| e.to_string())?],
        ..credmgr_ipc::ClientOptions::default()
    };
    let reply = credmgr_ipc::round_trip(&endpoint, request.to_string().as_bytes(), &options)
        .map_err(|e| e.to_string())?;
    let reply: serde_json::Value = serde_json::from_slice(&reply).map_err(|e| e.to_string())?;
    if reply["ok"] != true {
        return Err(reply["error"].to_string());
    }
    assert_eq!(reply["value"]["binding"], "wrapper", "{reply}");
    reply["value"]["token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "the unlock minted no login".to_string())
}
