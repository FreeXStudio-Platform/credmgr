//! L1 — `approval_pending` must name the vault's real state.
//!
//! The defect (found 2026-11-28 by driving `credmgr mcp` as an agent): every
//! `approval_pending` said "The vault is locked", also when the vault was open and
//! only one node (or one high-sensitivity value) waited for the operator. Agents
//! relayed the text and told the operator to unlock a vault that was unlocked.
//! The harness below is the one `approval_locked.rs` uses.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use secrecy::SecretBox;
use serde_json::{json, Value};

use credmgr_brokerd::ops;
use credmgr_brokerd::protocol::{to_wire, OpError, Request};
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};
use credmgr_ipc::{OwnerId, PeerIdentity};
use credmgr_keystore::software::SoftwareKeystore;

const NOW: i64 = 1_800_000_000;
const PASSPHRASE: &str = "correct horse battery staple";
/// The one value every live-vault scene stores. It must never appear in any
/// answer except the single successful retry of a still-valid approval.
const SECRET: &str = "v-live-secret-1";

// ------------------------------------------------------------------------------------------
// the live vault
// ------------------------------------------------------------------------------------------

struct Live {
    state: Arc<BrokerState>,
    acme_workdir: PathBuf,
    _dir: tempfile::TempDir,
}

fn anyone() -> BrokerScope {
    BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![Capability::List],
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: None,
    }
}

/// A scope that holds `Admin` on `global`, claimed in-process. The daemon never
/// hands one out without an owner session; tests use it to stand in for "some
/// caller that holds Admin" at moments when the real owner session is gone.
fn admin_claim() -> BrokerScope {
    BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![
            Capability::List,
            Capability::Read,
            Capability::Reveal,
            Capability::Create,
            Capability::Update,
            Capability::Notes,
            Capability::Admin,
        ],
        origin: Origin::HumanUi,
        token_id: None,
        bound_workdir: None,
    }
}

fn peer(cwd: Option<&str>) -> PeerIdentity {
    PeerIdentity::for_test_this_process(OwnerId::for_test(501), cwd)
}

fn send_at(
    f: &Live,
    now: i64,
    cwd: Option<&str>,
    token: Option<&str>,
    op: &str,
    params: Value,
) -> Result<Value, OpError> {
    let request = Request {
        id: "r".to_string(),
        op: op.to_string(),
        token: token.map(str::to_string),
        params,
    };
    server::handle_request_at(&f.state, &peer(cwd), &request, now, Instant::now()).0
}

fn send(
    f: &Live,
    cwd: Option<&str>,
    token: Option<&str>,
    op: &str,
    params: Value,
) -> Result<Value, OpError> {
    send_at(f, NOW, cwd, token, op, params)
}

fn wire(err: OpError) -> Value {
    to_wire("r", &Err(err))
}

/// `credmgr init` for real; the broker is returned running and locked.
fn created_vault() -> Live {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let acme_workdir = dir.path().join("work").join("acme");
    std::fs::create_dir_all(acme_workdir.join("src")).unwrap();
    // The broker stores and compares real paths; on macOS the temp directory is
    // a symlink, so resolve it up front.
    let acme_workdir = std::fs::canonicalize(&acme_workdir).unwrap();
    let keystore = SoftwareKeystore::new(
        SecretBox::new(Box::default()),
        state_dir.join("placeholder-keystore"),
    );
    let state = Arc::new(BrokerState::new(
        Box::new(keystore),
        credmgr_store::paths::VaultPaths::new(vault_dir),
    ));
    state.set_state_dir_for_test(state_dir);
    let f = Live {
        state,
        acme_workdir,
        _dir: dir,
    };
    let begin = ops::dispatch(
        &f.state,
        &anyone(),
        NOW,
        "vault.init_begin",
        &json!({ "passphrase": PASSPHRASE }),
    )
    .expect("init_begin");
    let code = begin["recoveryCode"].as_str().unwrap().to_string();
    ops::dispatch(
        &f.state,
        &anyone(),
        NOW,
        "vault.init_confirm",
        &json!({ "recoveryCode": code }),
    )
    .expect("init_confirm");
    f
}

fn login(f: &Live) -> String {
    send(
        f,
        None,
        None,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE }),
    )
    .expect("unlock")["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn agent_cwd(f: &Live) -> String {
    format!("{}/src", f.acme_workdir.to_string_lossy())
}

/// The agent in acme's workdir asks for `entry` at `now`.
fn agent_reveal_at(f: &Live, now: i64, entry: &str) -> Result<Value, OpError> {
    let cwd = agent_cwd(f);
    send_at(
        f,
        now,
        Some(&cwd),
        None,
        "entry.reveal",
        json!({ "node": "acme", "entry": entry }),
    )
}

fn agent_reveal(f: &Live, entry: &str) -> Result<Value, OpError> {
    agent_reveal_at(f, NOW, entry)
}

fn pending_id(answer: Result<Value, OpError>) -> String {
    match answer {
        Err(OpError::ApprovalPending { request, .. }) => request,
        other => panic!("expected approval_pending, got {other:?}"),
    }
}

fn owner_decide(f: &Live, owner: &str, request: &str, approved: bool) -> Result<Value, OpError> {
    send(
        f,
        None,
        Some(owner),
        "vault.approval_decide",
        json!({ "request": request, "approved": approved }),
    )
}

fn pending_message(answer: Result<Value, OpError>) -> String {
    match answer {
        Err(OpError::ApprovalPending { message, .. }) => message,
        other => panic!("expected approval_pending, got {other:?}"),
    }
}

fn vault_with_acme_entry() -> (Live, String, String) {
    let f = created_vault();
    let owner = login(&f);
    send(
        &f,
        None,
        Some(&owner),
        "node.create",
        json!({ "id": "acme", "label": "Acme", "parentId": "global",
                "workdirs": [f.acme_workdir.to_string_lossy()] }),
    )
    .expect("node.create");
    let entry = send(
        &f,
        None,
        Some(&owner),
        "entry.create",
        json!({ "node": "acme", "name": "API_KEY", "value": SECRET }),
    )
    .expect("entry.create")["entry"]
        .as_str()
        .unwrap()
        .to_string();
    (f, owner, entry)
}

#[test]
fn an_unlocked_vault_with_a_locked_node_never_says_the_vault_is_locked() {
    let (f, owner, entry) = vault_with_acme_entry();
    send(
        &f,
        None,
        Some(&owner),
        "vault.node_lock",
        json!({ "node": "acme" }),
    )
    .unwrap();
    assert!(!f.state.is_locked(), "precondition: the vault is open");

    let answer = agent_reveal(&f, &entry);
    let on_the_wire = wire(answer.clone().unwrap_err());
    let message = pending_message(answer);
    assert!(
        !message.contains("vault is locked"),
        "an open vault was reported locked: {message}"
    );
    assert!(message.contains("unlocked"), "{message}");
    assert!(message.contains("credmgr approve"), "{message}");
    assert_eq!(on_the_wire["error"], "approval_pending");
    assert_eq!(on_the_wire["message"], message.as_str());
}

#[test]
fn a_wholly_locked_vault_still_says_locked_and_how_to_approve_without_unlocking() {
    let (f, owner, entry) = vault_with_acme_entry();
    send(&f, None, Some(&owner), "vault.lock", json!({})).unwrap();
    assert!(f.state.is_locked());
    let message = pending_message(agent_reveal(&f, &entry));
    assert!(message.starts_with("The vault is locked."), "{message}");
    assert!(message.contains("without unlocking"), "{message}");
}

#[test]
fn the_wording_table_covers_every_state() {
    use credmgr_brokerd::ops::approval_pending_message as m;
    assert!(m(true, true).starts_with("The vault is locked."));
    assert!(m(true, false).starts_with("The vault is locked."));
    for durable in [true, false] {
        let open = m(false, durable);
        assert!(!open.contains("is locked"), "{open}");
        assert!(open.contains("unlocked"), "{open}");
    }
}
