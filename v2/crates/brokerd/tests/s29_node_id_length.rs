//! S29 — a node id must fit the envelope header that every entry of the node is
//! written under.
//!
//! `node.create` took ids of up to 64 characters, but `core::envelope` stores the
//! owning node's id in a fixed 16-byte header field and refuses a longer one
//! (`CryptoError::NodeIdTooLong`). A node with a 17–64 character id was created
//! fine and then failed at its first entry write: a node that can never hold a
//! secret. The grammar of a NEW id is now capped at the header width; ids that
//! already exist are never refused at load (ADR-079 rule, unchanged).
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

fn create_node(f: &Live, owner: &str, id: &str) -> Result<Value, OpError> {
    send(
        f,
        None,
        Some(owner),
        "node.create",
        json!({ "id": id, "label": "Long", "parentId": "global" }),
    )
}

fn create_entry(f: &Live, owner: &str, node: &str) -> Result<Value, OpError> {
    send(
        f,
        None,
        Some(owner),
        "entry.create",
        json!({ "node": node, "name": "API_KEY", "value": SECRET }),
    )
}

#[test]
fn an_id_longer_than_the_envelope_header_is_refused_at_creation() {
    let f = created_vault();
    let owner = login(&f);
    for len in [17, 32, 64] {
        let id = "a".repeat(len);
        let answer = create_node(&f, &owner, &id);
        assert!(
            matches!(answer, Err(OpError::Malformed(ref why)) if why.contains("1–16")),
            "a {len}-character id must be refused when the node is created: {answer:?}"
        );
    }
}

#[test]
fn an_id_at_the_header_width_holds_entries() {
    let f = created_vault();
    let owner = login(&f);
    let id = "b".repeat(16);
    create_node(&f, &owner, &id).expect("a 16-character id is accepted");
    let made = create_entry(&f, &owner, &id).expect("and its node takes an entry");
    assert!(made["entry"].is_string(), "{made}");
}
