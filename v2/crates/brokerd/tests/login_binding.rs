//! Doc 30 B-1 and B-2 (X08): the binding a login gets at mint. It is computed **before** any key work, so a
//! request whose binding cannot be computed is refused with `malformed_request` without trying the passphrase
//! (and without counting a wrong one); `params.login: false` mints nothing; the answer names the binding's kind
//! and nothing else of it. The checks at use are I-37 and I-38 in `isolation.rs`.

mod binding_support;
mod common;

use serde_json::json;

use binding_support::{send_as, BASH, CLI, ZSH};
use common::{NOW, PASSPHRASE};
use credmgr_brokerd::protocol::OpError;
use credmgr_ipc::{OwnerId, PeerIdentity};

/// A locked vault (with acme) and the desk of `binding_support::desk` as its process table.
fn locked_desk() -> (common::Fixture, std::sync::Arc<binding_support::FakeTable>) {
    let (f, owner, _entry) = common::with_acme();
    common::send(&f, None, Some(&owner), "vault.lock", json!({})).expect("lock");
    let t = binding_support::desk();
    binding_support::install(&f.state, &t);
    (f, t)
}

#[test]
fn the_binding_is_computed_before_any_key_work() {
    let (f, t) = locked_desk();
    // A `credmgr` started by launchd: no terminal session to bind a `terminal` login to.
    t.spawn(700, 1, CLI);
    let detached = t.peer(700, None);
    // An identity whose start time the broker could not read.
    let unknown = PeerIdentity::for_test(OwnerId::for_test(501), 700, None);
    let cases = [
        (
            &detached,
            json!({ "passphrase": "wrong", "bind": "terminal" }),
            "no terminal session",
        ),
        (
            &detached,
            json!({ "passphrase": "wrong", "bind": "bogus" }),
            "params.bind",
        ),
        (
            &detached,
            json!({ "passphrase": "wrong", "bind": 7 }),
            "params.bind",
        ),
        (
            &detached,
            json!({ "passphrase": "wrong", "login": "no" }),
            "params.login",
        ),
        (
            &unknown,
            json!({ "passphrase": "wrong" }),
            "cannot be bound",
        ),
    ];
    // Many more than the wrong-passphrase limit: none of them reached the passphrase, so none was counted.
    for _ in 0..4 {
        for (peer, params, says) in &cases {
            let r = send_as(&f.state, peer, None, NOW, "vault.unlock", params.clone());
            match r {
                Err(OpError::Malformed(m)) => assert!(m.contains(says), "{m}"),
                other => panic!("{params}: {other:?}"),
            }
        }
    }
    // The same refusals for a second-factor unlock and a recovery: both mint a login.
    for op in ["vault.gate_verify", "vault.recover"] {
        let r = send_as(
            &f.state,
            &detached,
            None,
            NOW,
            op,
            json!({ "bind": "terminal" }),
        );
        assert!(matches!(r, Err(OpError::Malformed(_))), "{op}: {r:?}");
    }
    // Still locked, and the right passphrase still opens it at once: no wrong guess was counted.
    t.spawn(300, 200, CLI);
    let v = send_as(
        &f.state,
        &t.peer(300, None),
        None,
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE, "bind": "terminal" }),
    )
    .expect("unlock");
    assert_eq!(v["binding"], "terminal");
    assert!(v["token"].as_str().unwrap().starts_with("cmt_"));
}

#[test]
fn unlock_with_login_false_mints_nothing() {
    let (f, t) = locked_desk();
    t.spawn(300, 200, CLI);
    let peer = t.peer(300, None);
    let v = send_as(
        &f.state,
        &peer,
        None,
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE, "login": false }),
    )
    .expect("unlock");
    assert!(v.get("token").is_none(), "{v}");
    assert!(v.get("binding").is_none(), "{v}");
    // Unlocked all the same: a login asked for now needs no passphrase key work beyond the usual.
    let v = send_as(
        &f.state,
        &peer,
        None,
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE, "login": true, "bind": "self" }),
    )
    .expect("unlock");
    assert_eq!(v["binding"], "self");
    assert!(v["token"].is_string());
}

#[test]
fn each_kind_is_anchored_where_b1_says_and_the_answer_names_only_the_kind() {
    let (f, t) = locked_desk();
    t.spawn(300, 200, CLI);
    t.set_arg1(300, Some("unlock"));
    t.spawn(210, 200, BASH);
    let unlock = |pid: u32, bind: &str| {
        send_as(
            &f.state,
            &t.peer(pid, None),
            None,
            NOW,
            "vault.unlock",
            json!({ "passphrase": PASSPHRASE, "bind": bind }),
        )
        .expect("unlock")
    };
    for bind in ["self", "wrapper", "terminal"] {
        let v = unlock(300, bind);
        assert_eq!(v["binding"], bind);
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert!(
            !v.to_string().contains("\"pid\"") && !v.to_string().contains("anchor"),
            "{keys:?}"
        );
        let token = v["token"].as_str().unwrap().to_string();
        let bound = f.state.tokens.get(&token).unwrap().binding.unwrap();
        let expected = if bind == "terminal" { 200 } else { 300 };
        assert_eq!(bound.anchor.pid, expected, "{bind}");
    }
    // A terminal login asked for by the session leader itself has no shell above it to bind to.
    let r = send_as(
        &f.state,
        &t.peer(200, None),
        None,
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE, "bind": "terminal" }),
    );
    assert!(matches!(r, Err(OpError::Malformed(_))), "{r:?}");
    // A session leader that is not a shell (`/etc/shells`, Q-4) is not a terminal either.
    t.exec(200, "/usr/local/bin/tmux-lookalike");
    let r = send_as(
        &f.state,
        &t.peer(210, None),
        None,
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE, "bind": "terminal" }),
    );
    assert!(matches!(r, Err(OpError::Malformed(_))), "{r:?}");
    t.exec(200, ZSH);
}
