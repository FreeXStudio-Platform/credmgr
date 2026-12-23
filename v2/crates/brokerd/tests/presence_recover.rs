//! ADR-192 — the last door for presence keys (`presence.recover`): the Mac that held the key is gone.
//!
//! * without it the owner is stuck: enrolling or removing a key asks for the lost key;
//! * the passphrase and the root recovery code together remove every key, live and after a restart, and a new Mac's
//!   key can then be enrolled with no old proof;
//! * either secret wrong, an agent, or no login: nothing changes;
//! * a write that fails before the registry leaves the keys in force; one that fails after it has landed.

mod f1_support;

use serde_json::json;

use credmgr_brokerd::protocol::OpError;
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::state::PersistFault;
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};

use f1_support::*;

fn both(v: &Vault) -> serde_json::Value {
    json!({ "passphrase": PASSPHRASE, "recoveryCode": *v.recovery_code.borrow() })
}

#[test]
fn a_lost_key_can_be_removed_and_a_new_one_enrolled() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let lost = enrol_first_key(&state, &owner);
    drop(lost);

    let id = state.presence_keys()[0].id.clone();
    let r = call(
        &state,
        &owner,
        LATER,
        "presence.unenrol",
        json!({ "id": id }),
    );
    assert!(
        matches!(r, Err(OpError::PresenceRequired { .. })),
        "the trap: {r:?}"
    );

    let done = call(&state, &owner, LATER, "presence.recover", both(&v)).expect("the last door");
    assert_eq!(done, json!({ "removed": 1, "touchIdUnlock": false }));
    assert!(state.presence_keys().is_empty());

    let r = call(&state, &owner, LATER, "presence.recover", both(&v));
    assert!(
        matches!(r, Err(OpError::Malformed(_))),
        "nothing left: {r:?}"
    );

    let (state, owner) = restart(&v, state, None);
    assert!(state.presence_keys().is_empty(), "it stayed off");
    enrol_first_key(&state, &owner);
    assert_eq!(state.presence_keys().len(), 1);
}

#[test]
fn both_secrets_and_the_owner_are_needed() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    enrol_first_key(&state, &owner);

    let wrong_pass = json!({ "passphrase": "not it", "recoveryCode": *v.recovery_code.borrow() });
    let wrong_code = json!({ "passphrase": PASSPHRASE, "recoveryCode": "0000-0000" });
    for params in [wrong_pass, wrong_code] {
        let r = call(&state, &owner, LATER, "presence.recover", params);
        assert!(matches!(r, Err(OpError::WrongPassphrase)), "{r:?}");
    }
    for params in [
        json!({ "passphrase": PASSPHRASE }),
        json!({ "recoveryCode": "x" }),
    ] {
        let r = call(&state, &owner, LATER, "presence.recover", params);
        assert!(matches!(r, Err(OpError::Malformed(_))), "{r:?}");
    }
    let agent = BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![Capability::Admin],
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: None,
    };
    for scope in [agent, anyone()] {
        let r = call(&state, &scope, LATER, "presence.recover", both(&v));
        assert!(r.is_err(), "never without the owner's login: {r:?}");
    }
    assert_eq!(state.presence_keys().len(), 1);
}

#[test]
fn a_failed_write_keeps_the_keys_and_a_late_one_has_landed() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    enrol_first_key(&state, &owner);

    state.set_persist_fault_after_for_test(0, Some(PersistFault::FailBeforeRegistry));
    let r = call(&state, &owner, LATER, "presence.recover", both(&v));
    assert!(matches!(r, Err(OpError::Internal(_))), "{r:?}");
    assert_eq!(state.presence_keys().len(), 1, "still in force");

    state.set_persist_fault_after_for_test(0, Some(PersistFault::AfterRegistryBeforeCounter));
    call(&state, &owner, LATER, "presence.recover", both(&v)).expect("it landed");
    assert!(state.presence_keys().is_empty());
    let (state, _) = restart(&v, state, None);
    assert!(state.presence_keys().is_empty());
}
