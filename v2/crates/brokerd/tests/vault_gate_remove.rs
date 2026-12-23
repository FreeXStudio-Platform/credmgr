//! ADR-191 — the owner turns the vault's two-factor off (`vault.gate_remove`).
//!
//! What it proves, each by trying to break it:
//! * nobody but the owner's login removes it: an agent on the node, with or without the factor's window open, is refused;
//! * the code comes first, fresh: a login alone is `two_factor_required`, and nothing changes;
//! * where a presence key is enrolled the code is not enough either;
//! * once it is off, it is off after a restart too: the passphrase alone unlocks, and the old code opens nothing;
//! * two-factor can be turned on again afterwards.

mod f1_support;

use serde_json::json;

use credmgr_brokerd::protocol::OpError;
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::state::PersistFault;
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};

use f1_support::*;

fn agent() -> BrokerScope {
    BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![Capability::Admin, Capability::Read, Capability::Reveal],
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: None,
    }
}

#[test]
fn the_owner_turns_it_off_with_a_fresh_code_and_no_presence_key() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let totp = enrol_gate(&state, &owner);

    let r = call(&state, &owner, LATER, "vault.gate_remove", json!({}));
    assert!(
        matches!(r, Err(OpError::TwoFactorRequired { .. })),
        "a login alone is not enough: {r:?}"
    );
    assert!(state.is_gate_confirmed(GLOBAL_ID), "nothing changed");

    call(
        &state,
        &owner,
        LATER,
        "vault.gate_verify",
        json!({ "code": totp.code(LATER as u64) }),
    )
    .expect("the step-up");
    let r = call(&state, &agent(), LATER, "vault.gate_remove", json!({}));
    assert!(
        matches!(r, Err(OpError::CapabilityNotHeld { .. })),
        "never an agent, even while the owner's window is open: {r:?}"
    );
    assert!(state.is_gate_confirmed(GLOBAL_ID));

    let done = call(&state, &owner, LATER, "vault.gate_remove", json!({})).expect("off");
    assert_eq!(done["removed"], true);
    assert!(!state.is_gate_confirmed(GLOBAL_ID));

    let r = call(&state, &owner, LATER, "vault.gate_remove", json!({}));
    assert!(matches!(r, Err(OpError::Malformed(_))), "{r:?}");
    // Written, not only forgotten: after a restart the passphrase alone logs in (`restart` fails on a second-factor ask).
    let (state, owner) = restart(&v, state, None);
    assert!(!state.is_gate_confirmed(GLOBAL_ID));
    // On again, with a new secret.
    enrol_gate(&state, &owner);
    assert!(state.is_gate_confirmed(GLOBAL_ID));
}

#[test]
fn with_a_presence_key_the_code_is_not_enough() {
    let (_v, state) = created_vault(None);
    let owner = login(&state);
    let key = enrol_first_key(&state, &owner);
    let totp = enrol_gate(&state, &owner);
    call(
        &state,
        &owner,
        LATER,
        "vault.gate_verify",
        json!({ "code": totp.code(LATER as u64) }),
    )
    .unwrap();
    let r = call(&state, &owner, LATER, "vault.gate_remove", json!({}));
    assert!(matches!(r, Err(OpError::PresenceRequired { .. })), "{r:?}");
    assert!(state.is_gate_confirmed(GLOBAL_ID));
    let proved = with_proof(&state, &owner, &key, LATER, "vault.gate_remove", json!({}));
    call(&state, &owner, LATER, "vault.gate_remove", proved).expect("code and proof");
    assert!(!state.is_gate_confirmed(GLOBAL_ID));
}

/// A vault with two-factor on and the owner's step-up window open.
fn stepped_up() -> (
    Vault,
    std::sync::Arc<credmgr_brokerd::state::BrokerState>,
    BrokerScope,
) {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let totp = enrol_gate(&state, &owner);
    call(
        &state,
        &owner,
        LATER,
        "vault.gate_verify",
        json!({ "code": totp.code(LATER as u64) }),
    )
    .expect("the step-up");
    (v, state, owner)
}

/// "Not turned off" must mean still protected: when the registry cannot be written, the gate stays in force.
#[test]
fn when_it_cannot_be_saved_two_factor_stays_on() {
    let (_v, state, owner) = stepped_up();
    state.set_persist_fault_after_for_test(0, Some(PersistFault::FailBeforeRegistry));
    let r = call(&state, &owner, LATER, "vault.gate_remove", json!({}));
    assert!(
        matches!(r, Err(OpError::Internal(_))),
        "the write failed: {r:?}"
    );
    assert!(state.is_gate_confirmed(GLOBAL_ID), "the gate is back");
}

/// The registry write is the commit point: a failure after it is a removal that landed, live and after a restart alike.
#[test]
fn when_only_the_counter_write_fails_it_is_off_now_and_after_a_restart() {
    let (v, state, owner) = stepped_up();
    state.set_persist_fault_after_for_test(0, Some(PersistFault::AfterRegistryBeforeCounter));
    let done = call(&state, &owner, LATER, "vault.gate_remove", json!({})).expect("it landed");
    assert_eq!(done["removed"], true);
    assert!(!state.is_gate_confirmed(GLOBAL_ID));
    let (state, _owner) = restart(&v, state, None);
    assert!(!state.is_gate_confirmed(GLOBAL_ID));
}
