//! P-12 across a restart (ADR-048 amendment, 2026-11-30): an entry ref is never handed out twice.
//!
//! A removed entry leaves the live manifest, so continuing refs past the highest *live* one let a
//! restart hand the removed entry's ref to the next new entry; restoring the removed one then gave two
//! entries one ref. The signed registry now carries the highest ref ever issued, and a registry written
//! before it is read together with the removed-entry and sealed-node archives once.
mod f1_support;

use serde_json::json;

use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::state::BrokerState;
use credmgr_store::registry_file;

use f1_support::*;

fn ref_of(state: &BrokerState, node: &str, entry: &str) -> u32 {
    state.manifests.read().unwrap()[node]
        .entries
        .iter()
        .find(|e| e.id == entry)
        .unwrap_or_else(|| panic!("{entry} is not live in {node}"))
        .r#ref
}

fn remove(state: &BrokerState, owner: &BrokerScope, node: &str, entry: &str) {
    let generation = generation(state, owner, node);
    call(
        state,
        owner,
        NOW,
        "entry.remove",
        json!({ "node": node, "entry": entry, "generation": generation }),
    )
    .expect("entry.remove");
}

#[test]
fn a_removed_entrys_ref_is_not_handed_out_again_after_a_restart() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    create_node(&state, &owner, "acme");
    let keep = create_entry(&state, &owner, "acme", "KEEP", "v");
    let gone = create_entry(&state, &owner, "acme", "GONE", "v");
    let (r_keep, r_gone) = (ref_of(&state, "acme", &keep), ref_of(&state, "acme", &gone));
    assert!(r_gone > r_keep);
    remove(&state, &owner, "acme", &gone);

    let (state2, owner2) = restart(&v, state, None);
    let fresh = create_entry(&state2, &owner2, "acme", "FRESH", "v");
    let r_fresh = ref_of(&state2, "acme", &fresh);
    assert!(
        r_fresh > r_gone,
        "the removed entry's ref {r_gone} was handed out again (fresh got {r_fresh})"
    );

    // And the removed entry comes back with its own ref, which no live entry now holds.
    let g = generation(&state2, &owner2, "acme");
    call(
        &state2,
        &owner2,
        NOW,
        "entry.restore",
        json!({ "node": "acme", "entry": gone, "generation": g }),
    )
    .expect("entry.restore");
    let refs: Vec<u32> = state2.manifests.read().unwrap()["acme"]
        .entries
        .iter()
        .map(|e| e.r#ref)
        .collect();
    let mut unique = refs.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        refs.len(),
        "two live entries share a ref: {refs:?}"
    );
}

#[test]
fn the_signed_registry_records_the_highest_ref_ever_issued() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    create_node(&state, &owner, "acme");
    let e = create_entry(&state, &owner, "acme", "ONE", "v");
    let r = ref_of(&state, "acme", &e);
    remove(&state, &owner, "acme", &e);
    let doc = registry_file::load(&v.paths(), &root_key(&v)).expect("registry verifies");
    assert_eq!(doc.ref_high_water, Some(r));
}

#[test]
fn a_registry_written_before_the_mark_still_skips_archived_refs() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    create_node(&state, &owner, "acme");
    let gone = create_entry(&state, &owner, "acme", "GONE", "v");
    let r_gone = ref_of(&state, "acme", &gone);
    remove(&state, &owner, "acme", &gone);
    drop(state);

    // An older broker wrote no mark: take it out and re-sign, as that registry would have been.
    let paths = v.paths();
    let root = root_key(&v);
    let mut doc = registry_file::load(&paths, &root).expect("registry verifies");
    doc.ref_high_water = None;
    registry_file::save(&paths, &root, &doc).expect("re-sign the registry");

    let state2 = v.broker(None);
    let owner2 = login(&state2);
    let fresh = create_entry(&state2, &owner2, "acme", "FRESH", "v");
    assert!(ref_of(&state2, "acme", &fresh) > r_gone);
}
