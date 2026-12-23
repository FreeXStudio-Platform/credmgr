//! ADR-193 (`docs/37_BATCH2_BUILD_SPEC.md` §2.1, §3.1, §3.3): descriptions, web addresses, notes and favourites in the project memory.
//!
//! * **A crash at every step** of a memory write, and at every step of a move that carries a row, is made to happen by stopping the
//!   real protocol there, dropping the broker and starting a fresh one. The text is then the old one or the new one, whole.
//! * The memory follows its project through a re-key, a root rotation, a seal and restore, and a backup and restore.
//! * An agent with `read` sees a description and an address, never a note, a favourite, or whether there is one; it cannot write any.

mod f1_support;

use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};

use credmgr_brokerd::protocol::{OpError, Request};
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::server;
use credmgr_brokerd::state::{BrokerState, MemoryFault, MoveFault, PersistFault};
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};

use f1_support::*;

fn set(
    state: &BrokerState,
    owner: &BrokerScope,
    node: &str,
    entry: &str,
    fields: Value,
) -> Result<Value, OpError> {
    let mut params =
        json!({ "node": node, "entry": entry, "generation": generation(state, owner, node) });
    for (k, v) in fields.as_object().unwrap() {
        params[k] = v.clone();
    }
    call(state, owner, NOW, "entry.about_set", params)
}

fn get(state: &BrokerState, who: &BrokerScope, node: &str, entry: &str) -> Value {
    call(
        state,
        who,
        NOW,
        "entry.get",
        json!({ "node": node, "entry": entry }),
    )
    .expect("entry.get")
}

fn note(state: &BrokerState, owner: &BrokerScope, node: &str, entry: &str) -> Value {
    let got = get(state, owner, node, entry);
    assert!(got.get("aboutUnreadable").is_none(), "{got}");
    got["about"]["note"].clone()
}

fn agent(node: &str, capabilities: &[Capability]) -> BrokerScope {
    BrokerScope {
        node_id: node.to_string(),
        capabilities: capabilities.to_vec(),
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: None,
    }
}

fn start() -> (Vault, Arc<BrokerState>, BrokerScope, Seed) {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let seed = seed_acme(&state, &owner);
    create_node(&state, &owner, "beta");
    (v, state, owner, seed)
}

fn no_leftover(v: &Vault, node: &str) {
    assert!(
        !v.paths().merge_env_prev(node).exists(),
        "{node}: merge.env.prev is settled"
    );
}

// ---- entry.about_set -----------------------------------------------------------------------------------

#[test]
fn a_description_an_address_a_note_and_a_favourite_are_set_kept_and_cleared() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    let before = generation(&state, &owner, "acme");
    let done = set(
        &state,
        &owner,
        "acme",
        id,
        json!({ "description": "  the billing key ", "url": "https://example.test/keys",
                "note": "line one\n line two", "favourite": true }),
    )
    .unwrap();
    let about = json!({ "description": "the billing key", "url": "https://example.test/keys",
                        "note": "line one\n line two", "favourite": true });
    assert_eq!(done["about"], about);
    assert_eq!(done["generation"], json!(before + 1));
    let sealed = std::fs::read(v.paths().merge_env("acme")).unwrap();
    let text = String::from_utf8_lossy(&sealed);
    assert!(!text.contains("billing") && !text.contains(id), "sealed");
    let manifest = std::fs::read_to_string(v.paths().manifest("acme")).unwrap();
    assert!(!manifest.contains("billing"), "not in the plain manifest");

    let (state, owner) = restart(&v, state, None);
    assert_eq!(get(&state, &owner, "acme", id)["about"], about);
    no_leftover(&v, "acme");
    let list = call(&state, &owner, NOW, "entry.list", json!({ "node": "acme" })).unwrap();
    let row = |id: &str| -> Value {
        list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(row(id)["description"], "the billing key");
    assert_eq!(row(id)["favourite"], true);
    assert_eq!(row(id)["hasNote"], true);
    assert!(
        !list.to_string().contains("line one"),
        "the list has no note"
    );
    assert_eq!(row(&seed.rotated)["description"], Value::Null);
    assert_eq!(row(&seed.rotated)["favourite"], false);
    assert_eq!(row(&seed.rotated)["hasNote"], false);

    // An absent key is unchanged; the same text again writes nothing.
    let g = generation(&state, &owner, "acme");
    let same = set(
        &state,
        &owner,
        "acme",
        id,
        json!({ "description": "the billing key" }),
    )
    .unwrap();
    assert_eq!(same["about"], about);
    assert_eq!(same["generation"], json!(g));

    // null and "" clear; with nothing left there is no file.
    set(
        &state,
        &owner,
        "acme",
        id,
        json!({ "description": null, "url": "" }),
    )
    .unwrap();
    assert_eq!(
        get(&state, &owner, "acme", id)["about"],
        json!({ "description": null, "url": null, "note": "line one\n line two", "favourite": true })
    );
    set(
        &state,
        &owner,
        "acme",
        id,
        json!({ "note": null, "favourite": false }),
    )
    .unwrap();
    assert!(!v.paths().merge_env("acme").exists());
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), Value::Null);
    no_leftover(&v, "acme");
    verify_ok(&state, &owner);
}

#[test]
fn a_change_that_is_not_allowed_or_not_well_formed_writes_nothing() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    for bad in [
        json!({}),
        json!({ "descripton": "x" }),
        json!({ "note": "x", "hint": 1 }),
        json!({ "description": "two\nlines" }),
        json!({ "description": "x".repeat(201) }),
        json!({ "url": format!("https://example.test/{}", "x".repeat(2_000)) }),
        json!({ "url": format!("https://{}@example.test", "name:word") }),
        json!({ "url": "file:///etc/hosts" }),
        json!({ "note": "x".repeat(4_001) }),
        json!({ "note": 7 }),
        json!({ "favourite": "yes" }),
    ] {
        let r = set(&state, &owner, "acme", id, bad.clone());
        assert!(matches!(r, Err(OpError::Malformed(_))), "{bad}: {r:?}");
    }
    let r = call(
        &state,
        &owner,
        NOW,
        "entry.about_set",
        json!({ "node": "acme", "entry": id, "note": "x", "generation": 1 }),
    );
    assert!(matches!(r, Err(OpError::Conflict { .. })), "{r:?}");
    let r = set(
        &state,
        &owner,
        "acme",
        "e_000000000000",
        json!({ "note": "x" }),
    );
    assert!(matches!(r, Err(OpError::NotFound(_))), "{r:?}");

    let everything = [
        Capability::List,
        Capability::Read,
        Capability::Reveal,
        Capability::Create,
        Capability::Update,
        Capability::Notes,
        Capability::Admin,
    ];
    let g = generation(&state, &owner, "acme");
    for who in [agent("acme", &everything), agent(GLOBAL_ID, &everything)] {
        let r = call(
            &state,
            &who,
            NOW,
            "entry.about_set",
            json!({ "node": "acme", "entry": id, "description": "x", "generation": g }),
        );
        assert!(
            matches!(r, Err(OpError::CapabilityNotHeld { .. })),
            "an agent cannot write: {r:?}"
        );
    }
    assert!(!v.paths().merge_env("acme").exists());
    assert_eq!(generation(&state, &owner, "acme"), g);
}

#[test]
fn a_projects_memory_has_a_ceiling_and_the_refusal_loses_nothing() {
    let (v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "the first" }),
    )
    .unwrap();
    // A row with keys of a later build is the quick way to a big memory: no entry has to be made for it.
    let big = json!({ "v": 2, "memory": { "dismissed": [], "about": {
        seed.kept.as_str(): { "note": "the first" },
        seed.rotated.as_str(): { "later": "x".repeat(4 * 1024 * 1024 - 300) } } } });
    plant(&v, &state, "acme", &big);
    let r = set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "y".repeat(4_000) }),
    );
    assert!(
        matches!(&r, Err(OpError::Malformed(m)) if m.contains("4 MiB")),
        "{r:?}"
    );
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "the first");
}

/// Commit `memory` as the project's memory file: sealed to its key, its digest in the signed manifest.
fn plant(v: &Vault, state: &BrokerState, node: &str, memory: &Value) {
    let key =
        x25519_dalek::StaticSecret::from(state.hot_key_bytes_for_test(node).expect("hot key"));
    let sealed = credmgr_core::envelope::seal(
        &serde_json::to_vec(memory).unwrap(),
        &x25519_dalek::PublicKey::from(&key),
        node,
        "merge-memory",
    )
    .unwrap();
    std::fs::write(v.paths().merge_env(node), &sealed).unwrap();
    {
        let mut manifests = state.manifests.write().unwrap();
        let body = manifests.get_mut(node).unwrap();
        body.merge_sha256 = Some(sha256_hex(&sealed));
        body.generation += 1;
    }
    state.persist(NOW).unwrap();
}

#[test]
fn the_audit_names_the_fields_and_never_the_text() {
    let (_v, state) = created_vault(None);
    let token = call(
        &state,
        &anyone(),
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE }),
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let owner = scope_of(&state, &token);
    create_node(&state, &owner, "acme");
    let id = create_entry(&state, &owner, "acme", "KEY", "v-1");
    let request = Request {
        id: "r".to_string(),
        op: "entry.about_set".to_string(),
        token: Some(token),
        params: json!({ "node": "acme", "entry": id, "generation": generation(&state, &owner, "acme"),
                        "description": "zebra crossing", "note": "yellow submarine" }),
    };
    server::handle_request_at(&state, &peer(), &request, NOW, Instant::now())
        .0
        .unwrap();
    let records = credmgr_store::audit::tail(&state.paths, 50).unwrap();
    let record = records
        .iter()
        .find(|r| r.action == "entry.about_set")
        .expect("its record");
    assert_eq!(record.detail.as_deref(), Some("about: description, note"));
    assert_eq!(record.entry_id.as_deref(), Some(id.as_str()));
    let log = format!("{records:?}");
    assert!(!log.contains("zebra") && !log.contains("submarine"));
}

// ---- crashes ------------------------------------------------------------------------------------------

/// Write `old` (or nothing), then stop a second write at `arm`, restart, and say which text is there.
fn crash_write(label: &str, old: Value, new: Value, arm: impl Fn(&BrokerState), committed: bool) {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    if !old.is_null() {
        set(&state, &owner, "acme", id, json!({ "note": old })).unwrap();
        state.settle_memories_for_test().unwrap();
    }
    arm(&state);
    let r = set(&state, &owner, "acme", id, json!({ "note": new }));
    assert!(
        format!("{r:?}").contains("injected crash"),
        "{label}: the crash surfaces: {r:?}"
    );
    drop(owner);

    let (state, owner) = restart(&v, state, None);
    let want = if committed { &new } else { &old };
    assert_eq!(
        &note(&state, &owner, "acme", id),
        want,
        "{label}: {old} -> {new}"
    );
    no_leftover(&v, "acme");
    // And a later write works, and survives.
    set(&state, &owner, "acme", id, json!({ "note": "after" })).unwrap();
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "after", "{label}");
    verify_ok(&state, &owner);
}

#[test]
fn a_crash_after_any_step_of_a_write_leaves_the_old_text_or_the_new_never_neither() {
    // First text, a change, and the removal of the last one: in the third, step 2 deletes the file.
    for (old, new) in [
        (Value::Null, json!("new")),
        (json!("old"), json!("new")),
        (json!("old"), Value::Null),
    ] {
        for fault in [
            MemoryFault::AfterPrev,
            MemoryFault::AfterFile,
            MemoryFault::AfterDigest,
        ] {
            crash_write(
                &format!("{fault:?}"),
                old.clone(),
                new.clone(),
                |s| s.set_memory_fault_for_test(Some(fault)),
                false,
            );
        }
        // Step 4. The loader takes a manifest one generation ahead of the registry as an interrupted write.
        for fault in [
            PersistFault::BeforeRegistry,
            PersistFault::AfterRegistryBeforeCounter,
        ] {
            crash_write(
                &format!("{fault:?}"),
                old.clone(),
                new.clone(),
                |s| s.set_persist_fault_for_test(Some(fault)),
                true,
            );
        }
    }
}

#[test]
fn a_crash_with_the_old_manifest_still_on_disk_reads_the_kept_file() {
    // The write-through died before this project's manifest: the new file is there, the old digest is recorded.
    let (v, state, owner, seed) = start();
    set(&state, &owner, "acme", &seed.kept, json!({ "note": "old" })).unwrap();
    let manifest = std::fs::read(v.paths().manifest("acme")).unwrap();
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    assert!(set(&state, &owner, "acme", &seed.kept, json!({ "note": "new" })).is_err());
    std::fs::write(v.paths().manifest("acme"), manifest).unwrap();
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "old");
    no_leftover(&v, "acme");
    verify_ok(&state, &owner);
}

#[test]
fn after_a_failed_save_the_text_the_disk_names_survives_the_next_write_too() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    set(&state, &owner, "acme", id, json!({ "note": "one" })).unwrap();
    let on_disk = std::fs::read(v.paths().manifest("acme")).unwrap();
    // The save fails, the process lives: memory says "two", the disk may still say "one".
    state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
    assert!(set(&state, &owner, "acme", id, json!({ "note": "two" })).is_err());
    std::fs::write(v.paths().manifest("acme"), &on_disk).unwrap();
    assert_eq!(note(&state, &owner, "acme", id), "two");
    // The next write dies after its file: the copy kept is the one the disk names, not memory's.
    state.set_memory_fault_for_test(Some(MemoryFault::AfterFile));
    assert!(set(&state, &owner, "acme", id, json!({ "note": "three" })).is_err());
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "one");
    verify_ok(&state, &owner);

    // Without the crash, the next save commits the lot.
    state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
    assert!(set(&state, &owner, "acme", id, json!({ "note": "two" })).is_err());
    set(&state, &owner, "acme", id, json!({ "note": "three" })).unwrap();
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "three");
    verify_ok(&state, &owner);
}

#[test]
fn a_memory_that_neither_file_holds_is_said_and_never_overwritten_and_the_entry_still_opens() {
    let (v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "kept", "favourite": true }),
    )
    .unwrap();
    state.settle_memories_for_test().unwrap();
    std::fs::write(v.paths().merge_env("acme"), b"damaged").unwrap();
    let got = get(&state, &owner, "acme", &seed.kept);
    assert_eq!(got["about"], Value::Null);
    assert_eq!(got["aboutUnreadable"], true);
    assert_eq!(got["name"], "api");
    let list = call(&state, &owner, NOW, "entry.list", json!({ "node": "acme" })).unwrap();
    assert_eq!(list["aboutUnreadable"], true);
    assert!(list["entries"][0].get("hasNote").is_none());
    assert!(set(&state, &owner, "acme", &seed.kept, json!({ "note": "x" })).is_err());
    assert_eq!(
        std::fs::read(v.paths().merge_env("acme")).unwrap(),
        b"damaged"
    );
    // A move that might leave a note behind is refused before anything is written.
    let g = generation(&state, &owner, "acme");
    let r = state.move_entry_durable("acme", &seed.kept, "beta", g, NOW);
    assert!(
        matches!(&r, Err(OpError::Internal(m)) if m.contains("nothing was moved")),
        "{r:?}"
    );
    assert!(!v.paths().move_stage_root().exists());
    assert_eq!(reveal(&state, &owner, "acme", &seed.kept), "beta-2");
}

// ---- entry.move ---------------------------------------------------------------------------------------

/// A row for the moving entry, one that stays, and one at the destination.
fn rows_in_both() -> (Vault, Arc<BrokerState>, BrokerScope, Seed, String) {
    let (v, state, owner, seed) = start();
    let there = create_entry(&state, &owner, "beta", "THERE", "t-1");
    set(
        &state,
        &owner,
        "acme",
        &seed.rotated,
        json!({ "note": "moving" }),
    )
    .unwrap();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "staying" }),
    )
    .unwrap();
    set(
        &state,
        &owner,
        "beta",
        &there,
        json!({ "note": "resident" }),
    )
    .unwrap();
    (v, state, owner, seed, there)
}

fn rows_are(
    v: &Vault,
    state: &BrokerState,
    owner: &BrokerScope,
    seed: &Seed,
    there: &str,
    at: &str,
) {
    assert_eq!(note(state, owner, at, &seed.rotated), "moving");
    assert_eq!(note(state, owner, "acme", &seed.kept), "staying");
    assert_eq!(note(state, owner, "beta", there), "resident");
    let _ = v;
    verify_ok(state, owner);
}

#[test]
fn a_moved_entry_takes_its_row_with_it_in_the_same_generation() {
    let (v, state, owner, seed, there) = rows_in_both();
    let (a, b) = (
        generation(&state, &owner, "acme"),
        generation(&state, &owner, "beta"),
    );
    state
        .move_entry_durable("acme", &seed.rotated, "beta", a, NOW)
        .expect("move");
    assert_eq!(generation(&state, &owner, "acme"), a + 1);
    assert_eq!(generation(&state, &owner, "beta"), b + 1);
    rows_are(&v, &state, &owner, &seed, &there, "beta");
    let (state, owner) = restart(&v, state, None);
    rows_are(&v, &state, &owner, &seed, &there, "beta");
    no_leftover(&v, "acme");
    no_leftover(&v, "beta");

    // The last row of a project leaves no file there; a move without a row touches neither memory.
    let g = generation(&state, &owner, "acme");
    state
        .move_entry_durable("acme", &seed.kept, "beta", g, NOW)
        .unwrap();
    assert!(!v.paths().merge_env("acme").exists());
    let plain = create_entry(&state, &owner, "acme", "PLAIN", "p-1");
    let before = std::fs::read(v.paths().merge_env("beta")).unwrap();
    let g = generation(&state, &owner, "acme");
    state
        .move_entry_durable("acme", &plain, "beta", g, NOW)
        .unwrap();
    assert_eq!(std::fs::read(v.paths().merge_env("beta")).unwrap(), before);
    verify_ok(&state, &owner);
}

#[test]
fn a_crash_at_every_step_of_a_move_leaves_the_row_with_its_entry() {
    type Arm = fn(&BrokerState);
    let cases: [(&str, Arm, bool); 6] = [
        (
            "one memory's kept file",
            |s| s.set_memory_fault_for_test(Some(MemoryFault::AfterPrev)),
            false,
        ),
        (
            "one memory's new file",
            |s| s.set_memory_fault_for_test(Some(MemoryFault::AfterFile)),
            false,
        ),
        (
            "stage",
            |s| s.set_move_fault_for_test(Some(MoveFault::AfterStage)),
            false,
        ),
        (
            "manifests, no registry",
            |s| s.set_persist_fault_after_for_test(1, Some(PersistFault::BeforeRegistry)),
            false,
        ),
        (
            "registry, no counter",
            |s| {
                s.set_persist_fault_after_for_test(
                    1,
                    Some(PersistFault::AfterRegistryBeforeCounter),
                )
            },
            true,
        ),
        (
            "commit",
            |s| s.set_move_fault_for_test(Some(MoveFault::AfterCommit)),
            true,
        ),
    ];
    for (label, arm, committed) in cases {
        let (v, state, owner, seed, there) = rows_in_both();
        let g = generation(&state, &owner, "acme");
        arm(&state);
        let r = state.move_entry_durable("acme", &seed.rotated, "beta", g, NOW);
        assert!(
            format!("{r:?}").contains("injected crash"),
            "{label}: {r:?}"
        );
        drop(owner);
        let (state, owner) = restart(&v, state, None);
        let (at, to) = if committed {
            ("beta", "acme")
        } else {
            ("acme", "beta")
        };
        eprintln!("{label}");
        rows_are(&v, &state, &owner, &seed, &there, at);
        no_leftover(&v, "acme");
        no_leftover(&v, "beta");
        assert_eq!(reveal(&state, &owner, at, &seed.rotated), "alpha-2");
        let g = generation(&state, &owner, at);
        state
            .move_entry_durable(at, &seed.rotated, to, g, NOW)
            .unwrap_or_else(|e| panic!("{label}: a later move: {e:?}"));
        rows_are(&v, &state, &owner, &seed, &there, to);
    }
}

#[test]
fn a_move_whose_commit_fails_puts_both_memories_back_in_the_same_process() {
    let (v, state, owner, seed, there) = rows_in_both();
    let g = generation(&state, &owner, "acme");
    state.set_persist_fault_after_for_test(1, Some(PersistFault::FailBeforeRegistry));
    let r = state.move_entry_durable("acme", &seed.rotated, "beta", g, NOW);
    assert!(
        matches!(&r, Err(OpError::Internal(m)) if m.contains("rolled back")),
        "{r:?}"
    );
    rows_are(&v, &state, &owner, &seed, &there, "acme");
    let (state, owner) = restart(&v, state, None);
    rows_are(&v, &state, &owner, &seed, &there, "acme");
    no_leftover(&v, "acme");
    no_leftover(&v, "beta");
}

// ---- the project's other events -----------------------------------------------------------------------

/// Leave `acme` as a write that did not reach the disk leaves it: only `merge.env.prev` is the recorded file.
fn only_the_kept_file(v: &Vault) {
    std::fs::rename(
        v.paths().merge_env("acme"),
        v.paths().merge_env_prev("acme"),
    )
    .unwrap();
    std::fs::write(v.paths().merge_env("acme"), b"a write that did not commit").unwrap();
}

#[test]
fn a_re_key_a_root_rotation_and_a_seal_carry_the_row_even_from_the_kept_file() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    set(&state, &owner, "acme", id, json!({ "note": "travels" })).unwrap();
    let old_key =
        x25519_dalek::StaticSecret::from(state.hot_key_bytes_for_test("acme").expect("hot key"));

    only_the_kept_file(&v);
    state.rekey_node_durable("acme", NOW).expect("re-key");
    assert_eq!(note(&state, &owner, "acme", id), "travels");
    no_leftover(&v, "acme");
    assert!(
        !key_opens(
            &old_key,
            &v.paths().merge_env("acme"),
            "acme",
            "merge-memory"
        ),
        "nothing the old key opens is left"
    );
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "travels");

    only_the_kept_file(&v);
    state
        .rotate_root(
            secrecy::SecretBox::new(Box::new(PASSPHRASE.to_string())),
            NOW + 1,
        )
        .expect("root rotation");
    no_leftover(&v, "acme");
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "travels");

    only_the_kept_file(&v);
    call(&state, &owner, NOW, "node.seal", json!({ "node": "acme" })).expect("seal");
    call(
        &state,
        &owner,
        NOW,
        "node.restore",
        json!({ "node": "acme" }),
    )
    .expect("restore");
    assert_eq!(note(&state, &owner, "acme", id), "travels");
    no_leftover(&v, "acme");
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "travels");
    verify_ok(&state, &owner);
}

#[test]
fn a_backup_restores_with_the_rows_settled_or_not() {
    for settled in [true, false] {
        let (v, state, owner, seed) = start();
        set(
            &state,
            &owner,
            "acme",
            &seed.kept,
            json!({ "note": "backed up" }),
        )
        .unwrap();
        only_the_kept_file(&v);
        if settled {
            state.settle_memories_for_test().unwrap();
            no_leftover(&v, "acme");
        }
        let archive =
            credmgr_store::backup::create_backup_with_ticket(&v.paths(), &root_key(&v), NOW)
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (vault_dir, state_dir) = (dir.path().join("vault"), dir.path().join("state"));
        std::fs::create_dir_all(&state_dir).unwrap();
        credmgr_store::backup::restore_bundle(&archive, &vault_dir, &state_dir).unwrap();
        let there = Arc::new(BrokerState::new(
            Box::new(credmgr_keystore::software::SoftwareKeystore::new(
                secrecy::SecretBox::new(Box::default()),
                state_dir.join("placeholder-keystore"),
            )),
            credmgr_store::paths::VaultPaths::new(vault_dir),
        ));
        there.set_state_dir_for_test(state_dir);
        let owner = login(&there);
        assert_eq!(note(&there, &owner, "acme", &seed.kept), "backed up");
        assert!(!there.paths.merge_env_prev("acme").exists());
        verify_ok(&there, &owner);
    }
}

#[test]
fn a_row_waits_for_an_undo_and_is_pruned_once_the_entry_can_no_longer_come_back() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    set(&state, &owner, "acme", id, json!({ "note": "waits" })).unwrap();
    let g = generation(&state, &owner, "acme");
    call(
        &state,
        &owner,
        NOW,
        "entry.remove",
        json!({ "node": "acme", "entry": id, "generation": g }),
    )
    .unwrap();
    // Another memory write while it is away keeps it.
    set(
        &state,
        &owner,
        "acme",
        &seed.rotated,
        json!({ "note": "other" }),
    )
    .unwrap();
    call(
        &state,
        &owner,
        NOW,
        "entry.restore",
        json!({ "node": "acme", "entry": id, "generation": generation(&state, &owner, "acme") }),
    )
    .expect("restore");
    assert_eq!(note(&state, &owner, "acme", id), "waits");

    let g = generation(&state, &owner, "acme");
    call(
        &state,
        &owner,
        NOW,
        "entry.remove",
        json!({ "node": "acme", "entry": id, "generation": g }),
    )
    .unwrap();
    std::fs::remove_file(v.paths().removed_entry_env("acme", id)).unwrap();
    set(
        &state,
        &owner,
        "acme",
        &seed.rotated,
        json!({ "note": "again" }),
    )
    .unwrap();
    let memory = opened(&v, &state, "acme");
    assert!(memory["memory"]["about"].get(id).is_none(), "{memory}");
    assert_eq!(memory["memory"]["about"][&seed.rotated]["note"], "again");
}

fn opened(v: &Vault, state: &BrokerState, node: &str) -> Value {
    use secrecy::ExposeSecret;
    let key = x25519_dalek::StaticSecret::from(state.hot_key_bytes_for_test(node).unwrap());
    let bytes = std::fs::read(v.paths().merge_env(node)).unwrap();
    let plain = credmgr_core::envelope::open(&bytes, &key, node, "merge-memory").unwrap();
    serde_json::from_slice(plain.expose_secret()).unwrap()
}

#[test]
fn dismissals_and_rows_share_the_file_and_neither_erases_the_other() {
    let (v, state, owner, seed) = start();
    let mut pair = [seed.kept.clone(), seed.rotated.clone()];
    pair.sort();
    let key = pair.join("+");
    let merge = |state: &BrokerState, owner: &BrokerScope, op: &str| {
        call(state, owner, NOW, op, json!({ "node": "acme", "key": key }))
            .unwrap_or_else(|e| panic!("{op}: {e:?}"))
    };
    merge(&state, &owner, "merge.dismiss");
    assert_eq!(
        opened(&v, &state, "acme"),
        json!({ "v": 1, "dismissed": [{ "key": key, "at": NOW }] }),
        "without a row the file is the one 2.11.0 reads"
    );
    set(&state, &owner, "acme", &seed.kept, json!({ "note": "n" })).unwrap();
    let both = opened(&v, &state, "acme");
    assert_eq!(both["v"], 2);
    assert!(both.get("dismissed").is_none(), "{both}");
    assert_eq!(both["memory"]["dismissed"][0]["key"], json!(key));

    call(
        &state,
        &owner,
        NOW,
        "merge.restore_all",
        json!({ "node": "acme" }),
    )
    .unwrap();
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "n");
    merge(&state, &owner, "merge.dismiss");
    merge(&state, &owner, "merge.undismiss");
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "n");
    merge(&state, &owner, "merge.dismiss");
    set(&state, &owner, "acme", &seed.kept, json!({ "note": null })).unwrap();
    assert_eq!(opened(&v, &state, "acme")["v"], 1, "back to the old shape");
}

// ---- who sees what ------------------------------------------------------------------------------------

#[test]
fn an_agent_with_read_sees_the_description_and_nothing_of_a_note_or_a_favourite() {
    let (_v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    let reader = agent("acme", &[Capability::List, Capability::Read]);
    let bare = get(&state, &reader, "acme", id);
    set(
        &state,
        &owner,
        "acme",
        id,
        json!({ "description": "the lighthouse key", "url": "https://harbour.test/",
                "note": "under the doormat", "favourite": true }),
    )
    .unwrap();
    let got = get(&state, &reader, "acme", id);
    assert_eq!(
        got["about"],
        json!({ "description": "the lighthouse key", "url": "https://harbour.test/" })
    );
    assert_eq!(bare["about"], json!({ "description": null, "url": null }));

    // A note and a favourite alone leave no trace at all in what the agent is answered.
    set(
        &state,
        &owner,
        "acme",
        &seed.rotated,
        json!({ "note": "under the doormat", "favourite": true }),
    )
    .unwrap();
    let got = get(&state, &reader, "acme", &seed.rotated);
    assert_eq!(got["about"], json!({ "description": null, "url": null }));
    let listed = call(
        &state,
        &reader,
        NOW,
        "entry.list",
        json!({ "node": "acme" }),
    )
    .unwrap();
    for word in ["favourite", "hasNote", "lighthouse", "aboutUnreadable"] {
        assert!(!listed.to_string().contains(word), "{word}: {listed}");
    }
    for (op, params) in [
        ("search", json!({ "term": "doormat" })),
        ("entry.search", json!({ "node": "acme", "term": "doormat" })),
    ] {
        let r = call(&state, &reader, NOW, op, params.clone()).unwrap();
        assert_eq!(r["results"], json!([]), "{op}");
        let r = call(&state, &owner, NOW, op, params).unwrap();
        assert_eq!(r["results"].as_array().unwrap().len(), 2, "{op}: {r}");
        assert_eq!(r["results"][0]["matched"], "note", "{op}: {r}");
    }
    for filter in ["type", "favourite", "unused"] {
        let mut params = json!({ "term": "a" });
        params[filter] = if filter == "type" {
            json!("password")
        } else {
            json!(true)
        };
        let r = call(&state, &reader, NOW, "search", params);
        assert!(
            matches!(r, Err(OpError::CapabilityNotHeld { .. })),
            "{filter}: {r:?}"
        );
    }

    // `list` alone finds by name, never by description.
    let lister = agent("acme", &[Capability::List]);
    let r = call(
        &state,
        &lister,
        NOW,
        "search",
        json!({ "term": "lighthouse" }),
    )
    .unwrap();
    assert_eq!(r["results"], json!([]));
    let r = call(
        &state,
        &reader,
        NOW,
        "search",
        json!({ "term": "lighthouse" }),
    )
    .unwrap();
    assert_eq!(r["results"][0]["matched"], "description");
}

#[test]
fn a_project_that_hides_its_names_shows_no_description_either() {
    let (_v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "description": "the lighthouse key" }),
    )
    .unwrap();
    call(
        &state,
        &owner,
        NOW,
        "node.policy",
        json!({ "node": "acme", "reason": "private", "policy": { "privateNames": true } }),
    )
    .unwrap();
    let reader = agent("acme", &[Capability::List, Capability::Read]);
    let got = get(&state, &reader, "acme", &seed.kept);
    assert_eq!(got["nameHidden"], true, "{got}");
    assert!(got.get("about").is_none(), "{got}");
    assert!(got.get("aboutUnreadable").is_none());
    let r = call(
        &state,
        &reader,
        NOW,
        "search",
        json!({ "term": "lighthouse" }),
    )
    .unwrap();
    assert_eq!(r, json!({ "results": [] }));
    let r = call(
        &state,
        &reader,
        NOW,
        "entry.search",
        json!({ "node": "acme", "term": "lighthouse" }),
    );
    assert!(r.is_err(), "{r:?}");
    assert_eq!(
        get(&state, &owner, "acme", &seed.kept)["about"]["description"],
        "the lighthouse key"
    );
}

#[test]
fn a_locked_project_is_found_by_name_and_tag_only() {
    let (_v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "description": "the lighthouse key", "favourite": true }),
    )
    .unwrap();
    call(
        &state,
        &owner,
        NOW,
        "vault.node_lock",
        json!({ "node": "acme" }),
    )
    .expect("vault.node_lock");
    let search = |params: Value| call(&state, &owner, NOW, "search", params).unwrap();
    assert_eq!(
        search(json!({ "term": "lighthouse" }))["results"],
        json!([])
    );
    assert_eq!(search(json!({ "favourite": true }))["results"], json!([]));
    assert_eq!(
        search(json!({ "term": "api" }))["results"][0]["id"],
        json!(seed.kept)
    );
    let list = call(&state, &owner, NOW, "entry.list", json!({ "node": "acme" })).unwrap();
    assert!(list["entries"][0].get("hasNote").is_none(), "{list}");
    let r = set(&state, &owner, "acme", &seed.kept, json!({ "note": "x" }));
    assert!(
        matches!(r, Err(OpError::NodeLocked { .. } | OpError::VaultLocked)),
        "{r:?}"
    );
}

// ---- search filters, usage ----------------------------------------------------------------------------

#[test]
fn filters_work_without_a_term_and_a_term_or_a_filter_is_needed() {
    let (_v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "favourite": true, "url": "https://harbour.test/" }),
    )
    .unwrap();
    let ids = |params: Value| -> Vec<String> {
        call(&state, &owner, NOW, "search", params).unwrap()["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(ids(json!({ "favourite": true })), vec![seed.kept.clone()]);
    assert_eq!(
        ids(json!({ "favourite": true, "term": "database" })),
        Vec::<String>::new()
    );
    assert_eq!(ids(json!({ "term": "HARBOUR" })), vec![seed.kept.clone()]);
    for empty in [
        json!({}),
        json!({ "term": "" }),
        json!({ "term": "", "favourite": false }),
    ] {
        let r = call(&state, &owner, NOW, "search", empty.clone());
        assert!(matches!(r, Err(OpError::Malformed(_))), "{empty}: {r:?}");
    }
    let r = call(
        &state,
        &owner,
        NOW,
        "search",
        json!({ "type": "no such type" }),
    );
    assert!(matches!(r, Err(OpError::Malformed(_))), "{r:?}");
}

#[test]
fn unused_is_claimed_only_when_the_log_reaches_back_and_usage_says_how_far() {
    const DAY: i64 = 86_400;
    let (_v, state, owner, seed) = start();
    let log = |action: &str, entry: &str, decision: &str, at: i64| {
        let rk = state.reauth_root_key("test").unwrap();
        use secrecy::ExposeSecret;
        credmgr_store::audit::append(
            &state.paths,
            rk.expose_secret(),
            &credmgr_store::audit::year_month_for(at),
            credmgr_store::audit::NewEvent {
                actor: "test".to_string(),
                action: action.to_string(),
                node_id: Some("acme".to_string()),
                entry_id: Some(entry.to_string()),
                decision: Some(decision.to_string()),
                detail: None,
                generation: None,
            },
            at,
        )
        .unwrap();
    };
    log("entry.reveal", &seed.rotated, "allow", NOW + 10);
    log("totp.code", &seed.rotated, "allow", NOW + 20);
    log("entry.reveal", &seed.rotated, "deny", NOW + 30);
    log("entry.reveal", &seed.kept, "deny", NOW + 30);
    log("entry.get", &seed.kept, "allow", NOW + 40);

    let search = |at: i64| {
        call(
            &state,
            &owner,
            at,
            "entry.search",
            json!({ "node": "acme", "unused": true }),
        )
        .unwrap()
    };
    let early = search(NOW + 30 * DAY);
    assert_eq!(early["results"], json!([]));
    assert_eq!(early["usageUnknown"], true, "30 days of log prove nothing");
    let quiet = search(NOW + 120 * DAY);
    assert_eq!(
        quiet["usageUnknown"], true,
        "a month without a record could be a deleted one"
    );
    for day in (0..=120).step_by(24) {
        log(
            "vault.status",
            &seed.kept,
            "allow",
            NOW + day * DAY + 12 * 3_600,
        );
    }
    let later = search(NOW + 120 * DAY);
    assert_eq!(later["results"].as_array().unwrap().len(), 1, "{later}");
    assert_eq!(later["results"][0]["id"], json!(seed.kept));
    assert!(later.get("usageUnknown").is_none());

    let report = |from: i64| {
        call(
            &state,
            &owner,
            NOW + DAY,
            "audit.report",
            json!({ "from": from, "to": NOW + DAY, "usage": true }),
        )
        .unwrap()["usage"]
            .clone()
    };
    let rows =
        json!([{ "node": "acme", "entry": seed.rotated, "uses": 2, "lastUsedAt": NOW + 20 }]);
    let whole = report(NOW - 100 * DAY);
    assert_eq!(whole["entries"], rows);
    assert_eq!(whole["truncated"], true, "the log begins later: {whole}");
    assert_eq!(whole["since"], json!(NOW + 10));
    let part = report(NOW + 15);
    assert_eq!(part["truncated"], false, "{part}");
    assert_eq!(part["since"], json!(NOW + 15));
    assert_eq!(part["entries"][0]["uses"], 1);
    let without = call(
        &state,
        &owner,
        NOW + DAY,
        "audit.report",
        json!({ "from": NOW, "to": NOW + DAY }),
    )
    .unwrap();
    assert!(without.get("usage").is_none(), "only when asked for");

    let long = || {
        call(
            &state,
            &owner,
            NOW + 120 * DAY,
            "audit.report",
            json!({ "from": NOW + 15, "to": NOW + 120 * DAY, "usage": true }),
        )
        .unwrap()["usage"]["truncated"]
            .clone()
    };
    assert_eq!(long(), false);
    let month = credmgr_store::audit::year_month_for(NOW + 50 * DAY);
    let file = state.paths.audit_log(&month);
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_file(file.with_extension("tip")).unwrap();
    assert_eq!(long(), true, "a month is gone");
    assert_eq!(search(NOW + 120 * DAY)["usageUnknown"], true);
}

// ---- maintenance.doctor: about_unreadable and setAsideMemory (ADR-194) ------------------------------------

const DAMAGED: &[u8] = b"damaged";

/// `acme`'s memory in neither file, with a note about `seed.kept` in it.
fn lose_memory(v: &Vault, state: &BrokerState, owner: &BrokerScope, seed: &Seed) {
    set(state, owner, "acme", &seed.kept, json!({ "note": "gone" })).unwrap();
    state.settle_memories_for_test().unwrap();
    std::fs::write(v.paths().merge_env("acme"), DAMAGED).unwrap();
}

fn doctor(state: &BrokerState, who: &BrokerScope, params: Value) -> Result<Value, OpError> {
    call(state, who, NOW, "maintenance.doctor", params)
}

fn rows_of(answer: &Value, list: &str, kind: &str) -> Vec<Value> {
    answer[list]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["type"] == kind)
        .cloned()
        .collect()
}

fn file_names(v: &Vault, node: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(v.paths().node_dir(node))
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn an_unreadable_memory_is_named_by_the_doctor_and_only_there_an_error() {
    let (v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "fine" }),
    )
    .unwrap();
    only_the_kept_file(&v);
    let r = doctor(&state, &owner, json!({ "apply": false })).unwrap();
    assert_eq!(r["healthy"], true, "the kept file still holds it: {r}");

    lose_memory(&v, &state, &owner, &seed);
    let r = doctor(&state, &owner, json!({ "apply": true })).unwrap();
    assert_eq!(r["healthy"], false);
    let rows = rows_of(&r, "unfixable", "about_unreadable");
    assert_eq!(rows.len(), 1, "{r}");
    assert_eq!(rows[0]["node"], "acme");
    assert!(rows[0]["detail"].as_str().unwrap().contains("not affected"));
    assert_eq!(rows_of(&r, "warnings", "about_unreadable").len(), 0);
    // A plain run repairs nothing of it.
    assert_eq!(r["fixCount"], 0, "{r}");
    assert_eq!(std::fs::read(v.paths().merge_env("acme")).unwrap(), DAMAGED);

    let verify = call(&state, &owner, NOW, "maintenance.verify", json!({})).unwrap();
    assert_eq!(verify["ok"], true, "no credential is in it: {verify}");
    assert_eq!(rows_of(&verify, "warnings", "about_unreadable").len(), 1);

    std::fs::remove_file(v.paths().merge_env("acme")).unwrap();
    let r = doctor(&state, &owner, json!({ "apply": false })).unwrap();
    assert_eq!(rows_of(&r, "unfixable", "about_unreadable").len(), 1);
}

#[test]
fn a_memory_set_aside_keeps_the_file_starts_empty_and_touches_no_credential() {
    let (v, state, owner, seed) = start();
    lose_memory(&v, &state, &owner, &seed);
    std::fs::write(v.paths().merge_env_prev("acme"), b"an older one").unwrap();
    let before = (generation(&state, &owner, "acme"), file_names(&v, "acme"));

    let shown = doctor(
        &state,
        &owner,
        json!({ "setAsideMemory": "acme", "apply": false }),
    )
    .unwrap();
    assert_eq!(rows_of(&shown, "fixes", "would-set-aside-memory").len(), 1);
    assert_eq!(
        (generation(&state, &owner, "acme"), file_names(&v, "acme")),
        before,
        "a preview changes nothing"
    );

    let ask = json!({ "setAsideMemory": "acme", "apply": true });
    let done = doctor(&state, &owner, ask.clone()).unwrap();
    let row = &rows_of(&done, "fixes", "memory-set-aside")[0];
    assert_eq!(
        row["files"],
        json!(["merge.env.damaged", "merge.env.prev.damaged"])
    );
    assert_eq!(done["healthy"], true, "{done}");
    let kept = |name: &str| std::fs::read(v.paths().node_dir("acme").join(name)).unwrap();
    assert_eq!(kept("merge.env.damaged"), DAMAGED);
    assert_eq!(kept("merge.env.prev.damaged"), b"an older one");
    assert_eq!(generation(&state, &owner, "acme"), before.0 + 1);

    // On disk too, and usable again.
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", &seed.kept), Value::Null);
    assert_eq!(reveal(&state, &owner, "acme", &seed.kept), "beta-2");
    verify_ok(&state, &owner);

    // A second time: the first damaged file is not written over.
    lose_memory(&v, &state, &owner, &seed);
    let done = doctor(&state, &owner, ask).unwrap();
    assert_eq!(
        rows_of(&done, "fixes", "memory-set-aside")[0]["files"],
        json!(["merge.env.damaged.2"])
    );
    assert_eq!(kept("merge.env.damaged"), DAMAGED);

    // The kept files stand in the way of nothing that reads or rewrites the whole project.
    set(&state, &owner, "acme", &seed.kept, json!({ "note": "new" })).unwrap();
    state.rekey_node_durable("acme", NOW).expect("re-key");
    call(&state, &owner, NOW, "node.seal", json!({ "node": "acme" })).expect("seal");
    call(
        &state,
        &owner,
        NOW,
        "node.restore",
        json!({ "node": "acme" }),
    )
    .expect("restore");
    let backup = json!({ "passphrase": "a passphrase only for the archive" });
    call(&state, &owner, NOW, "maintenance.backup", backup.clone()).expect("backup");
    let check = call(&state, &owner, NOW, "maintenance.backup_check", backup).expect("check");
    assert_eq!(check["restorable"], true, "{check}");
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "new");
    verify_ok(&state, &owner);
}

#[test]
fn setting_aside_is_refused_for_a_memory_that_can_be_read_and_for_anyone_but_the_owner() {
    let (v, state, owner, seed) = start();
    set(
        &state,
        &owner,
        "acme",
        &seed.kept,
        json!({ "note": "fine" }),
    )
    .unwrap();
    let ask = |node: &str| json!({ "setAsideMemory": node, "apply": true });
    let refused = |state: &BrokerState, owner: &BrokerScope, params: Value| {
        let files = file_names(&v, "acme");
        let g = generation(state, owner, "acme");
        let r = doctor(state, owner, params.clone());
        assert!(matches!(r, Err(OpError::Malformed(_))), "{params}: {r:?}");
        assert_eq!(file_names(&v, "acme"), files);
        assert_eq!(generation(state, owner, "acme"), g);
    };
    refused(&state, &owner, ask("acme"));
    refused(&state, &owner, ask("beta")); // it never had one
    only_the_kept_file(&v);
    refused(&state, &owner, ask("acme"));
    assert_eq!(note(&state, &owner, "acme", &seed.kept), "fine");

    lose_memory(&v, &state, &owner, &seed);
    for bad in [
        json!({ "setAsideMemory": "acme" }), // the op applies by default; this never does
        json!({ "setAsideMemory": "acme", "apply": "yes" }),
        json!({ "setAsideMemory": true, "apply": true }),
        json!({ "setAsideMemory": "acme", "apply": true, "rebuildRegistry": true, "passphrase": "x" }),
    ] {
        refused(&state, &owner, bad);
    }
    for unknown in ["nobody", "../acme", "orphan"] {
        let r = doctor(&state, &owner, ask(unknown));
        assert!(matches!(r, Err(OpError::NotFound(_))), "{unknown}: {r:?}");
    }
    for who in [
        agent("acme", &[Capability::Admin, Capability::List]),
        agent(GLOBAL_ID, &[Capability::Admin, Capability::List]),
        anyone(),
    ] {
        assert!(doctor(&state, &who, ask("acme")).is_err());
    }
    call(
        &state,
        &owner,
        NOW,
        "vault.node_lock",
        json!({ "node": "acme" }),
    )
    .expect("lock");
    let r = doctor(&state, &owner, ask("acme"));
    assert!(matches!(r, Err(OpError::NodeLocked { .. })), "{r:?}");
    assert_eq!(std::fs::read(v.paths().merge_env("acme")).unwrap(), DAMAGED);
}

/// The other repairs wait for a plain run: this one names them, and says that it did not make them.
#[test]
fn setting_aside_makes_no_other_repair() {
    let (v, state, owner, seed) = start();
    lose_memory(&v, &state, &owner, &seed);
    std::fs::remove_file(v.paths().orphan_key()).unwrap();
    // A parameter that is wrong is refused before anything is touched.
    let bad = json!({ "setAsideMemory": "acme", "apply": true, "purgeExpiredSeals": "yes" });
    assert!(matches!(
        doctor(&state, &owner, bad),
        Err(OpError::Malformed(_))
    ));
    assert_eq!(std::fs::read(v.paths().merge_env("acme")).unwrap(), DAMAGED);

    let ask = json!({ "setAsideMemory": "acme", "apply": true });
    let done = doctor(&state, &owner, ask).unwrap();
    let aside = &rows_of(&done, "fixes", "memory-set-aside")[0];
    assert!(aside.get("applied").is_none(), "{done}");
    let left = &rows_of(&done, "fixes", "orphan-cold-key-regenerated")[0];
    assert_eq!(left["applied"], false, "{done}");
    assert_eq!(done["applied"], true);
    assert_eq!(done["fixCount"], 1, "what was done: {done}");
    assert_eq!(done["healthy"], false, "{done}");
    assert!(!v.paths().orphan_key().exists());

    let plain = doctor(&state, &owner, json!({ "apply": true })).unwrap();
    assert_eq!(plain["healthy"], true, "{plain}");
    assert_eq!(plain["fixCount"], 1);
    assert!(v.paths().orphan_key().exists());
}

#[test]
fn a_set_aside_that_was_not_saved_is_finished_by_the_next_one() {
    for process_dies in [true, false] {
        let (v, state, owner, seed) = start();
        lose_memory(&v, &state, &owner, &seed);
        let on_disk = std::fs::read(v.paths().manifest("acme")).unwrap();
        let ask = json!({ "setAsideMemory": "acme", "apply": true });
        state.set_persist_fault_for_test(Some(if process_dies {
            PersistFault::BeforeRegistry
        } else {
            PersistFault::FailBeforeRegistry
        }));
        assert!(doctor(&state, &owner, ask.clone()).is_err());
        // As if not even this project's manifest was written: the disk names a file that is no longer there.
        std::fs::write(v.paths().manifest("acme"), &on_disk).unwrap();
        let (state, owner) = if process_dies {
            restart(&v, state, None)
        } else {
            (state, owner)
        };
        let r = doctor(&state, &owner, json!({ "apply": false })).unwrap();
        assert_eq!(rows_of(&r, "unfixable", "about_unreadable").len(), 1, "{r}");
        let done = doctor(&state, &owner, ask).unwrap();
        assert_eq!(done["healthy"], true, "{done}");
        assert_eq!(
            std::fs::read(v.paths().node_dir("acme").join("merge.env.damaged")).unwrap(),
            DAMAGED
        );
        let (state, owner) = restart(&v, state, None);
        assert_eq!(note(&state, &owner, "acme", &seed.kept), Value::Null);
        verify_ok(&state, &owner);
    }
}

#[test]
fn what_is_still_saved_is_not_given_up_for_a_newer_text_that_was_lost() {
    let (v, state, owner, seed) = start();
    let id = seed.kept.as_str();
    set(&state, &owner, "acme", id, json!({ "note": "saved" })).unwrap();
    let on_disk = std::fs::read(v.paths().manifest("acme")).unwrap();
    state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
    assert!(set(&state, &owner, "acme", id, json!({ "note": "newer" })).is_err());
    std::fs::write(v.paths().manifest("acme"), &on_disk).unwrap();
    // The newer file is damaged; the kept one is what the disk still names.
    std::fs::write(v.paths().merge_env("acme"), DAMAGED).unwrap();
    let r = doctor(
        &state,
        &owner,
        json!({ "setAsideMemory": "acme", "apply": true }),
    );
    assert!(
        matches!(&r, Err(OpError::Internal(m)) if m.contains("nothing was changed")),
        "{r:?}"
    );
    let (state, owner) = restart(&v, state, None);
    assert_eq!(note(&state, &owner, "acme", id), "saved");
}
