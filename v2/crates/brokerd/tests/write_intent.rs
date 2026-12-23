//! ADR-196 — a crash can no longer leave a vault that will not unlock because a manifest got more than one generation
//! ahead of its registry, and nothing else becomes acceptable by it.
//!
//! The write-through is stopped at each of its steps, the broker dropped and a fresh one started, for a request that
//! writes several entries and for a write after failed saves. Then the other half: an intent that was changed, belongs
//! to another registry, or was put back from an abandoned timeline opens nothing.

mod f1_support;

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};

use credmgr_brokerd::protocol::OpError;
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::state::{BrokerState, PersistFault};
use credmgr_store::write_intent::{self, RegistryId};
use credmgr_store::{manifest, registry_file};

use f1_support::*;

const CRASHES: [PersistFault; 5] = [
    PersistFault::AfterIntent,
    PersistFault::AfterFirstManifest,
    PersistFault::BeforeRegistry,
    PersistFault::AfterRegistryBeforeCounter,
    PersistFault::BeforeIntentCleared,
];

fn import(
    state: &BrokerState,
    owner: &BrokerScope,
    node: &str,
    names: &[&str],
) -> Result<Value, OpError> {
    let pairs: Vec<Value> = names
        .iter()
        .map(|n| json!({ "name": n, "value": format!("value-of-{n}") }))
        .collect();
    call(
        state,
        owner,
        NOW,
        "entry.import_env",
        json!({ "node": node, "entries": pairs }),
    )
}

fn names(state: &BrokerState, owner: &BrokerScope, node: &str) -> Vec<String> {
    let mut names: Vec<String> = call(state, owner, NOW, "entry.list", json!({ "node": node }))
        .unwrap()["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

/// Every listed entry reads back with the value it was written with.
fn values_read_back(state: &BrokerState, owner: &BrokerScope, node: &str) {
    let list = call(state, owner, NOW, "entry.list", json!({ "node": node })).unwrap();
    for row in list["entries"].as_array().unwrap() {
        assert_eq!(
            reveal(state, owner, node, row["id"].as_str().unwrap()),
            format!("value-of-{}", row["name"].as_str().unwrap())
        );
    }
}

fn start() -> (Vault, Arc<BrokerState>, BrokerScope) {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    create_node(&state, &owner, "acme");
    create_node(&state, &owner, "beta");
    import(&state, &owner, "acme", &["FIRST"]).unwrap();
    assert!(!v.paths().write_intent().exists());
    (v, state, owner)
}

/// A later write commits, leaves no intent, and the vault verifies here and after another start.
fn is_whole(v: &Vault, state: Arc<BrokerState>, owner: &BrokerScope, label: &str) {
    import(&state, owner, "acme", &["LATER_A", "LATER_B"])
        .unwrap_or_else(|e| panic!("{label}: a later write: {e:?}"));
    assert!(!v.paths().write_intent().exists(), "{label}");
    verify_ok(&state, owner);
    let (state, owner) = restart(v, state, None);
    assert!(names(&state, &owner, "acme").contains(&"LATER_B".to_string()));
    values_read_back(&state, &owner, "acme");
    verify_ok(&state, &owner);
}

/// The next start refuses the vault.
fn is_refused(v: &Vault, label: &str) {
    let state = v.broker(None);
    let r = call(
        &state,
        &anyone(),
        NOW,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE }),
    );
    assert!(
        format!("{r:?}").contains("registry and manifest disagree"),
        "{label}: {r:?}"
    );
}

fn crashed(r: Result<Value, OpError>, label: &str) {
    assert!(
        format!("{r:?}").contains("injected crash"),
        "{label}: the crash surfaces: {r:?}"
    );
}

// ---- crashes ------------------------------------------------------------------------------------------

#[test]
fn a_crash_at_every_step_of_a_write_of_several_entries_leaves_a_vault_that_opens() {
    for fault in CRASHES {
        let label = format!("{fault:?}");
        let (v, state, owner) = start();
        state.set_persist_fault_for_test(Some(fault));
        crashed(
            import(&state, &owner, "acme", &["ONE", "TWO", "THREE"]),
            &label,
        );
        assert!(v.paths().write_intent().exists(), "{label}");
        let (state, owner) = restart(&v, state, None);
        let have = names(&state, &owner, "acme");
        match fault {
            PersistFault::AfterIntent => assert_eq!(have, ["FIRST"], "{label}"),
            // Which manifest came first is not fixed: all of the write is there or none of it.
            PersistFault::AfterFirstManifest => {
                assert!(have.len() == 1 || have.len() == 4, "{label}: {have:?}")
            }
            _ => assert_eq!(have, ["FIRST", "ONE", "THREE", "TWO"], "{label}"),
        }
        values_read_back(&state, &owner, "acme");
        // The file stays exactly as long as something on disk needs it.
        let ahead = have.len() == 4
            && matches!(
                fault,
                PersistFault::BeforeRegistry | PersistFault::AfterFirstManifest
            );
        assert_eq!(v.paths().write_intent().exists(), ahead, "{label}");
        assert_eq!(
            state.is_unfinished_write_for_test(&root_key(&v), "acme"),
            ahead,
            "{label}"
        );
        // A second start before any write is the same.
        let (state, owner) = restart(&v, state, None);
        assert_eq!(names(&state, &owner, "acme"), have, "{label}");
        is_whole(&v, state, &owner, &label);
    }
}

#[test]
fn a_crash_at_every_step_of_a_retry_after_failed_saves_leaves_a_vault_that_opens() {
    // Two failed saves put manifests two and four ahead on disk; the third attempt dies. Until it has replaced the
    // manifest, the one of the attempt before is what is there, so its intent must name both.
    for fault in CRASHES {
        let label = format!("{fault:?}");
        let (v, state, owner) = start();
        for pair in [["A1", "A2"], ["B1", "B2"]] {
            state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
            assert!(import(&state, &owner, "acme", &pair).is_err());
        }
        state.set_persist_fault_for_test(Some(fault));
        crashed(import(&state, &owner, "acme", &["C1", "C2"]), &label);
        let (state, owner) = restart(&v, state, None);
        let have = names(&state, &owner, "acme");
        match fault {
            PersistFault::AfterIntent => {
                assert_eq!(have, ["A1", "A2", "B1", "B2", "FIRST"], "{label}");
            }
            PersistFault::AfterFirstManifest => {
                assert!(have.len() == 5 || have.len() == 7, "{label}: {have:?}")
            }
            _ => assert_eq!(have.len(), 7, "{label}"),
        }
        values_read_back(&state, &owner, "acme");
        // The state just loaded is itself ahead: the first write from here dies the same way once more.
        state.set_persist_fault_for_test(Some(fault));
        crashed(import(&state, &owner, "acme", &["D1", "D2"]), &label);
        let (state, owner) = restart(&v, state, None);
        assert!(names(&state, &owner, "acme").len() >= have.len(), "{label}");
        values_read_back(&state, &owner, "acme");
        is_whole(&v, state, &owner, &label);
    }
}

#[test]
fn a_single_write_after_a_failed_save_survives_a_crash_too() {
    let (v, state, owner) = start();
    let id = create_entry(&state, &owner, "acme", "K", "1");
    for (value, fault) in [
        ("2", PersistFault::FailBeforeRegistry),
        ("3", PersistFault::BeforeRegistry),
    ] {
        state.set_persist_fault_for_test(Some(fault));
        let g = generation(&state, &owner, "acme");
        assert!(call(
            &state,
            &owner,
            NOW,
            "entry.rotate",
            json!({ "node": "acme", "entry": id, "value": value, "generation": g })
        )
        .is_err());
    }
    let (state, owner) = restart(&v, state, None);
    assert_eq!(reveal(&state, &owner, "acme", &id), "3");
}

#[test]
fn a_registry_that_landed_without_its_counter_is_the_one_the_next_intent_names() {
    // The save fails after the registry and the process lives on: memory still has the bindings of the registry before,
    // and does not know the project that save created. The disk decides.
    let (v, state, owner) = start();
    state.set_persist_fault_for_test(Some(PersistFault::AfterRegistryBeforeCounter));
    let r = call(
        &state,
        &owner,
        NOW,
        "node.create",
        json!({ "id": "gamma", "label": "gamma", "parentId": "global" }),
    );
    assert!(r.is_err());
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    crashed(
        import(&state, &owner, "gamma", &["G1", "G2", "G3"]),
        "gamma",
    );
    let (state, owner) = restart(&v, state, None);
    assert_eq!(names(&state, &owner, "gamma"), ["G1", "G2", "G3"]);
    values_read_back(&state, &owner, "gamma");
    is_whole(&v, state, &owner, "gamma");
}

#[test]
fn an_ordinary_write_makes_no_intent() {
    let (v, state, owner) = start();
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    crashed(import(&state, &owner, "acme", &["ONLY"]), "one entry");
    assert!(!v.paths().write_intent().exists());
    let (state, owner) = restart(&v, state, None);
    assert_eq!(names(&state, &owner, "acme"), ["FIRST", "ONLY"]);
    assert!(state.is_unfinished_write_for_test(&root_key(&v), "acme"));
}

#[test]
fn a_batch_and_a_merge_are_covered_as_the_import_is() {
    let (v, state, owner) = start();
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    let r = call(
        &state,
        &owner,
        NOW,
        "entry.create_batch",
        json!({ "node": "acme", "entries": [
            { "name": "P", "value": "value-of-P" }, { "name": "Q", "value": "value-of-Q" },
            { "name": "R", "value": "value-of-R" }] }),
    );
    crashed(r, "batch");
    let (state, owner) = restart(&v, state, None);
    assert_eq!(names(&state, &owner, "acme"), ["FIRST", "P", "Q", "R"]);

    let keep = create_entry(&state, &owner, "beta", "ONE", "same-value");
    let gone = create_entry(&state, &owner, "beta", "ONE_COPY", "same-value");
    let g = generation(&state, &owner, "beta");
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    let r = call(
        &state,
        &owner,
        NOW,
        "merge.apply",
        json!({ "node": "beta", "keep": keep, "drop": [gone], "generation": g }),
    );
    crashed(r, "merge");
    let (state, owner) = restart(&v, state, None);
    assert_eq!(names(&state, &owner, "beta"), ["ONE"]);
    assert_eq!(reveal(&state, &owner, "beta", &keep), "same-value");
    is_whole(&v, state, &owner, "merge");
}

// ---- the ops that commit by themselves ------------------------------------------------------------------

type Op = fn(&BrokerState, &BrokerScope) -> Result<(), String>;

fn first_entry(state: &BrokerState, owner: &BrokerScope) -> String {
    call(state, owner, NOW, "entry.list", json!({ "node": "acme" })).unwrap()["ids"][0]
        .as_str()
        .unwrap()
        .to_string()
}

const OPS: [(&str, Op); 4] = [
    ("move", |s, o| {
        let id = first_entry(s, o);
        let g = generation(s, o, "acme");
        s.move_entry_durable("acme", &id, "beta", g, NOW)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }),
    ("re-key", |s, _| {
        s.rekey_node_durable("acme", NOW)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }),
    ("seal", |s, o| {
        call(s, o, NOW, "node.seal", json!({ "node": "acme" }))
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }),
    ("root rotation", |s, _| {
        s.rotate_root(
            secrecy::SecretBox::new(Box::new(PASSPHRASE.to_string())),
            NOW + 1,
        )
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
    }),
];

/// Bring `acme` back if a seal committed, and look at the whole vault.
fn opens_whole(v: &Vault, state: Arc<BrokerState>, label: &str) {
    let (state, owner) = restart(v, state, None);
    if !state.registry.read().unwrap().nodes.contains_key("acme") {
        call(
            &state,
            &owner,
            NOW,
            "node.restore",
            json!({ "node": "acme" }),
        )
        .unwrap_or_else(|e| panic!("{label}: restore: {e:?}"));
    }
    let mut all = names(&state, &owner, "acme");
    all.extend(names(&state, &owner, "beta"));
    all.sort();
    assert_eq!(all, ["FIRST", "ONE", "THREE", "TWO"], "{label}");
    values_read_back(&state, &owner, "acme");
    values_read_back(&state, &owner, "beta");
    is_whole(v, state, &owner, label);
}

#[test]
fn a_move_a_re_key_a_seal_and_a_root_rotation_work_from_a_vault_that_is_ahead() {
    for (name, op) in OPS {
        // Ahead because a start took an interrupted write, and because a save failed in this process.
        for restarted in [true, false] {
            let label = format!("{name}, restarted: {restarted}");
            let (v, state, owner) = start();
            state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
            assert!(import(&state, &owner, "acme", &["ONE", "TWO", "THREE"]).is_err());
            let (state, owner) = if restarted {
                restart(&v, state, None)
            } else {
                (state, owner)
            };
            op(&state, &owner).unwrap_or_else(|e| panic!("{label}: {e}"));
            opens_whole(&v, state, &label);
        }
    }
}

/// One test per op, so that they run side by side.
fn crash_in((name, op): (&str, Op)) {
    for fault in CRASHES
        .into_iter()
        .chain([PersistFault::FailBeforeRegistry])
    {
        for skip in [0, 1] {
            let label = format!("{name}, {fault:?} after {skip}");
            let (v, state, owner) = start();
            state.set_persist_fault_for_test(Some(PersistFault::FailBeforeRegistry));
            assert!(import(&state, &owner, "acme", &["ONE", "TWO", "THREE"]).is_err());
            state.set_persist_fault_after_for_test(skip, Some(fault));
            // An op that has no such step (a root rotation stages its files itself) simply finishes.
            let _ = op(&state, &owner);
            state.set_persist_fault_for_test(None);
            opens_whole(&v, state, &label);
        }
    }
}

#[test]
fn a_crash_in_a_move_from_a_vault_that_is_ahead_leaves_it_opening() {
    crash_in(OPS[0]);
}

#[test]
fn a_crash_in_a_re_key_from_a_vault_that_is_ahead_leaves_it_opening() {
    crash_in(OPS[1]);
}

#[test]
fn a_crash_in_a_seal_from_a_vault_that_is_ahead_leaves_it_opening() {
    crash_in(OPS[2]);
}

#[test]
fn a_crash_in_a_root_rotation_from_a_vault_that_is_ahead_leaves_it_opening() {
    crash_in(OPS[3]);
}

// ---- what stays refused ---------------------------------------------------------------------------------

/// A vault that died with `acme` four ahead: it opens only by its intent.
fn dead_and_ahead() -> Vault {
    let (v, state, owner) = start();
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    crashed(
        import(&state, &owner, "acme", &["ONE", "TWO", "THREE", "FOUR"]),
        "ahead",
    );
    v
}

#[test]
fn a_missing_changed_or_foreign_intent_opens_nothing_and_the_right_one_does() {
    let v = dead_and_ahead();
    let file = v.paths().write_intent();
    let good = std::fs::read(&file).unwrap();

    std::fs::remove_file(&file).unwrap();
    is_refused(&v, "no intent");
    let text = String::from_utf8(good.clone()).unwrap();
    let rk = root_key(&v);
    let ahead = manifest::load(&v.paths(), &rk, "acme").unwrap();
    let from = format!("generation\\\":{}", ahead.body.generation);
    assert!(text.contains(&from), "{text}");
    std::fs::write(
        &file,
        text.replace(
            &from,
            &format!("generation\\\":{}", ahead.body.generation + 1),
        ),
    )
    .unwrap();
    is_refused(&v, "a changed intent");

    // Signed under another vault's root key, word for word the same.
    let (_, id) = registry_file::load_identified(&v.paths(), &rk).unwrap();
    std::fs::write(&file, &good).unwrap();
    let words = write_intent::allowed(&v.paths(), &rk, &id);
    assert!(!words.is_empty());
    write_intent::save(&v.paths(), &[9; 32], &id, &words).unwrap();
    is_refused(&v, "another root key");

    // The right words about another registry: the number alone, and the bytes alone.
    for other in [
        RegistryId {
            vault_generation: id.vault_generation + 1,
            ..id.clone()
        },
        RegistryId {
            registry_sha256: "0".repeat(64),
            ..id.clone()
        },
    ] {
        write_intent::save(&v.paths(), &rk, &other, &words).unwrap();
        is_refused(&v, "another registry");
    }

    std::fs::write(&file, &good).unwrap();
    let state = v.broker(None);
    let owner = login(&state);
    assert_eq!(names(&state, &owner, "acme").len(), 5);
}

#[test]
fn an_authentic_manifest_the_intent_does_not_name_is_refused() {
    let v = dead_and_ahead();
    let rk = root_key(&v);
    let good = std::fs::read(v.paths().manifest("acme")).unwrap();
    let body = manifest::load(&v.paths(), &rk, "acme").unwrap().body;
    // Another generation, and the same generation with other contents, both under the vault's own key.
    let mut later = body.clone();
    later.generation += 1;
    let mut other = body.clone();
    other.notes_sha256 = Some("0".repeat(64));
    for wrong in [later, other] {
        manifest::save(&v.paths(), &rk, &wrong).unwrap();
        is_refused(&v, "a manifest nobody announced");
    }
    std::fs::write(v.paths().manifest("acme"), good).unwrap();
    login(&v.broker(None));
}

#[test]
fn a_registry_re_signed_without_a_new_generation_voids_the_intent() {
    let v = dead_and_ahead();
    let rk = root_key(&v);
    let mut doc = registry_file::load(&v.paths(), &rk).unwrap();
    doc.nodes.get_mut("beta").unwrap().node.label = "renamed".into();
    registry_file::save(&v.paths(), &rk, &doc).unwrap();
    is_refused(&v, "the same number, another registry");
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for item in std::fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let kind = item.file_type().unwrap();
        if kind.is_dir() {
            copy_tree(&item.path(), &to.join(item.file_name()));
        } else if kind.is_file() {
            std::fs::copy(item.path(), to.join(item.file_name())).unwrap();
        }
    }
}

#[test]
fn an_intent_and_its_manifest_from_an_abandoned_timeline_open_nothing_after_the_next_write() {
    // The folder is put back to an earlier copy; what was written after that copy was made is an abandoned timeline.
    let (v, state, owner) = start();
    let copy = tempfile::tempdir().unwrap();
    copy_tree(&v.vault_dir, &copy.path().join("vault"));
    copy_tree(&v.state_dir, &copy.path().join("state"));
    state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
    crashed(
        import(&state, &owner, "acme", &["ONE", "TWO", "THREE", "FOUR"]),
        "abandoned",
    );
    drop(state);
    let intent = std::fs::read(v.paths().write_intent()).unwrap();
    let ahead = std::fs::read(v.paths().manifest("acme")).unwrap();
    std::fs::remove_file(v.paths().write_intent()).unwrap();
    copy_tree(&copy.path().join("vault"), &v.vault_dir);
    copy_tree(&copy.path().join("state"), &v.state_dir);

    let state = v.broker(None);
    let owner = login(&state);
    import(&state, &owner, "beta", &["ELSEWHERE"]).unwrap();
    drop(state);
    let present = std::fs::read(v.paths().manifest("acme")).unwrap();
    std::fs::write(v.paths().write_intent(), &intent).unwrap();
    std::fs::write(v.paths().manifest("acme"), &ahead).unwrap();
    is_refused(&v, "the abandoned manifest with its intent");

    // The old intent alone is no obstacle: it says nothing, and the start removes it.
    std::fs::write(v.paths().manifest("acme"), &present).unwrap();
    let state = v.broker(None);
    let owner = login(&state);
    assert!(!v.paths().write_intent().exists());
    assert_eq!(names(&state, &owner, "acme"), ["FIRST"]);
    is_whole(&v, state, &owner, "after the replay");
}

#[test]
fn a_registry_that_cannot_be_read_just_now_stops_the_write_before_any_manifest() {
    use std::os::unix::fs::PermissionsExt;
    let (v, state, owner) = start();
    let before = std::fs::read(v.paths().manifest("acme")).unwrap();
    let mode = |m| {
        std::fs::set_permissions(v.paths().registry(), std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o000);
    assert!(import(&state, &owner, "acme", &["ONE", "TWO", "THREE"]).is_err());
    assert_eq!(before, std::fs::read(v.paths().manifest("acme")).unwrap());
    mode(0o600);
    let (state, owner) = restart(&v, state, None);
    assert_eq!(names(&state, &owner, "acme"), ["FIRST"]);
    is_whole(&v, state, &owner, "readable again");
}

// ---- backup -------------------------------------------------------------------------------------------

#[test]
fn a_backup_of_a_vault_that_is_ahead_is_levelled_first_and_carries_no_intent() {
    let v = dead_and_ahead();
    let state = v.broker(None);
    let owner = login(&state);
    assert!(v.paths().write_intent().exists());
    let rk = root_key(&v);
    let archive =
        |v: &Vault| credmgr_store::backup::create_backup_with_ticket(&v.paths(), &rk, NOW);
    // Not levelled, it would not open: refused, not written.
    let r = archive(&v);
    assert!(format!("{r:?}").contains("not completely saved"), "{r:?}");

    state.settle_memories_for_test().unwrap();
    assert!(!v.paths().write_intent().exists());
    verify_ok(&state, &owner);
    // On a level disk it writes nothing.
    let registry = std::fs::read(v.paths().registry()).unwrap();
    state.settle_memories_for_test().unwrap();
    assert_eq!(registry, std::fs::read(v.paths().registry()).unwrap());
    // Whatever lies there under that name, no archive has it.
    std::fs::write(v.paths().write_intent(), b"left over").unwrap();
    let raw = archive(&v).unwrap();
    assert!(!credmgr_store::backup::unpack(&raw)
        .unwrap()
        .iter()
        .any(|e| e.relative_path.contains("registry.intent")));
    let dir = tempfile::tempdir().unwrap();
    let (vault_dir, state_dir) = (dir.path().join("vault"), dir.path().join("state"));
    std::fs::create_dir_all(&state_dir).unwrap();
    credmgr_store::backup::restore_bundle(&raw, &vault_dir, &state_dir).unwrap();
    let there = Arc::new(BrokerState::new(
        Box::new(credmgr_keystore::software::SoftwareKeystore::new(
            secrecy::SecretBox::new(Box::default()),
            state_dir.join("placeholder-keystore"),
        )),
        credmgr_store::paths::VaultPaths::new(vault_dir),
    ));
    there.set_state_dir_for_test(state_dir);
    let owner = login(&there);
    assert_eq!(names(&there, &owner, "acme").len(), 5);
    verify_ok(&there, &owner);
}

// ---- what the doctor, verify and the backup op make of it ---------------------------------------------

#[test]
fn verify_calls_an_interrupted_save_a_warning_and_the_doctor_finishes_it_first() {
    let v = dead_and_ahead();
    let state = v.broker(None);
    let owner = login(&state);
    let seen = call(&state, &owner, NOW, "maintenance.verify", json!({})).unwrap();
    assert_eq!(seen["ok"], true, "{seen}");
    assert!(
        seen["warnings"].to_string().contains("interrupted"),
        "{seen}"
    );
    // A dry run changes nothing.
    call(
        &state,
        &owner,
        NOW,
        "maintenance.doctor",
        json!({ "apply": false }),
    )
    .unwrap();
    assert!(v.paths().write_intent().exists());
    let done = call(
        &state,
        &owner,
        NOW,
        "maintenance.doctor",
        json!({ "apply": true }),
    )
    .unwrap();
    assert_eq!(done["healthy"], true, "{done}");
    assert!(!v.paths().write_intent().exists());
    is_whole(&v, state, &owner, "after the doctor");
}

/// "Nothing was changed" is said of the whole vault: the registry is not signed again, so the intent still names it.
#[test]
fn a_refused_set_aside_leaves_an_interrupted_save_as_it_was() {
    let v = dead_and_ahead();
    let state = v.broker(None);
    let owner = login(&state);
    let files = || {
        (
            std::fs::read(v.paths().registry()).unwrap(),
            std::fs::read(v.paths().write_intent()).unwrap(),
        )
    };
    let before = files();
    let r = call(
        &state,
        &owner,
        NOW,
        "maintenance.doctor",
        json!({ "setAsideMemory": "acme", "apply": true }),
    );
    assert!(
        matches!(&r, Err(OpError::Malformed(m)) if m.contains("nothing to set aside")),
        "{r:?}"
    );
    assert_eq!(files(), before);
    let (state, owner) = restart(&v, state, None);
    is_whole(&v, state, &owner, "after a refused set-aside");
}

/// The set-aside's own save covers the manifests the interrupted one left, whatever step it dies at.
#[test]
fn a_crash_in_a_set_aside_on_a_vault_that_is_ahead_leaves_it_opening() {
    for fault in CRASHES {
        let label = format!("{fault:?}");
        let (v, state, owner) = start();
        let entry = first_entry(&state, &owner);
        let list = call(&state, &owner, NOW, "entry.list", json!({ "node": "acme" })).unwrap();
        call(
            &state,
            &owner,
            NOW,
            "entry.about_set",
            json!({ "node": "acme", "entry": entry, "generation": list["generation"], "note": "gone" }),
        )
        .unwrap();
        state.settle_memories_for_test().unwrap();
        state.set_persist_fault_for_test(Some(PersistFault::BeforeRegistry));
        crashed(
            import(&state, &owner, "acme", &["ONE", "TWO", "THREE"]),
            &label,
        );
        drop(state);
        std::fs::write(v.paths().merge_env("acme"), b"damaged").unwrap();
        let state = v.broker(None);
        let owner = login(&state);
        let ask = json!({ "setAsideMemory": "acme", "apply": true });
        state.set_persist_fault_for_test(Some(fault));
        crashed(call(&state, &owner, NOW, "maintenance.doctor", ask), &label);
        let (state, owner) = restart(&v, state, None);
        is_whole(&v, state, &owner, &label);
    }
}

#[test]
fn the_backup_op_finishes_an_interrupted_save_first() {
    let v = dead_and_ahead();
    let state = v.broker(None);
    let owner = login(&state);
    call(
        &state,
        &owner,
        NOW,
        "maintenance.backup",
        json!({ "passphrase": "archive words for the test" }),
    )
    .unwrap();
    assert!(!v.paths().write_intent().exists());
    is_whole(&v, state, &owner, "after the backup");
}
