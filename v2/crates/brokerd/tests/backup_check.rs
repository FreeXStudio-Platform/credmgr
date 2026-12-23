//! ADR-194 item 3 — `maintenance.backup_check`: a good backup is called good, every way of being bad is named, and
//! nothing on disk changes whatever the answer.

mod f1_support;

use std::path::Path;
use std::sync::Arc;

use secrecy::SecretBox;
use serde_json::{json, Value};

use credmgr_brokerd::protocol::OpError;
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::state::BrokerState;
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};
use credmgr_keystore::backup_passphrase::{decrypt_with_passphrase, encrypt_with_passphrase};
use credmgr_store::backup::{pack, unpack, BundleEntry, MANIFEST_PATH};
use f1_support::{call, create_entry, create_node, created_vault, generation, login, Vault, NOW};

const OPENS_THE_ARCHIVE: &str = "a passphrase only for the archive";

struct Backed {
    vault: Vault,
    state: Arc<BrokerState>,
    owner: BrokerScope,
    file: String,
    entry: String,
}

/// A vault with a project, two entries, a note, and one backup of it.
fn backed() -> Backed {
    let (vault, state) = created_vault(None);
    let owner = login(&state);
    create_node(&state, &owner, "acme");
    let entry = create_entry(&state, &owner, "acme", "DEPLOY", "fixture-value-one");
    create_entry(&state, &owner, GLOBAL_ID, "SHARED", "fixture-value-two");
    call(
        &state,
        &owner,
        NOW,
        "notes.write",
        json!({ "node": "acme", "markdown": "fixture note", "generation": generation(&state, &owner, "acme") }),
    )
    .expect("notes.write");
    let backup = call(
        &state,
        &owner,
        NOW,
        "maintenance.backup",
        json!({ "passphrase": OPENS_THE_ARCHIVE }),
    )
    .expect("maintenance.backup");
    let file = Path::new(backup["path"].as_str().unwrap())
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    Backed {
        vault,
        state,
        owner,
        file,
        entry,
    }
}

impl Backed {
    fn check(&self, params: Value) -> Result<Value, OpError> {
        call(
            &self.state,
            &self.owner,
            NOW,
            "maintenance.backup_check",
            params,
        )
    }

    fn good_pass(&self) -> Value {
        self.check(json!({ "passphrase": OPENS_THE_ARCHIVE }))
            .expect("backup_check")
    }

    /// Write a second, newer backup made of `edit`ed entries, encrypted to the same passphrase.
    fn plant(&self, edit: impl FnOnce(&mut Vec<BundleEntry>)) -> String {
        let dir = self.vault.paths().backups_dir();
        let pass = SecretBox::new(Box::new(OPENS_THE_ARCHIVE.to_string()));
        let plain =
            decrypt_with_passphrase(&pass, &std::fs::read(dir.join(&self.file)).unwrap()).unwrap();
        let mut entries = unpack(&plain).unwrap();
        edit(&mut entries);
        let name = format!("credmgr-backup-{}.enc", NOW + 60);
        std::fs::write(
            dir.join(&name),
            encrypt_with_passphrase(&pass, &pack(&entries)),
        )
        .unwrap();
        name
    }
}

/// Make the archive's own list name the files that are in it now.
fn list_files_again(entries: &mut [BundleEntry]) {
    let files: Vec<String> = entries
        .iter()
        .map(|e| e.relative_path.clone())
        .filter(|p| p.contains("merge.env"))
        .collect();
    let list = entries
        .iter_mut()
        .find(|e| e.relative_path == MANIFEST_PATH)
        .expect("the archive's list");
    let mut doc: Value = serde_json::from_slice(&list.contents).unwrap();
    let mut listed: Vec<String> = serde_json::from_value(doc["files"].take()).unwrap();
    listed.retain(|p| !p.contains("merge.env"));
    listed.extend(files);
    doc["files"] = json!(listed);
    list.contents = serde_json::to_vec(&doc).unwrap();
}

/// Every file and folder under `root`, with its size and when it was last written.
fn listing(root: &Path) -> Vec<(String, u64, std::time::SystemTime)> {
    fn walk(dir: &Path, out: &mut Vec<(String, u64, std::time::SystemTime)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let m = e.metadata().unwrap();
            out.push((
                e.path().to_string_lossy().into_owned(),
                m.len(),
                m.modified().unwrap(),
            ));
            if m.is_dir() {
                walk(&e.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out.sort();
    out
}

fn problems(answer: &Value) -> String {
    answer["problems"].to_string()
}

#[test]
fn a_good_backup_is_restorable_and_nothing_is_written() {
    let b = backed();
    let before = (listing(&b.vault.vault_dir), listing(&b.vault.state_dir));
    let r = b.good_pass();
    assert_eq!(r["file"], b.file);
    assert_eq!(r["createdAt"], NOW);
    assert_eq!(r["restorable"], true, "{r}");
    assert_eq!(r["problems"], json!([]));
    assert_eq!(r["warnings"], json!([]));
    assert_eq!(r["complete"], true);
    assert_eq!(r["projects"], 1);
    assert_eq!(r["entries"], 2);
    assert_eq!(r["needsVaultPassphrase"], true);
    let named = b
        .check(json!({ "passphrase": OPENS_THE_ARCHIVE, "file": b.file }))
        .unwrap();
    assert_eq!(named, r, "the newest and the named one are the same file");
    let after = (listing(&b.vault.vault_dir), listing(&b.vault.state_dir));
    assert_eq!(before, after, "a check writes nothing");
}

#[test]
fn a_backup_with_a_sealed_project_is_restorable() {
    let b = backed();
    call(
        &b.state,
        &b.owner,
        NOW,
        "node.seal",
        json!({ "node": "acme" }),
    )
    .expect("node.seal");
    call(
        &b.state,
        &b.owner,
        NOW + 5,
        "maintenance.backup",
        json!({ "passphrase": OPENS_THE_ARCHIVE }),
    )
    .expect("maintenance.backup");
    let r = b.good_pass();
    assert_eq!(r["createdAt"], NOW + 5);
    assert_eq!(r["restorable"], true, "{r}");
    assert_eq!(r["projects"], 0, "a sealed project is not a live one");
}

#[test]
fn a_wrong_passphrase_and_a_truncated_file_are_the_rebuilds_own_error() {
    let b = backed();
    let wrong = b
        .check(json!({ "passphrase": "not the passphrase" }))
        .unwrap_err();
    let OpError::Malformed(text) = &wrong else {
        panic!("{wrong:?}");
    };
    assert!(text.contains("wrong passphrase"), "{text}");
    let path = b.vault.paths().backups_dir().join(&b.file);
    let bytes = std::fs::read(&path).unwrap();
    for keep in [bytes.len() / 2, 10, 0] {
        std::fs::write(&path, &bytes[..keep]).unwrap();
        let cut = b
            .check(json!({ "passphrase": OPENS_THE_ARCHIVE }))
            .unwrap_err();
        assert!(
            matches!(&cut, OpError::Malformed(t) if t == text),
            "{cut:?}"
        );
    }
}

#[test]
fn a_name_that_is_not_a_bare_backup_name_is_malformed() {
    let b = backed();
    for name in [
        "../credmgr-backup-1.enc",
        "/tmp/credmgr-backup-1.enc",
        "credmgr-backup-../1.enc",
        "credmgr-backup-+1.enc",
        "credmgr-backup--1.enc",
        "credmgr-backup-.enc",
        "credmgr-backup-1.enc/..",
        "registry.json",
        "",
        "credmgr-backup-1.enc", // well formed, and there is none
    ] {
        let e = b
            .check(json!({ "passphrase": OPENS_THE_ARCHIVE, "file": name }))
            .unwrap_err();
        assert!(matches!(e, OpError::Malformed(_)), "{name}: {e:?}");
    }
    let e = b
        .check(json!({ "passphrase": OPENS_THE_ARCHIVE, "file": 7 }))
        .unwrap_err();
    assert!(matches!(e, OpError::Malformed(_)), "{e:?}");
}

#[cfg(unix)]
#[test]
fn a_link_in_the_backup_folder_is_not_followed() {
    let b = backed();
    let dir = b.vault.paths().backups_dir();
    let elsewhere = b.vault.state_dir.join("elsewhere.enc");
    std::fs::rename(dir.join(&b.file), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join(&b.file)).unwrap();
    for params in [
        json!({ "passphrase": OPENS_THE_ARCHIVE, "file": b.file }),
        json!({ "passphrase": OPENS_THE_ARCHIVE }),
    ] {
        let e = b.check(params).unwrap_err();
        assert!(matches!(e, OpError::Malformed(_)), "{e:?}");
    }
}

#[test]
fn a_flipped_byte_in_an_entry_or_a_note_is_named_by_its_id_only() {
    let b = backed();
    let entry_path = format!("nodes/acme/entries/{}.env", b.entry);
    for path in [entry_path.as_str(), "nodes/acme/notes.env"] {
        b.plant(|entries| {
            let e = entries
                .iter_mut()
                .find(|e| e.relative_path == path)
                .unwrap();
            let mid = e.contents.len() / 2;
            e.contents[mid] ^= 1;
        });
        let r = b.good_pass();
        assert_eq!(r["restorable"], false);
        assert_eq!(r["complete"], true, "no file is missing");
        assert_eq!(r["problems"], json!([format!("{path} is damaged")]));
        assert!(!r.to_string().contains("DEPLOY"), "ids, never names: {r}");
    }
}

/// ADR-193: a project's descriptions. Without them a restored vault still opens and every credential is there.
#[test]
fn a_damaged_memory_file_is_a_warning_and_the_kept_one_is_as_good() {
    const MEMORY: &str = "nodes/acme/merge.env";
    let b = backed();
    call(
        &b.state,
        &b.owner,
        NOW,
        "entry.about_set",
        json!({ "node": "acme", "entry": b.entry, "generation": generation(&b.state, &b.owner, "acme"), "note": "fixture words" }),
    )
    .expect("entry.about_set");
    call(
        &b.state,
        &b.owner,
        NOW + 5,
        "maintenance.backup",
        json!({ "passphrase": OPENS_THE_ARCHIVE }),
    )
    .expect("maintenance.backup");
    let whole = Backed {
        file: format!("credmgr-backup-{}.enc", NOW + 5),
        ..b
    };
    assert_eq!(whole.good_pass()["warnings"], json!([]));
    let find = |entries: &mut Vec<BundleEntry>| {
        entries
            .iter()
            .position(|e| e.relative_path == MEMORY)
            .expect("the backup holds the memory")
    };

    whole.plant(|entries| {
        let i = find(entries);
        entries[i].contents[0] ^= 1;
    });
    let r = whole.good_pass();
    assert_eq!(r["restorable"], true, "{r}");
    assert_eq!(r["problems"], json!([]));
    assert_eq!(r["warnings"].as_array().unwrap().len(), 1, "{r}");
    assert!(
        r["warnings"][0]
            .as_str()
            .unwrap()
            .starts_with("nodes/acme/merge.env is damaged"),
        "{r}"
    );

    // Between a write and its settle the committed text is in `merge.env.prev`, beside a newer file or alone.
    for newer_beside_it in [true, false] {
        whole.plant(|entries| {
            let i = find(entries);
            let mut kept = entries[i].clone();
            kept.relative_path = format!("{MEMORY}.prev");
            if newer_beside_it {
                entries[i].contents = b"a write that did not commit".to_vec();
                entries.push(kept);
            } else {
                entries[i] = kept;
            }
            list_files_again(entries);
        });
        let r = whole.good_pass();
        assert_eq!(r["restorable"], true, "{r}");
        assert_eq!(r["warnings"], json!([]), "{r}");
    }
}

#[test]
fn a_missing_file_a_foreign_manifest_and_another_registry_are_problems() {
    let b = backed();
    // The archive's own manifest still lists the file: the restore's validation refuses it.
    b.plant(|entries| entries.retain(|e| e.relative_path != "nodes/acme/notes.env"));
    let r = b.good_pass();
    assert_eq!(r["restorable"], false);
    assert_eq!(r["complete"], false);
    assert!(problems(&r).contains("manifest"), "{r}");

    // A whole archive whose project manifest is another project's.
    b.plant(|entries| {
        let other = entries
            .iter()
            .find(|e| e.relative_path == "nodes/global/manifest.json")
            .unwrap()
            .contents
            .clone();
        entries
            .iter_mut()
            .find(|e| e.relative_path == "nodes/acme/manifest.json")
            .unwrap()
            .contents = other;
    });
    let r = b.good_pass();
    assert_eq!(r["restorable"], false);
    assert!(
        problems(&r).contains("nodes/acme/manifest.json is not the one registry.json names"),
        "{r}"
    );

    // The restore ticket was signed for the exact registry bytes; one more space makes it another file.
    b.plant(|entries| {
        entries
            .iter_mut()
            .find(|e| e.relative_path == "registry.json")
            .unwrap()
            .contents
            .push(b' ');
    });
    let r = b.good_pass();
    assert_eq!(r["restorable"], false);
    assert!(problems(&r).contains("restore ticket"), "{r}");
}

#[test]
fn it_is_the_owners_login_only_one_at_a_time_and_needs_a_backup() {
    let b = backed();
    let agent = BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![Capability::List, Capability::Admin],
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: None,
    };
    let params = json!({ "passphrase": OPENS_THE_ARCHIVE });
    let e = call(
        &b.state,
        &agent,
        NOW,
        "maintenance.backup_check",
        params.clone(),
    )
    .unwrap_err();
    assert!(matches!(e, OpError::CapabilityNotHeld { .. }), "{e:?}");

    let held = b.state.stable.hold_backup_check_for_test();
    let e = b.check(params.clone()).unwrap_err();
    assert!(
        matches!(
            e,
            OpError::RateLimited {
                retry_after_seconds: 5
            }
        ),
        "{e:?}"
    );
    drop(held);
    b.check(params.clone()).expect("free again");

    std::fs::remove_file(b.vault.paths().backups_dir().join(&b.file)).unwrap();
    let e = b.check(params).unwrap_err();
    assert!(
        matches!(&e, OpError::Malformed(t) if t.contains("no backup")),
        "{e:?}"
    );
}

#[test]
fn the_doctor_says_how_many_backups_there_are_and_when_the_newest_was_made() {
    let b = backed();
    let doctor = |expected: Value| {
        let r = call(
            &b.state,
            &b.owner,
            NOW,
            "maintenance.doctor",
            json!({ "apply": false }),
        )
        .expect("maintenance.doctor");
        assert_eq!(r["backup"], expected, "{r}");
    };
    doctor(json!({ "newestAt": NOW, "count": 1 }));
    b.plant(|_| {});
    doctor(json!({ "newestAt": NOW + 60, "count": 2 }));
    for file in std::fs::read_dir(b.vault.paths().backups_dir()).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    doctor(json!({ "newestAt": null, "count": 0 }));
}
