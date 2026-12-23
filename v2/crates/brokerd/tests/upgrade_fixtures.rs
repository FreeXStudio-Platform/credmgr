//! T12 (design 31 §10.1, §10.2): vaults written by the real older builds open in this one.
//!
//! `v2/fixtures/vaults/<release>/` holds a vault and its state folder made by that release's own
//! `credmgrd` (`scripts/make-vault-fixture.py`, which records the commit and toolchain in each
//! `fixture.json`). Each test copies one fixture to a throwaway folder (the committed bytes are
//! never written) and drives this build's real broker over it: the passphrase unlock, every live
//! entry and field read back byte for byte, the note, the tags and aliases, the removed entry
//! brought back, the sealed node's record, the audit chain of every month verified, and the vault
//! served over the real socket. The clock is the fixture's own creation time plus one day, so a
//! seal's and a removal's windows are still open.
//!
//! The last tests freeze what this build does with a vault from a NEWER format before X17
//! changes the format: it refuses, writes nothing, and never says "wrong passphrase".

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use secrecy::{ExposeSecret, SecretBox};
use serde_json::{json, Value};

use credmgr_brokerd::protocol::{OpError, Request};
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_keystore::software::SoftwareKeystore;
use credmgr_store::paths::VaultPaths;

const DAY: i64 = 86_400;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vaults")
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for item in std::fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let target = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_tree(&item.path(), &target);
        } else {
            std::fs::copy(item.path(), &target).unwrap();
        }
    }
}

/// Every regular file under `root`, relative path to bytes.
fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for item in std::fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            let path = item.path();
            let kind = item.file_type().unwrap();
            if kind.is_dir() {
                walk(root, &path, out);
            } else if kind.is_file() {
                out.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// One fixture, copied to a throwaway folder, with a broker over the copy.
struct Opened {
    meta: Value,
    now: i64,
    state: Arc<BrokerState>,
    dir: tempfile::TempDir,
}

impl Opened {
    fn new(release: &str) -> Opened {
        let src = fixtures_dir().join(release);
        let meta: Value =
            serde_json::from_slice(&std::fs::read(src.join("fixture.json")).unwrap()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        copy_tree(&src.join("vault"), &dir.path().join("vault"));
        copy_tree(&src.join("state"), &dir.path().join("state"));
        let now = meta["createdAt"].as_i64().unwrap() + DAY;
        let state = broker_over(dir.path());
        Opened {
            meta,
            now,
            state,
            dir,
        }
    }

    fn passphrase(&self) -> &str {
        self.meta["passphrase"].as_str().unwrap()
    }

    fn vault_dir(&self) -> PathBuf {
        self.dir.path().join("vault")
    }

    fn send(&self, token: Option<&str>, op: &str, params: Value) -> Result<Value, OpError> {
        let request = Request {
            id: "r".to_string(),
            op: op.to_string(),
            token: token.map(str::to_string),
            params,
        };
        server::handle_request_at(
            &self.state,
            &common::peer(None),
            &request,
            self.now,
            Instant::now(),
        )
        .0
    }

    fn unlock(&self) -> String {
        let answer = self
            .send(
                None,
                "vault.unlock",
                json!({ "passphrase": self.passphrase() }),
            )
            .unwrap_or_else(|e| panic!("unlocking the {} fixture: {e:?}", self.release()));
        answer["token"].as_str().unwrap().to_string()
    }

    fn release(&self) -> &str {
        self.meta["release"].as_str().unwrap()
    }

    fn generation(&self, owner: &str, node: &str) -> u64 {
        self.send(Some(owner), "entry.list", json!({ "node": node }))
            .unwrap()["generation"]
            .as_u64()
            .unwrap()
    }

    /// The entry's fields as (label, value) pairs, revealed by the owner.
    fn reveal(&self, owner: &str, node: &str, entry: &str) -> Vec<(String, String)> {
        let answer = self
            .send(
                Some(owner),
                "entry.reveal",
                json!({ "node": node, "entry": entry }),
            )
            .unwrap_or_else(|e| panic!("revealing {node}/{entry}: {e:?}"));
        answer["fields"]
            .as_array()
            .unwrap_or_else(|| panic!("no fields in the reveal of {node}/{entry}: {answer}"))
            .iter()
            .map(|f| {
                (
                    f["label"].as_str().unwrap().to_string(),
                    f["value"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn root_key(&self) -> SecretBox<[u8; 32]> {
        self.state.reauth_root_key("t12 fixture test").unwrap()
    }
}

fn broker_over(dir: &Path) -> Arc<BrokerState> {
    // The fixtures were made by real shipped builds, so they open only with the shipped
    // Argon2id parameters (keystore `kdf` guard 3); this test binary's own test-strength
    // swap would otherwise refuse every one of them as a wrong passphrase.
    credmgr_keystore::use_shipped_parameters_in_this_process();
    let state_dir = dir.join("state");
    let keystore = SoftwareKeystore::new(
        SecretBox::new(Box::default()),
        state_dir.join("placeholder-keystore"),
    );
    let state = Arc::new(BrokerState::new(
        Box::new(keystore),
        VaultPaths::new(dir.join("vault")),
    ));
    state.set_state_dir_for_test(state_dir);
    state
}

fn expected_fields(entry: &Value) -> Vec<(String, String)> {
    entry["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["label"].as_str().unwrap().to_string(),
                f["value"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn verify_every_audit_month(f: &Opened) {
    let rk = f.root_key();
    let months = credmgr_store::audit::year_months(&f.state.paths).unwrap();
    assert!(!months.is_empty(), "{}: no audit month", f.release());
    for month in months {
        credmgr_store::audit::verify(&f.state.paths, rk.expose_secret(), &month)
            .unwrap_or_else(|e| panic!("{}: the audit chain of {month}: {e}", f.release()));
    }
}

fn opens_and_reads_back(release: &str) {
    let f = Opened::new(release);
    let owner = f.unlock();

    // The chain the older build wrote, plus this build's unlock record, verifies.
    verify_every_audit_month(&f);
    let verified = f
        .send(Some(&owner), "maintenance.verify", json!({}))
        .unwrap();
    assert_eq!(verified["ok"], json!(true), "{release}: {verified}");

    // Every live entry, every field, byte for byte.
    let entries = f.meta["entries"].as_array().unwrap();
    assert!(
        entries.len() >= 4,
        "{release}: the fixture lists its entries"
    );
    for entry in entries {
        let node = entry["node"].as_str().unwrap();
        let id = entry["id"].as_str().unwrap();
        assert_eq!(
            f.reveal(&owner, node, id),
            expected_fields(entry),
            "{release}: {node}/{}",
            entry["name"]
        );
        let got = f
            .send(
                Some(&owner),
                "entry.get",
                json!({ "node": node, "entry": id }),
            )
            .unwrap();
        assert_eq!(got["name"], entry["name"], "{release}: {got}");
        for key in ["tags", "aliases"] {
            if let Some(want) = entry.get(key) {
                assert_eq!(&got[key], want, "{release}: {key} of {}", entry["name"]);
            }
        }
        // ADR-193: an older vault has no descriptions, and says so; a 2.12.0 fixture lists what it was given.
        let nothing = json!({ "description": null, "url": null, "note": null, "favourite": false });
        assert_eq!(
            &got["about"],
            entry.get("about").unwrap_or(&nothing),
            "{release}: about of {}",
            entry["name"]
        );
    }
    // The listing holds exactly the live entries of each node.
    for node in ["fxproj", "fxother"] {
        let listed = f
            .send(Some(&owner), "entry.list", json!({ "node": node }))
            .unwrap();
        let mut names: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        let mut want: Vec<&str> = entries
            .iter()
            .filter(|e| e["node"] == node)
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        want.sort_unstable();
        assert_eq!(names, want, "{release}: entries of {node}");
    }

    // The note (a version-1 envelope).
    let note = f
        .send(Some(&owner), "notes.read", json!({ "node": "fxproj" }))
        .unwrap();
    assert_eq!(note["markdown"], f.meta["note"]["markdown"], "{release}");

    // The sealed node: a signed seal record, its entry deposited in orphan, and the archive the
    // older build kept opens again with the entry's value.
    let sealed = &f.meta["sealed"];
    let sealed_node = sealed["node"].as_str().unwrap();
    let registry =
        credmgr_store::registry_file::load(&f.state.paths, f.root_key().expose_secret()).unwrap();
    assert!(
        registry.sealed.contains_key(sealed_node) && !registry.nodes.contains_key(sealed_node),
        "{release}: {sealed_node} is recorded as sealed"
    );
    let orphans = f.send(Some(&owner), "orphan.list", json!({})).unwrap();
    assert!(
        orphans["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == sealed["name"]),
        "{release}: the sealed entry is in orphan: {orphans}"
    );
    f.send(Some(&owner), "node.restore", json!({ "node": sealed_node }))
        .unwrap_or_else(|e| panic!("{release}: restoring {sealed_node}: {e:?}"));
    assert_eq!(
        f.reveal(&owner, sealed_node, sealed["id"].as_str().unwrap()),
        expected_fields(sealed),
        "{release}: the restored entry"
    );

    // The removed entry comes back from the removal archive with its value.
    let removed = &f.meta["removed"];
    let removed_id = removed["id"].as_str().unwrap();
    let record = credmgr_store::audit::tail(&f.state.paths, 10_000)
        .unwrap()
        .into_iter()
        .find(|r| r.action == "entry.remove" && r.entry_id.as_deref() == Some(removed_id))
        .unwrap_or_else(|| panic!("{release}: no entry.remove record"));
    f.send(
        Some(&owner),
        "entry.undo",
        json!({ "node": "fxproj", "id": record.id,
                "generation": f.generation(&owner, "fxproj") }),
    )
    .unwrap_or_else(|e| panic!("{release}: undoing the removal: {e:?}"));
    assert_eq!(
        f.reveal(&owner, "fxproj", removed_id),
        expected_fields(removed),
        "{release}: the removed entry"
    );

    // What this build wrote while reading keeps the chain whole.
    verify_every_audit_month(&f);
}

#[test]
fn a_beta1_vault_opens_and_reads_back() {
    opens_and_reads_back("beta1");
}

#[test]
fn an_rc1_vault_opens_and_reads_back() {
    opens_and_reads_back("rc1");
}

#[test]
fn an_rc2_vault_opens_and_reads_back() {
    opens_and_reads_back("rc2");
}

#[test]
fn an_rc3_vault_opens_and_reads_back() {
    opens_and_reads_back("rc3");
}

/// ADR-193: a vault whose project memory has shape 2, made by the real 2.12.0 (`scripts/make-vault-fixture.py` from that
/// release's own `credmgrd`, with `about` on at least one entry). The fixture is made at the release, so until then
/// there is nothing to open and the test says it did not run.
#[test]
fn a_2_12_0_vault_with_descriptions_opens_and_reads_back() {
    let made = fixtures_dir().join("2.12.0/fixture.json");
    if !made.exists() {
        eprintln!("skipped: fixtures/vaults/2.12.0 is made when 2.12.0 is released");
        return;
    }
    let meta: Value = serde_json::from_slice(&std::fs::read(made).unwrap()).unwrap();
    assert!(
        meta["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["about"]["note"].is_string()),
        "the fixture has an entry with a note, or it proves nothing about shape 2"
    );
    opens_and_reads_back("2.12.0");
}

/// One request line over the real socket, one answer line back.
fn call(socket: &Path, op: &str, token: Option<&str>, params: Value) -> Value {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    let mut request = json!({ "id": "t12", "op": op, "params": params });
    if let Some(token) = token {
        request["token"] = json!(token);
    }
    writeln!(stream, "{request}").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

fn served_over_the_real_socket(release: &str) {
    let f = Opened::new(release);
    let paths = VaultPaths::new(f.vault_dir());
    std::fs::create_dir_all(paths.run_dir()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(paths.run_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let endpoint = credmgr_ipc::Endpoint::for_vault_dir(paths.root()).unwrap();
    let state = f.state.clone();
    std::thread::spawn(move || server::bind_and_run(state, &endpoint));
    let socket = paths.run_socket();
    for _ in 0..500 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let status = call(&socket, "vault.status", None, json!({}));
    assert_eq!(status["ok"], json!(true), "{release}: {status}");
    let unlocked = call(
        &socket,
        "vault.unlock",
        None,
        json!({ "passphrase": f.passphrase() }),
    );
    assert_eq!(unlocked["ok"], json!(true), "{release}: {unlocked}");
    let token = unlocked["value"]["token"].as_str().unwrap().to_string();
    let listed = call(
        &socket,
        "entry.list",
        Some(&token),
        json!({ "node": "fxproj" }),
    );
    assert_eq!(listed["ok"], json!(true), "{release}: {listed}");
    let mut names: Vec<&str> = listed["value"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["FX_MULTI", "FX_ROTATED", "FX_SINGLE"],
        "{release}: over the socket"
    );
}

#[test]
fn a_beta1_vault_is_served_over_the_real_socket() {
    served_over_the_real_socket("beta1");
}

#[test]
fn an_rc1_vault_is_served_over_the_real_socket() {
    served_over_the_real_socket("rc1");
}

#[test]
fn an_rc2_vault_is_served_over_the_real_socket() {
    served_over_the_real_socket("rc2");
}

#[test]
fn an_rc3_vault_is_served_over_the_real_socket() {
    served_over_the_real_socket("rc3");
}

/// The rc.3 fixture, re-signed by its own root key with the registry's `format` raised to
/// `format`: a vault a newer CredMgr wrote, authentic in every byte this build checks. Nothing
/// else in the document changes. Returns a locked broker over it and the root key.
fn newer_format_vault(format: u32) -> (Opened, SecretBox<[u8; 32]>) {
    let f = Opened::new("rc3");
    f.unlock();
    let rk = f.root_key();
    let paths = f.state.paths.clone();
    let text = String::from_utf8(std::fs::read(paths.registry()).unwrap()).unwrap();
    let from = format!(
        "\"format\": {}",
        credmgr_store::registry_file::REGISTRY_FORMAT
    );
    assert_eq!(text.matches(&from).count(), 1, "one format member");
    let bumped = text.replace(&from, &format!("\"format\": {format}"));
    let tag = credmgr_core::signing::sign(
        rk.expose_secret(),
        credmgr_store::registry_file::REGISTRY_HMAC_LABEL,
        bumped.as_bytes(),
    );
    let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(paths.registry(), bumped).unwrap();
    std::fs::write(paths.registry_sig(), hex).unwrap();
    // A fresh broker over the changed folder: nothing carries across but the disk.
    let Opened {
        meta,
        now,
        state,
        dir,
    } = f;
    drop(state);
    let state = broker_over(dir.path());
    (
        Opened {
            meta,
            now,
            state,
            dir,
        },
        rk,
    )
}

/// Design 31 F5 as far as today's build goes (T12 item 4). A format-2 build, this one or rc.3,
/// meets a registry that verifies but says a newer format: the unlock is refused, it is not
/// reported as a wrong passphrase, the broker keeps answering, and not one byte of the vault or
/// state folder changes. Today's wire answer is `internal` "failed its integrity check"
/// (`ops.rs`), which calls a newer vault damaged; X17 replaces it with
/// `vault_format_unsupported {component, found, supported}` and must update this test.
#[test]
fn a_vault_from_a_newer_format_is_refused_and_nothing_is_written() {
    for format in [credmgr_store::registry_file::REGISTRY_FORMAT + 1, u32::MAX] {
        let (f, _) = newer_format_vault(format);
        let before_vault = tree(&f.vault_dir());
        let before_state = tree(&f.dir.path().join("state"));

        for _ in 0..2 {
            let err = f
                .send(
                    None,
                    "vault.unlock",
                    json!({ "passphrase": f.passphrase() }),
                )
                .expect_err("a newer vault must not open");
            let wire = common::wire(err);
            assert_ne!(wire["error"], json!("wrong_passphrase"), "{wire}");
            assert_eq!(wire["error"], json!("internal"), "today's answer: {wire}");
            let message = wire["message"].as_str().unwrap();
            assert!(
                message.contains("not opened") && message.contains(&format!("{format}")),
                "the refusal names the format it found: {message}"
            );
        }
        // A wrong passphrase is still told apart: the format is checked only after the
        // registry's signature verified under the right root key.
        let wrong = f
            .send(
                None,
                "vault.unlock",
                json!({ "passphrase": "not the fixture passphrase" }),
            )
            .expect_err("a wrong passphrase");
        assert_eq!(common::wire(wrong)["error"], json!("wrong_passphrase"));

        // The broker still answers, and the vault reads as locked.
        let status = f.send(None, "vault.status", json!({})).unwrap();
        assert_eq!(status["locked"], json!(true), "{status}");

        assert!(
            before_vault == tree(&f.vault_dir()),
            "the refused unlock wrote into the vault folder"
        );
        assert!(
            before_state == tree(&f.dir.path().join("state")),
            "the refused unlock wrote into the state folder"
        );
    }
}

/// The same refusal straight from the store: `registry_file::load` stops at the format, after
/// the signature, with the numbers X17's wire error will carry.
#[test]
fn the_store_names_the_newer_format_it_found() {
    let (f, rk) = newer_format_vault(3);
    match credmgr_store::registry_file::load(&f.state.paths, rk.expose_secret()) {
        Err(credmgr_store::error::StoreError::RegistryFormatTooNew { found, supported }) => {
            assert_eq!((found, supported), (3, 2));
        }
        other => panic!("expected RegistryFormatTooNew, got {other:?}"),
    }
}
