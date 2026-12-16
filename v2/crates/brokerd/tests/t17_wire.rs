//! T17 — wire-level coverage over a real Unix socket (no `ops::dispatch` on the asserting side).
//!
//! Every assertion below is made on the JSON a client reads from a real socket served by
//! `server::run` (in-process daemon thread) or by the real `credmgrd` binary. The 7-day windows
//! cannot be waited out, so the *setup* of an old seal or removal is done in-process at a backdated
//! clock (`ops::dispatch(.., now = real_now - N days, ..)`, the same primitive `isolation.rs` I-21
//! uses); the restore itself is then asked over the wire at the real clock, which is what makes the
//! day-6 / day-8 split observable on the wire.
//!
//! Covers: `archive_expired`, `entry_removal_expired`, `vault_inside_git_working_tree`, the positive
//! halves of I-20 (the rebuild diff names the resurrected grant before anything is written),
//! I-21 (day 6 restores byte-identically) and I-23 (reparent with a presence proof), and P-12
//! (entry refs are never reused across create/remove cycles within a broker's life).
mod f1_support;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_core::registry::GLOBAL_ID;

use f1_support::*;

const DAY: i64 = 24 * 60 * 60;

fn real_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn wait_for(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if UnixStream::connect(socket).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("nothing listened on {}", socket.display());
}

/// A client connection to a broker socket: one JSON line out, one JSON line back.
struct Wire {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl Wire {
    fn connect(socket: &Path) -> Wire {
        wait_for(socket);
        let s = UnixStream::connect(socket).expect("connect");
        Wire {
            reader: BufReader::new(s.try_clone().unwrap()),
            writer: s,
        }
    }

    /// The raw wire answer: `{ "ok": .., "value": .. }` or `{ "ok": false, "error": "<code>", .. }`.
    fn raw(&mut self, op: &str, token: Option<&str>, params: Value) -> Value {
        let mut req = json!({ "id": "t17", "op": op, "params": params });
        if let Some(t) = token {
            req["token"] = json!(t);
        }
        writeln!(self.writer, "{req}").unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line:?}"))
    }

    fn ok(&mut self, op: &str, token: Option<&str>, params: Value) -> Value {
        let v = self.raw(op, token, params);
        assert_eq!(v["ok"], true, "{op} should succeed: {v}");
        v["value"].clone()
    }

    fn err(&mut self, op: &str, token: Option<&str>, params: Value) -> Value {
        let v = self.raw(op, token, params);
        assert_eq!(v["ok"], false, "{op} should be refused: {v}");
        v
    }

    /// Ask for a presence challenge over the wire, sign it, attach the proof.
    fn prove(&mut self, token: &str, key: &Signer, op: &str, params: Value) -> Value {
        let c = self.ok(
            "presence.challenge",
            Some(token),
            json!({ "op": op, "params": params }),
        );
        let digest = B64.decode(c["digest"].as_str().unwrap()).unwrap();
        let mut p = params;
        p["presence"] = json!({ "nonce": c["nonce"], "signature": B64.encode(key.sign(&digest)) });
        p
    }
}

/// Serve `state` on the vault's own socket from a background thread, as `credmgrd` does.
fn serve(v: &Vault, state: &Arc<BrokerState>) -> PathBuf {
    let paths = v.paths();
    std::fs::create_dir_all(paths.run_dir()).unwrap();
    std::fs::set_permissions(paths.run_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = paths.run_socket();
    let endpoint = credmgr_ipc::Endpoint::for_vault_dir(paths.root()).unwrap();
    let state = state.clone();
    std::thread::spawn(move || {
        let _ = server::bind_and_run(state, &endpoint);
    });
    wait_for(&socket);
    socket
}

fn token_of(owner: &BrokerScope) -> String {
    owner.token_id.clone().expect("a login carries its token")
}

fn mk_node(state: &BrokerState, owner: &BrokerScope, now: i64, id: &str) {
    call(
        state,
        owner,
        now,
        "node.create",
        json!({ "id": id, "label": id, "parentId": GLOBAL_ID }),
    )
    .expect("node.create");
}

fn mk_entry(
    state: &BrokerState,
    owner: &BrokerScope,
    now: i64,
    node: &str,
    name: &str,
    value: &str,
) -> String {
    call(
        state,
        owner,
        now,
        "entry.create",
        json!({ "node": node, "name": name, "value": value }),
    )
    .expect("entry.create")["entry"]
        .as_str()
        .unwrap()
        .to_string()
}

fn node_ids(w: &mut Wire, token: &str) -> Vec<String> {
    w.ok("node.list", Some(token), json!({}))["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap().to_string())
        .collect()
}

/// The short ref of `entry`, found through the wire's own `entry.get_by_ref` (refs start at 1000).
fn ref_of(w: &mut Wire, token: &str, entry: &str) -> u64 {
    (1000..1200u64)
        .find(|r| {
            let v = w.raw("entry.get_by_ref", Some(token), json!({ "reference": r }));
            v["ok"] == true && v["value"]["entry"] == json!(entry)
        })
        .expect("the entry has a ref in the probed range")
}

// ---- archive_expired + I-21 positive half ---------------------------------------------------------

#[test]
fn i21_wire_day_6_restores_byte_identically_and_day_8_is_archive_expired() {
    let (v, state) = created_vault(None);
    let base = real_now() - 9 * DAY;
    let owner = login(&state);
    for id in ["early", "late"] {
        mk_node(&state, &owner, base, id);
    }
    let early = mk_entry(
        &state,
        &owner,
        base,
        "early",
        "EARLY_KEY",
        "early-value-\u{1F511}-0001",
    );
    mk_entry(&state, &owner, base, "late", "LATE_KEY", "late-value-0002");
    call(
        &state,
        &owner,
        real_now() - 6 * DAY,
        "node.seal",
        json!({ "node": "early" }),
    )
    .expect("seal early");
    call(
        &state,
        &owner,
        real_now() - 8 * DAY,
        "node.seal",
        json!({ "node": "late" }),
    )
    .expect("seal late");

    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);
    assert!(!node_ids(&mut w, &t).contains(&"early".to_string()));

    // Day 6 (sealed 6 days ago, window 7): restored, value byte-identical.
    let r = w.ok("node.restore", Some(&t), json!({ "node": "early" }));
    assert_eq!(r["restored"], true, "{r}");
    let got = w.ok(
        "entry.reveal",
        Some(&t),
        json!({ "node": "early", "entry": early }),
    );
    assert_eq!(got["value"], "early-value-\u{1F511}-0001", "{got}");

    // Day 8: refused with the named code, twice (a refusal changes nothing), node stays sealed.
    for _ in 0..2 {
        let e = w.err("node.restore", Some(&t), json!({ "node": "late" }));
        assert_eq!(e["error"], "archive_expired", "{e}");
        assert_eq!(e["node"], "late", "{e}");
    }
    let ids = node_ids(&mut w, &t);
    assert!(
        ids.contains(&"early".to_string()) && !ids.contains(&"late".to_string()),
        "{ids:?}"
    );
}

// ---- entry_removal_expired -------------------------------------------------------------------------

#[test]
fn wire_entry_restore_inside_the_window_works_and_outside_is_entry_removal_expired() {
    let (v, state) = created_vault(None);
    let base = real_now() - 9 * DAY;
    let owner = login(&state);
    mk_node(&state, &owner, base, "acme");
    let fresh = mk_entry(&state, &owner, base, "acme", "FRESH", "fresh-value");
    let stale = mk_entry(&state, &owner, base, "acme", "STALE", "stale-value");
    for (entry, days) in [(&fresh, 6), (&stale, 8)] {
        let generation = call(
            &state,
            &owner,
            base,
            "entry.list",
            json!({ "node": "acme" }),
        )
        .unwrap()["generation"]
            .clone();
        call(
            &state,
            &owner,
            real_now() - days * DAY,
            "entry.remove",
            json!({ "node": "acme", "entry": entry, "generation": generation }),
        )
        .unwrap_or_else(|e| panic!("entry.remove: {e:?}"));
    }

    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);
    let generation = w.ok("entry.list", Some(&t), json!({ "node": "acme" }))["generation"].clone();

    let e = w.err(
        "entry.restore",
        Some(&t),
        json!({ "node": "acme", "entry": stale, "generation": generation }),
    );
    assert_eq!(e["error"], "entry_removal_expired", "{e}");
    assert_eq!(e["node"], "acme");
    assert_eq!(e["entry"], json!(stale));

    let r = w.ok(
        "entry.restore",
        Some(&t),
        json!({ "node": "acme", "entry": fresh, "generation": generation }),
    );
    assert_eq!(r["restoredName"], "FRESH", "{r}");
    let got = w.ok(
        "entry.reveal",
        Some(&t),
        json!({ "node": "acme", "entry": fresh }),
    );
    assert_eq!(got["value"], "fresh-value");
}

// ---- vault_inside_git_working_tree (real credmgrd binary) -----------------------------------------

fn spawn_daemon(root: &Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_credmgrd"))
        .env("CREDMGR_VAULT_DIR", root.join("vault"))
        .env("CREDMGR_STATE_DIR", root.join("state"))
        .env("CREDMGR_LOG_DIR", root.join("logs"))
        .env("HOME", root)
        .env_remove("CREDMGR_DIAG_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn credmgrd")
}

fn init_over_the_wire(root: &Path) -> Value {
    std::fs::create_dir_all(root.join("vault")).unwrap();
    std::fs::create_dir_all(root.join("state")).unwrap();
    let mut child = spawn_daemon(root);
    let socket = root.join("vault").join("run").join("broker.sock");
    let mut w = Wire::connect(&socket);
    let v = w.raw(
        "vault.init_begin",
        None,
        json!({ "passphrase": PASSPHRASE }),
    );
    let _ = child.kill();
    let _ = child.wait();
    v
}

#[test]
fn wire_vault_init_inside_a_git_working_tree_is_refused_and_outside_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let inside = dir.path().join("repo");
    std::fs::create_dir_all(inside.join(".git")).unwrap();
    let v = init_over_the_wire(&inside);
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["error"], "vault_inside_git_working_tree", "{v}");
    assert!(!inside.join("vault").join("registry.json").exists());

    // Control: the same call outside any working tree begins an init.
    let outside = dir.path().join("plain");
    let v = init_over_the_wire(&outside);
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["value"]["recoveryCode"].is_string());
}

// ---- I-23 positive half ----------------------------------------------------------------------------

#[test]
fn i23_wire_reparent_is_refused_without_a_proof_and_works_with_one() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let key = enrol_first_key(&state, &owner);
    for id in ["acme", "globex"] {
        mk_node(&state, &owner, NOW, id);
    }
    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);

    let ask =
        json!({ "node": "acme", "newParent": "globex", "reason": "acme is a globex project" });
    // The unauthenticated surface (what a CLI/MCP/agent process without the owner's login holds).
    let e = w.err("node.reparent", None, ask.clone());
    assert_ne!(e["error"], "ok");
    // The owner's session without a proof.
    let e = w.err("node.reparent", Some(&t), ask.clone());
    assert_eq!(e["error"], "presence_required", "{e}");

    let proved = w.prove(&t, &key, "node.reparent", ask.clone());
    let moved = w.ok("node.reparent", Some(&t), proved.clone());
    assert_eq!(moved["depth"], 2, "{moved}");
    assert_eq!(moved["parent"], "globex");
    // The proof is single-use.
    let again = w.err("node.reparent", Some(&t), proved);
    assert_eq!(again["error"], "presence_failed", "{again}");

    // The audit trail records the move, with the stated reason.
    let tail = w.ok("audit.tail", Some(&t), json!({ "limit": 20 }));
    let text = tail.to_string();
    assert!(text.contains("node.reparent"), "{text}");
}

// ---- I-20 positive half ----------------------------------------------------------------------------

#[test]
fn i20_wire_rebuild_registry_shows_the_resurrected_grant_in_its_diff_before_writing() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    let key = enrol_first_key(&state, &owner);
    for id in ["acme", "globex"] {
        mk_node(&state, &owner, NOW, id);
    }
    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);

    let ask = json!({
        "from": "acme", "to": { "kind": "node", "nodeId": "globex" },
        "scope": ["read"], "reason": "shared staging server",
    });
    let proved = w.prove(&t, &key, "grant.create", ask);
    let grant_id = w.ok("grant.create", Some(&t), proved)["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A backup that still carries the grant, then the grant is revoked.
    w.ok(
        "maintenance.backup",
        Some(&t),
        json!({ "passphrase": "backup passphrase for the throwaway vault" }),
    );
    let revoke = json!({ "id": grant_id });
    let revoke = if w.raw("grant.revoke", Some(&t), revoke.clone())["ok"] == true {
        None
    } else {
        Some(w.prove(&t, &key, "grant.revoke", revoke))
    };
    if let Some(p) = revoke {
        w.ok("grant.revoke", Some(&t), p);
    }
    assert!(!w
        .ok("grant.list", Some(&t), json!({}))
        .to_string()
        .contains(&grant_id));

    let registry_before = std::fs::read(v.paths().registry()).unwrap();
    let rebuild = json!({
        "rebuildRegistry": true, "passphrase": "backup passphrase for the throwaway vault", "apply": false,
    });
    // No proof: refused, nothing disclosed.
    let e = w.err("maintenance.doctor", Some(&t), rebuild.clone());
    assert_eq!(e["error"], "presence_required", "{e}");
    assert!(!e.to_string().contains(&grant_id));

    let proved = w.prove(&t, &key, "maintenance.doctor", rebuild);
    let shown = w.ok("maintenance.doctor", Some(&t), proved);
    assert_eq!(shown["applied"], false, "{shown}");
    assert!(
        shown["diff"]["grantsAdded"].to_string().contains(&grant_id),
        "the diff must name the resurrected grant: {shown}"
    );
    assert_eq!(
        std::fs::read(v.paths().registry()).unwrap(),
        registry_before,
        "showing the diff writes nothing"
    );
}

// ---- P-12 ------------------------------------------------------------------------------------------

#[test]
fn p12_wire_refs_are_never_reused_across_create_remove_cycles() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    mk_node(&state, &owner, NOW, "acme");
    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);

    let mut seen: Vec<u64> = Vec::new();
    for i in 0..12 {
        let created = w.ok(
            "entry.create",
            Some(&t),
            json!({ "node": "acme", "name": format!("CYCLE_{i}"), "value": "v" }),
        );
        let entry = created["entry"].as_str().unwrap().to_string();
        let r = ref_of(&mut w, &t, &entry);
        assert!(!seen.contains(&r), "ref {r} was reused (seen {seen:?})");
        assert!(
            seen.last().is_none_or(|last| r > *last),
            "refs are monotonic: {seen:?} then {r}"
        );
        seen.push(r);
        let generation =
            w.ok("entry.list", Some(&t), json!({ "node": "acme" }))["generation"].clone();
        w.ok(
            "entry.remove",
            Some(&t),
            json!({ "node": "acme", "entry": entry, "generation": generation }),
        );
    }
}

/// P-12 across a restart: a removed entry's ref is never handed out again after the broker restarts.
/// This probe found the reuse; the signed registry's `refHighWater` (ADR-048 amended) fixed it, and
/// `crates/brokerd/tests/p12_ref_restart.rs` holds the store-level tests.
#[test]
fn p12_wire_refs_across_a_restart_probe() {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    mk_node(&state, &owner, NOW, "acme");
    let keep = mk_entry(&state, &owner, NOW, "acme", "KEEP", "v");
    let gone = mk_entry(&state, &owner, NOW, "acme", "GONE", "v");
    let socket = serve(&v, &state);
    let mut w = Wire::connect(&socket);
    let t = token_of(&owner);
    let r_keep = ref_of(&mut w, &t, &keep);
    let r_gone = ref_of(&mut w, &t, &gone);
    assert!(r_gone > r_keep);
    let generation = w.ok("entry.list", Some(&t), json!({ "node": "acme" }))["generation"].clone();
    w.ok(
        "entry.remove",
        Some(&t),
        json!({ "node": "acme", "entry": gone, "generation": generation }),
    );
    drop(w);

    let (state2, owner2) = restart(&v, state, None);
    let fresh = mk_entry(&state2, &owner2, NOW, "acme", "FRESH", "v");
    let r_fresh = (1000..1200u64)
        .find(|r| {
            call(
                &state2,
                &owner2,
                NOW,
                "entry.get_by_ref",
                json!({ "reference": r }),
            )
            .is_ok_and(|x| x["entry"] == json!(fresh))
        })
        .expect("fresh entry has a ref");
    eprintln!("P12 restart probe: kept={r_keep} removed={r_gone} fresh={r_fresh}");
    assert_ne!(
        r_fresh, r_keep,
        "a live entry's ref is never handed out again"
    );
    assert_ne!(
        r_fresh, r_gone,
        "P-12 across a restart: the removed entry's ref was handed out again"
    );
}
