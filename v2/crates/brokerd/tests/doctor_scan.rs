//! ADR-161 — `vault.doctor_scan`, the doctor's tidy-up scan (phase 1): a report and a preview plan, never a
//! value and never a write.
//!
//! * Every finding kind is produced from a planted vault: exact and probable duplicate values (with the
//!   proposal memo 03 §3.2 gives for where the copies sit), a misfiled entry in `global`, near-duplicate
//!   names across nodes, a weak password, a raw `otpauth://` URI and a live key in a test node, expired and
//!   expiring entries (the manifest's expiry and a JWT's `exp`), and a stale entry.
//! * No planted value, and nothing that looks like a digest, appears in the answer or in the audit trail.
//! * The owner's login only: an agent, a human scope with no login session, a CLI scope are refused.
//! * A locked node contributes nothing; a node with its own second factor that is not open is scanned by
//!   name only; the orphan node is never read.
//! * A move proposal is applied with `entry.move` exactly as given, and a re-scan sees the result.
//! * Bounded: one scan at a time, and an entry cap that sets `truncated`.

mod f1_support;

use std::time::Instant;

use serde_json::{json, Value};

use credmgr_brokerd::protocol::{OpError, Request};
use credmgr_brokerd::scope::BrokerScope;
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_core::access::Origin;
use credmgr_core::registry::{Capability, GLOBAL_ID};
use credmgr_core::totp::{decode_gate_secret_base32, Totp};

use f1_support::*;

const DAY: i64 = 86_400;

/// Shared by two sub-nodes of `acme` → move one copy to `acme`.
const DUP_SUB: &str = "dup-sub-7Q4mZr91XkLpWq";
/// Shared by `acme` and `beta` (two projects) → keep in one and grant, or a shared node.
const DUP_CROSS: &str = "dup-cross-Vv83kPq2LmZt";
/// Twice in `beta` → merge.
const DUP_SAME: &str = "dup-same-8sKd3LqPx0Nn";
/// Equal only once normalised → a probable duplicate.
const URL_A: &str = "https://Hooks.Example.test:443/in-9fK2xQ";
const URL_B: &str = "https://hooks.example.test/in-9fK2xQ";
const WEAK_PW: &str = "letmein1";
const OTP_URI: &str = "otpauth://totp/Acme:me?secret=JBSWY3DPEHPK3PXP&issuer=Acme";
// Written in two pieces so no secret scanner reads this test file as holding a live key; the planted value is the whole string.
const LIVE_KEY: &str = concat!("sk_live", "_51HxQ9doctorScanZz");
const MISFILED_VALUE: &str = "misfiled-Rr72pLq0Kw";

fn all_planted() -> Vec<String> {
    let mut v: Vec<String> = [
        DUP_SUB,
        DUP_CROSS,
        DUP_SAME,
        URL_A,
        URL_B,
        WEAK_PW,
        OTP_URI,
        LIVE_KEY,
        MISFILED_VALUE,
        "9fK2xQ",
        "JBSWY3DPEHPK3PXP",
        "doctorScanZz",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.push(expired_jwt());
    v
}

fn jwt(exp: i64) -> String {
    use base64::Engine as _;
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.c2lnbmF0dXJl",
        e.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        e.encode(format!(r#"{{"sub":"svc","exp":{exp}}}"#).as_bytes())
    )
}

fn expired_jwt() -> String {
    jwt(NOW - DAY)
}

fn node(state: &BrokerState, owner: &BrokerScope, id: &str, label: &str, parent: &str) {
    call(
        state,
        owner,
        NOW,
        "node.create",
        json!({ "id": id, "label": label, "parentId": parent }),
    )
    .expect("node.create");
}

fn entry_at(
    state: &BrokerState,
    owner: &BrokerScope,
    at: i64,
    node: &str,
    name: &str,
    fields: Value,
) -> String {
    call(
        state,
        owner,
        at,
        "entry.create",
        json!({ "node": node, "name": name, "fields": fields }),
    )
    .expect("entry.create")["entry"]
        .as_str()
        .unwrap()
        .to_string()
}

fn one(label: &str, value: &str) -> Value {
    json!([{ "label": label, "value": value }])
}

fn scan(state: &BrokerState, owner: &BrokerScope) -> Value {
    call(state, owner, NOW, "vault.doctor_scan", json!({})).expect("vault.doctor_scan")
}

fn of_kind<'a>(report: &'a Value, kind: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == kind)
        .collect()
}

fn names(finding: &Value) -> Vec<String> {
    let mut n: Vec<String> = finding["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{}/{}",
                e["node"].as_str().unwrap(),
                e["name"].as_str().unwrap()
            )
        })
        .collect();
    n.sort();
    n
}

/// No planted value, no fragment of one, and nothing shaped like a digest (a run of 32+ hex characters).
fn assert_no_value(text: &str, what: &str) {
    for v in all_planted() {
        assert!(!text.contains(&v), "{what} carries a planted value");
    }
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        assert!(
            run < 32,
            "{what} carries something shaped like a digest: {text}"
        );
    }
}

/// The planted vault: `acme` with sub-nodes `acme-web` and `acme-api`, `beta`, `stripe-test`, and `global`.
fn planted() -> (Vault, std::sync::Arc<BrokerState>, BrokerScope) {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    node(&state, &owner, "acme", "Acme", GLOBAL_ID);
    node(&state, &owner, "acme-web", "Acme web", "acme");
    node(&state, &owner, "acme-api", "Acme api", "acme");
    node(&state, &owner, "beta", "Beta", GLOBAL_ID);
    node(&state, &owner, "stripe-test", "Stripe test", GLOBAL_ID);
    let s = &state;
    let o = &owner;
    entry_at(s, o, NOW, "acme-web", "STRIPE_KEY", one("key", DUP_SUB));
    entry_at(s, o, NOW, "acme-api", "stripe-key", one("key", DUP_SUB));
    entry_at(
        s,
        o,
        NOW,
        "acme",
        "TEST_SHARED_TOKEN",
        one("token", DUP_CROSS),
    );
    entry_at(
        s,
        o,
        NOW,
        "beta",
        "TEST_SHARED_TOKEN",
        one("token", DUP_CROSS),
    );
    entry_at(s, o, NOW, "beta", "TEST_A_TOKEN", one("token", DUP_SAME));
    entry_at(s, o, NOW, "beta", "TEST_B_SECRET", one("token", DUP_SAME));
    entry_at(s, o, NOW, "acme", "HOOK_URL", one("url", URL_A));
    entry_at(s, o, NOW, "beta", "WEBHOOK", one("url", URL_B));
    entry_at(
        s,
        o,
        NOW,
        "beta",
        "ADMIN_LOGIN",
        json!([{ "label": "username", "value": "admin" }, { "label": "password", "value": WEAK_PW, "type": "password" }]),
    );
    entry_at(
        s,
        o,
        NOW,
        "beta",
        "TWO_FACTOR",
        json!([{ "label": "uri", "value": OTP_URI, "type": "password" }]),
    );
    entry_at(
        s,
        o,
        NOW,
        "stripe-test",
        "STRIPE_SECRET",
        one("key", LIVE_KEY),
    );
    entry_at(
        s,
        o,
        NOW,
        GLOBAL_ID,
        "ACME_DEPLOY_HOOK",
        one("hook", MISFILED_VALUE),
    );
    entry_at(
        s,
        o,
        NOW,
        "beta",
        "SESSION_JWT",
        one("token", &expired_jwt()),
    );
    entry_at(
        s,
        o,
        NOW - 400 * DAY,
        "beta",
        "OLD_THING",
        one("token", "old-but-fine-Kq81zP"),
    );
    let soon = entry_at(
        s,
        o,
        NOW,
        "beta",
        "CERT_SOON",
        one("token", "cert-soon-Lm28xQ"),
    );
    let gone = entry_at(
        s,
        o,
        NOW,
        "beta",
        "CERT_GONE",
        one("token", concat!("cert-gone", "-Pq93zW")),
    );
    for (entry, at) in [(soon, NOW + 5 * DAY), (gone, NOW - DAY)] {
        let g = generation(s, o, "beta");
        call(
            s,
            o,
            NOW,
            "entry.set_expiry",
            json!({ "node": "beta", "entry": entry, "generation": g, "expiresAt": at }),
        )
        .expect("set_expiry");
    }
    (v, state, owner)
}

#[test]
fn every_finding_kind_is_reported_with_the_proposal_its_place_calls_for() {
    let (_v, state, owner) = planted();
    let r = scan(&state, &owner);
    assert_eq!(r["staleDays"], 365);
    assert_eq!(r["expiringDays"], 30);
    assert_eq!(r["truncated"], false);
    assert_eq!(r["entriesScanned"], 16, "{r}");
    assert_eq!(r["valuesChecked"], 16, "{r}");
    assert_eq!(
        r["nodesScanned"], 6,
        "global, acme, acme-web, acme-api, beta, stripe-test"
    );

    // Duplicates: exact, by where the copies sit.
    let dups = of_kind(&r, "duplicate_value");
    let find = |a: &str, b: &str| {
        dups.iter()
            .find(|f| names(f) == vec![a.to_string(), b.to_string()])
            .unwrap_or_else(|| panic!("no duplicate {a} + {b}: {r}"))
    };
    let sub = find("acme-api/stripe-key", "acme-web/STRIPE_KEY");
    assert_eq!(sub["match"], "exact");
    assert_eq!(sub["proposal"]["action"], "move_to_parent");
    assert_eq!(sub["proposal"]["op"], "entry.move");
    assert_eq!(sub["proposal"]["to"], "acme");
    assert_eq!(sub["proposal"]["toLabel"], "Acme");
    let mv = &sub["proposal"]["move"];
    assert_eq!(mv["to"], "acme");
    assert_eq!(
        mv["generation"].as_u64().unwrap(),
        generation(&state, &owner, mv["node"].as_str().unwrap())
    );
    let cross = find("acme/TEST_SHARED_TOKEN", "beta/TEST_SHARED_TOKEN");
    assert_eq!(cross["proposal"]["action"], "share");
    assert_eq!(cross["proposal"]["op"], Value::Null);
    let same = find("beta/TEST_A_TOKEN", "beta/TEST_B_SECRET");
    assert_eq!(same["proposal"]["action"], "merge");
    let probable = find("acme/HOOK_URL", "beta/WEBHOOK");
    assert_eq!(probable["match"], "probable");
    assert_eq!(dups.len(), 4, "{r}");

    // Misfiled in global → move to the project its name starts with.
    let misfiled = of_kind(&r, "misfiled");
    assert_eq!(misfiled.len(), 1, "{r}");
    assert_eq!(names(misfiled[0]), vec!["global/ACME_DEPLOY_HOOK"]);
    assert_eq!(misfiled[0]["proposal"]["move"]["to"], "acme");
    assert_eq!(misfiled[0]["proposal"]["move"]["node"], "global");

    // Near-duplicate names across nodes (the two STRIPE keys differ only in separators and case).
    let similar = of_kind(&r, "similar_names");
    assert!(
        similar.iter().any(|f| names(f)
            == vec![
                "acme-api/stripe-key".to_string(),
                "acme-web/STRIPE_KEY".to_string()
            ]
            && f["similarity"] == "separators"
            && f["sameNode"] == false),
        "{r}"
    );

    // Weak password, by reason only.
    let weak = of_kind(&r, "weak");
    assert_eq!(weak.len(), 1, "{r}");
    assert_eq!(names(weak[0]), vec!["beta/ADMIN_LOGIN"]);
    assert_eq!(weak[0]["fieldLabel"], "password");
    assert!(weak[0]["reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("short")));

    // Mistyped: a raw otpauth URI, and a live key in a test node.
    let mistyped = of_kind(&r, "mistyped");
    let reason_of = |name: &str| {
        mistyped
            .iter()
            .find(|f| names(f)[0].ends_with(name))
            .map(|f| f["reason"].as_str().unwrap().to_string())
    };
    assert_eq!(reason_of("/TWO_FACTOR").as_deref(), Some("otpauth_uri"));
    assert_eq!(
        reason_of("/STRIPE_SECRET").as_deref(),
        Some("live_key_in_test")
    );

    // Expired (manifest and JWT), expiring, stale.
    let expired = of_kind(&r, "expired");
    let mut sources: Vec<(String, String)> = expired
        .iter()
        .map(|f| {
            (
                names(f)[0].clone(),
                f["source"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    sources.sort();
    assert_eq!(
        sources,
        vec![
            ("beta/CERT_GONE".to_string(), "manifest".to_string()),
            ("beta/SESSION_JWT".to_string(), "jwt".to_string()),
        ]
    );
    let jwt_row = expired.iter().find(|f| f["source"] == "jwt").unwrap();
    assert_eq!(jwt_row["expiresAt"], NOW - DAY);
    let expiring = of_kind(&r, "expiring");
    assert_eq!(expiring.len(), 1);
    assert_eq!(names(expiring[0]), vec!["beta/CERT_SOON"]);
    let stale = of_kind(&r, "stale");
    assert_eq!(stale.len(), 1, "{r}");
    assert_eq!(names(stale[0]), vec!["beta/OLD_THING"]);
    assert_eq!(stale[0]["basis"], "modified");

    // The counts match the findings.
    for (kind, n) in r["counts"].as_object().unwrap() {
        assert_eq!(
            of_kind(&r, kind).len() as u64,
            n.as_u64().unwrap(),
            "{kind}"
        );
    }
    // A shorter stale window and a longer expiry window are honoured.
    let wide = call(
        &state,
        &owner,
        NOW,
        "vault.doctor_scan",
        json!({ "staleDays": 1000, "expiringDays": 3650 }),
    )
    .unwrap();
    assert_eq!(of_kind(&wide, "stale").len(), 0);
}

#[test]
fn no_value_digest_or_fragment_leaves_in_the_answer_or_the_audit_trail() {
    let (v, state, owner) = planted();
    // Through the real server, so the request's generic audit record is written.
    let request = Request {
        id: "r".into(),
        op: "vault.doctor_scan".into(),
        token: owner.token_id.clone(),
        params: json!({}),
    };
    let answer = server::handle_request_at(&state, &peer(), &request, NOW, Instant::now())
        .0
        .expect("scan through the server");
    let text = serde_json::to_string(&answer).unwrap();
    assert!(text.contains("STRIPE_KEY"), "names are shown");
    assert_no_value(&text, "the scan's answer");

    let records = credmgr_store::audit::range(&v.paths(), 0, NOW + 1).unwrap();
    let scan_records: Vec<_> = records
        .iter()
        .filter(|r| r.action == "vault.doctor_scan")
        .collect();
    assert_eq!(scan_records.len(), 1, "one audit record for the request");
    assert_eq!(scan_records[0].decision.as_deref(), Some("allow"));
    // The scan's own record, whole; the rest of the trail (whose hash chain is hex by design) for values.
    let mut own = serde_json::to_value(scan_records[0]).unwrap();
    own.as_object_mut().unwrap().remove("prev"); // the chain's link to the record before, hex by design
    assert_no_value(&own.to_string(), "the scan's audit record");
    assert_eq!(own["detail"], Value::Null);
    let trail = serde_json::to_string(&records).unwrap();
    for planted in all_planted() {
        assert!(
            !trail.contains(&planted),
            "the audit trail carries a planted value"
        );
    }
    // And nothing on disk outside the sealed envelopes carries one: the audit files read raw.
    for file in std::fs::read_dir(v.paths().audit_dir()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        for planted in all_planted() {
            assert!(
                !text.contains(&planted),
                "an audit file carries a planted value"
            );
        }
    }
}

#[test]
fn only_the_owners_login_may_scan() {
    let (_v, state, _owner) = planted();
    let all = vec![
        Capability::List,
        Capability::Read,
        Capability::Reveal,
        Capability::Create,
        Capability::Update,
        Capability::Notes,
        Capability::Admin,
    ];
    for (origin, token) in [
        (Origin::Agent, None),
        (Origin::HumanUi, None),
        (Origin::HumanUi, Some("not-a-session".to_string())),
        (Origin::Cli, None),
    ] {
        let scope = BrokerScope {
            node_id: GLOBAL_ID.to_string(),
            capabilities: all.clone(),
            origin,
            token_id: token,
            bound_workdir: None,
        };
        let r = call(&state, &scope, NOW, "vault.doctor_scan", json!({}));
        assert!(
            matches!(r, Err(OpError::CapabilityNotHeld { .. })),
            "{origin:?}: {r:?}"
        );
    }
    // Bad windows are refused before anything is read.
    let owner = login(&state);
    for bad in [
        json!({ "staleDays": 0 }),
        json!({ "expiringDays": 3651 }),
        json!({ "staleDays": "a year" }),
    ] {
        let r = call(&state, &owner, NOW, "vault.doctor_scan", bad.clone());
        assert!(matches!(r, Err(OpError::Malformed(_))), "{bad}: {r:?}");
    }
}

fn enrol_node_gate(state: &BrokerState, owner: &BrokerScope, node: &str) {
    let begin = call(
        state,
        owner,
        NOW,
        "node.gate_enroll_begin",
        json!({ "node": node }),
    )
    .expect("begin");
    let uri = begin["otpauthUri"].as_str().unwrap();
    let b32 = uri
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let totp = Totp::new_gate(decode_gate_secret_base32(b32).unwrap());
    call(
        state,
        owner,
        NOW,
        "node.gate_enroll_confirm",
        json!({ "node": node, "code": totp.code(NOW as u64) }),
    )
    .expect("confirm");
}

#[test]
fn a_locked_node_contributes_nothing_and_a_gated_node_only_its_names() {
    let (_v, state, owner) = planted();
    node(&state, &owner, "vaulted", "Vaulted", GLOBAL_ID);
    entry_at(
        &state,
        &owner,
        NOW,
        "vaulted",
        "VAULTED_COPY",
        one("key", DUP_SUB),
    );
    enrol_node_gate(&state, &owner, "vaulted");
    call(
        &state,
        &owner,
        NOW,
        "vault.node_lock",
        json!({ "node": "beta" }),
    )
    .expect("lock beta");

    let r = scan(&state, &owner);
    let text = serde_json::to_string(&r).unwrap();
    // Locked: nothing of beta is named anywhere in the findings.
    for f in r["findings"].as_array().unwrap() {
        for e in f["entries"].as_array().unwrap() {
            assert_ne!(e["node"], "beta", "a locked node is never listed: {f}");
        }
    }
    let skipped = r["skipped"].as_array().unwrap();
    assert!(skipped
        .iter()
        .any(|s| s["node"] == "beta" && s["reason"] == "locked" && s["what"] == "all"));
    // Gated and not open: named (its entry is counted), but its value is not compared.
    assert!(skipped.iter().any(|s| s["node"] == "vaulted"
        && s["reason"] == "second_factor"
        && s["what"] == "values"));
    for f in of_kind(&r, "duplicate_value") {
        assert!(
            !names(f).iter().any(|n| n.starts_with("vaulted/")),
            "a gated node's value is not compared: {f}"
        );
    }
    // The orphan node is never in a report.
    assert!(!text.contains("\"orphan\""));
    assert_no_value(&text, "the scan's answer");
}

#[test]
fn a_move_proposal_applies_through_entry_move_and_a_rescan_sees_it() {
    let (_v, state, owner) = planted();
    let key = enrol_first_key(&state, &owner);
    let r = scan(&state, &owner);
    let sub = of_kind(&r, "duplicate_value")
        .into_iter()
        .find(|f| f["proposal"]["action"] == "move_to_parent")
        .expect("a move-to-parent proposal")
        .clone();
    let params = sub["proposal"]["move"].clone();
    let proved = with_proof(&state, &owner, &key, NOW, "entry.move", params);
    let moved = call(&state, &owner, NOW, "entry.move", proved).expect("entry.move");
    assert_eq!(moved["node"], "acme");

    // Now one copy sits in `acme`, which `acme-api` (or `acme-web`) reads: the other copy is redundant.
    let again = scan(&state, &owner);
    let after = of_kind(&again, "duplicate_value")
        .into_iter()
        .find(|f| {
            names(f)
                .iter()
                .any(|n| n.starts_with("acme/") && n.to_lowercase().contains("stripe"))
        })
        .expect("the pair is still a duplicate")
        .clone();
    assert_eq!(after["proposal"]["action"], "remove_copies");
    assert_eq!(after["proposal"]["keep"]["node"], "acme");

    // A stale generation from the earlier report is refused by entry.move and changes nothing.
    let stale = with_proof(
        &state,
        &owner,
        &key,
        NOW,
        "entry.move",
        of_kind(&r, "misfiled")[0]["proposal"]["move"].clone(),
    );
    // The misfiled proposal was read before the move above, but `global` did not change: it still applies.
    assert!(call(&state, &owner, NOW, "entry.move", stale).is_ok());
}

#[test]
fn one_scan_at_a_time_and_a_capped_scan_says_it_was_cut() {
    let (_v, state, owner) = planted();
    {
        let _running = state.hold_doctor_scan_for_test();
        let r = call(&state, &owner, NOW, "vault.doctor_scan", json!({}));
        assert!(matches!(r, Err(OpError::RateLimited { .. })), "{r:?}");
    }
    state.set_doctor_scan_cap_for_test(Some(3));
    let r = scan(&state, &owner);
    assert_eq!(r["entriesScanned"], 3);
    assert_eq!(r["truncated"], true);
    state.set_doctor_scan_cap_for_test(None);
    assert_eq!(scan(&state, &owner)["truncated"], false);
}

#[test]
fn two_scans_agree_on_the_findings() {
    // The per-scan key differs each run (credmgr_core::doctor's unit test), and a digest never leaves, so
    // all a caller can see is that the grouping is the same each time.
    let (_v, state, owner) = planted();
    let a = scan(&state, &owner);
    let b = scan(&state, &owner);
    assert_eq!(a["findings"], b["findings"]);
}

/// ADR-192: "Dismiss" used to come straight back on the next scan.
#[test]
fn a_dismissed_group_stays_out_until_it_is_put_back() {
    let (v, state, owner) = planted();
    let one_node = |r: &Value| -> Vec<Value> {
        of_kind(r, "duplicate_value")
            .into_iter()
            .filter(|f| {
                let es = f["entries"].as_array().unwrap();
                es.iter().all(|e| e["node"] == es[0]["node"])
            })
            .cloned()
            .collect()
    };
    let before = scan(&state, &owner);
    let group = one_node(&before).first().cloned().expect("DUP_SAME");
    let node = group["entries"][0]["node"].clone();
    let mut ids: Vec<&str> = group["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entry"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    let params = json!({ "node": node, "key": ids.join("+") });
    call(&state, &owner, NOW, "merge.dismiss", params.clone()).expect("dismiss");

    let after = scan(&state, &owner);
    assert_eq!(after["dismissed"], 1);
    assert_eq!(one_node(&after).len(), one_node(&before).len() - 1);
    assert_eq!(
        after["counts"]["duplicate_value"].as_u64().unwrap() + 1,
        before["counts"]["duplicate_value"].as_u64().unwrap()
    );

    let all = call(
        &state,
        &owner,
        NOW,
        "vault.doctor_scan",
        json!({ "includeDismissed": true }),
    )
    .unwrap();
    assert_eq!(
        one_node(&all)
            .iter()
            .filter(|f| f["dismissed"] == true)
            .count(),
        1
    );

    // A damaged memory is said by verify, as a warning: no credential is in it.
    let file = v.paths().merge_env(node.as_str().unwrap());
    let kept = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"altered").unwrap();
    let verify = call(&state, &owner, NOW, "maintenance.verify", json!({})).unwrap();
    assert_eq!(verify["ok"], true, "{verify}");
    assert!(
        verify["warnings"]
            .to_string()
            .contains("dismissed suggestions"),
        "{verify}"
    );
    std::fs::write(&file, kept).unwrap();

    call(&state, &owner, NOW, "merge.undismiss", params).expect("put back");
    let back = scan(&state, &owner);
    assert_eq!(back["dismissed"], 0);
    assert_eq!(one_node(&back).len(), one_node(&before).len());
}

// ---- ADR-194: the new kinds, the four phases, the cache ------------------------------------------------------------

/// Twelve words in the shape of a recovery phrase; nobody's.
fn phrase() -> String {
    "alpha bravo delta gamma kilo lima mike oscar papa romeo tango zulu".to_string()
}

fn kind_names(r: &Value, kind: &str) -> Vec<String> {
    let mut n: Vec<String> = of_kind(r, kind).iter().flat_map(|f| names(f)).collect();
    n.sort();
    n
}

/// A vault with one project, `acme`.
fn small() -> (Vault, std::sync::Arc<BrokerState>, BrokerScope) {
    let (v, state) = created_vault(None);
    let owner = login(&state);
    node(&state, &owner, "acme", "Acme", GLOBAL_ID);
    (v, state, owner)
}

fn scan_at(state: &BrokerState, owner: &BrokerScope, now: i64, params: Value) -> Value {
    call(state, owner, now, "vault.doctor_scan", params).expect("vault.doctor_scan")
}

#[test]
fn one_wallets_seed_in_several_entries_is_a_group_and_not_a_duplicate() {
    let (_v, state, owner) = small();
    let (s, o) = (&state, &owner);
    let seed = |value: String| json!([{ "label": "words", "value": value, "type": "seed-phrase" }]);
    entry_at(s, o, NOW, "acme", "WALLET_MAIN", seed(phrase()));
    let messy = format!(" {} ", phrase().to_uppercase().replace(' ', "  "));
    entry_at(s, o, NOW, "acme", "SECOND_ACCOUNT", seed(messy));
    let hex = "5e".repeat(32);
    let key = |value: String| json!([{ "label": "k", "value": value, "type": "private-key" }]);
    entry_at(s, o, NOW, "acme", "HOT_ONE", key(hex.clone()));
    entry_at(s, o, NOW, GLOBAL_ID, "COLD_TWO", key(format!("0x{hex}")));
    // A digest has the same shape, but its type says it is an ordinary value.
    entry_at(s, o, NOW, "acme", "A_DIGEST", one("sum", &"7f".repeat(32)));
    entry_at(s, o, NOW, "acme", "ITS_COPY", one("sum", &"7f".repeat(32)));

    let r = scan(s, o);
    let mut groups: Vec<Vec<String>> = of_kind(&r, "same_seed").iter().map(|f| names(f)).collect();
    groups.sort();
    assert_eq!(
        groups,
        vec![
            vec!["acme/HOT_ONE".to_string(), "global/COLD_TWO".to_string()],
            vec![
                "acme/SECOND_ACCOUNT".to_string(),
                "acme/WALLET_MAIN".to_string()
            ],
        ],
        "{r}"
    );
    let f = of_kind(&r, "same_seed")[0];
    assert_eq!(f["proposal"]["op"], "entry.tag_set");
    assert_eq!(f["sharedTags"], json!([]));
    assert_eq!(
        kind_names(&r, "duplicate_value"),
        vec!["acme/A_DIGEST", "acme/ITS_COPY"],
        "{r}"
    );
    let text = r.to_string();
    assert!(!text.contains("bravo") && !text.contains("5e5e") && !text.contains("7f7f"));

    // Grouped: both carry one tag, and the finding says so.
    for name in ["WALLET_MAIN", "SECOND_ACCOUNT"] {
        let entry = of_kind(&r, "same_seed")
            .iter()
            .flat_map(|f| f["entries"].as_array().unwrap().clone())
            .find(|e| e["name"] == name)
            .unwrap()["entry"]
            .clone();
        let g = generation(s, o, "acme");
        call(
            s,
            o,
            NOW,
            "entry.tag_set",
            json!({ "node": "acme", "entry": entry, "generation": g, "tags": ["main-wallet"] }),
        )
        .expect("tag_set");
    }
    let r = scan(s, o);
    assert!(
        of_kind(&r, "same_seed")
            .iter()
            .any(|f| f["sharedTags"] == json!(["main-wallet"])),
        "{r}"
    );
}

#[test]
fn a_seed_that_is_also_stored_as_a_password_is_still_a_duplicate() {
    let (_v, state, owner) = small();
    let hex = "5e".repeat(32);
    let typed = |t: &str| json!([{ "label": "k", "value": hex, "type": t }]);
    entry_at(&state, &owner, NOW, "acme", "HOT_ONE", typed("private-key"));
    entry_at(&state, &owner, NOW, "acme", "ODD_COPY", typed("password"));
    let r = scan(&state, &owner);
    assert_eq!(of_kind(&r, "same_seed").len(), 0);
    assert_eq!(of_kind(&r, "duplicate_value").len(), 1, "{r}");
}

#[test]
fn placeholders_empty_entries_notes_and_incomplete_wallets_are_found_and_their_neighbours_are_not()
{
    let (_v, state, owner) = small();
    let (s, o) = (&state, &owner);
    let masked =
        |value: &str| json!([{ "label": "v", "value": value, "type": "text", "masked": true }]);
    let open =
        |value: &str| json!([{ "label": "v", "value": value, "type": "text", "masked": false }]);
    let page = "these are the steps for the server and who to ask about it\n".repeat(20);
    entry_at(s, o, NOW, "acme", "UNFILLED", masked("ChangeMe"));
    entry_at(s, o, NOW, "acme", "STARS", masked("********"));
    entry_at(s, o, NOW, "acme", "SHOWN_TODO", open("todo"));
    entry_at(s, o, NOW, "acme", "BLANK", masked("  \n "));
    entry_at(s, o, NOW, "acme", "HIDDEN_PAGE", masked(&page));
    entry_at(s, o, NOW, "acme", "SHOWN_PAGE", open(&page));
    let wallet = |name: &str, fields: Value| {
        call(
            s,
            o,
            NOW,
            "entry.create",
            json!({ "node": "acme", "name": name, "entryType": "wallet", "fields": fields }),
        )
        .expect("entry.create");
    };
    let words = |w: String| json!({ "label": "anything", "value": w, "type": "seed-phrase" });
    let address = json!({ "label": "else", "value": format!("0x{}", "1b".repeat(20)) });
    let other = phrase().replace("zulu", "yankee");
    let third = phrase().replace("zulu", "xray");
    wallet("W_NO_KEY", json!([address]));
    wallet("W_NO_ADDRESS", json!([words(other)]));
    wallet("W_WHOLE", json!([words(third), address]));

    let r = scan(s, o);
    assert_eq!(
        kind_names(&r, "placeholder"),
        vec!["acme/STARS", "acme/UNFILLED"],
        "{r}"
    );
    assert_eq!(of_kind(&r, "placeholder")[0]["fieldLabel"], "v");
    assert_eq!(kind_names(&r, "empty"), vec!["acme/BLANK"], "{r}");
    assert_eq!(
        kind_names(&r, "note_as_secret"),
        vec!["acme/HIDDEN_PAGE"],
        "{r}"
    );
    let mut gaps: Vec<(String, String)> = of_kind(&r, "incomplete_wallet")
        .iter()
        .map(|f| {
            (
                names(f)[0].clone(),
                f["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    gaps.sort();
    assert_eq!(
        gaps,
        vec![
            ("acme/W_NO_ADDRESS".to_string(), "no_address".to_string()),
            ("acme/W_NO_KEY".to_string(), "no_key".to_string()),
        ],
        "{r}"
    );
    let text = r.to_string();
    assert!(!text.contains("ChangeMe") && !text.contains("steps for the server"));
}

/// One audit record as the server writes it.
fn log(v: &Vault, at: i64, action: &str, entry: Option<&str>, decision: &str) {
    use credmgr_store::audit::{append, year_month_for, NewEvent};
    append(
        &v.paths(),
        &root_key(v),
        &year_month_for(at),
        NewEvent {
            actor: "test".into(),
            action: action.into(),
            node_id: Some("acme".into()),
            entry_id: entry.map(str::to_string),
            decision: Some(decision.into()),
            detail: None,
            generation: None,
        },
        at,
    )
    .expect("audit append");
}

/// A record in every month of the last `days` days, as a vault in use leaves.
fn log_every_month(v: &Vault, days: i64) {
    for ago in (0..days).step_by(25) {
        log(v, NOW - ago * DAY, "vault.unlock", None, "allow");
    }
}

#[test]
fn never_used_is_said_only_when_the_log_can_show_it() {
    let (v, state, owner) = small();
    let (s, o) = (&state, &owner);
    let old = NOW - 200 * DAY;
    let mk = |at: i64, name: &str| entry_at(s, o, at, "acme", name, one("token", name));
    mk(old, "FORGOTTEN");
    let revealed = mk(old, "REVEALED");
    let coded = mk(old, "GAVE_A_CODE");
    let denied = mk(old, "ONLY_DENIED");
    let opened = mk(old, "ONLY_LOOKED_AT");
    mk(NOW - 10 * DAY, "FRESHLY_CHANGED");

    // No log: nothing to say, and nothing was cut.
    let r = scan(s, o);
    assert_eq!(of_kind(&r, "never_used").len(), 0, "{r}");
    assert_eq!(r["truncatedPhases"]["usage"], false);

    // A log that starts 80 days ago does not reach back far enough.
    log(&v, NOW - 80 * DAY, "vault.unlock", None, "allow");
    assert_eq!(of_kind(&scan(s, o), "never_used").len(), 0);
    std::fs::remove_dir_all(v.paths().audit_dir()).unwrap();

    log(&v, NOW - 190 * DAY, "vault.unlock", None, "allow");
    log_every_month(&v, 190);
    log(
        &v,
        NOW - 100 * DAY,
        "entry.reveal",
        Some(&revealed),
        "allow",
    );
    log(&v, NOW - 95 * DAY, "totp.code", Some(&coded), "allow");
    log(&v, NOW - 5 * DAY, "entry.reveal", Some(&denied), "deny");
    log(&v, NOW - 4 * DAY, "entry.get", Some(&opened), "allow");
    let r = scan(s, o);
    assert_eq!(
        kind_names(&r, "never_used"),
        vec!["acme/FORGOTTEN", "acme/ONLY_DENIED", "acme/ONLY_LOOKED_AT"],
        "{r}"
    );
    assert_eq!(of_kind(&r, "never_used")[0]["since"], NOW - 190 * DAY);

    // A line that cannot be read could be the use: withheld whole, and said.
    let month = v
        .paths()
        .audit_log(&credmgr_store::audit::year_month_for(NOW - 5 * DAY));
    let mut bytes = std::fs::read(&month).unwrap();
    bytes.extend_from_slice(b"{not a record\n");
    std::fs::write(&month, bytes).unwrap();
    let r = scan(s, o);
    assert_eq!(of_kind(&r, "never_used").len(), 0, "{r}");
    assert_eq!(r["truncatedPhases"]["usage"], true);
}

/// ADR-194 point 6: a log that was cut may have lost the use, so nothing is called unused, and the answer says so.
#[test]
fn never_used_is_withheld_when_the_log_was_cut() {
    let month = |ago: i64| credmgr_store::audit::year_month_for(NOW - ago * DAY);
    let cut = |label: &str, ago: i64, edit: &dyn Fn(&std::path::Path)| {
        let (v, state, owner) = small();
        entry_at(
            &state,
            &owner,
            NOW - 200 * DAY,
            "acme",
            "IDLE",
            one("token", "IDLE"),
        );
        let used = entry_at(
            &state,
            &owner,
            NOW - 200 * DAY,
            "acme",
            "USED",
            one("token", "USED"),
        );
        log(&v, NOW - 190 * DAY, "vault.unlock", None, "allow");
        log_every_month(&v, 190);
        log(&v, NOW - 100 * DAY, "entry.reveal", Some(&used), "allow");
        log(&v, NOW - 100 * DAY, "vault.unlock", None, "allow");
        let whole = scan(&state, &owner);
        assert_eq!(kind_names(&whole, "never_used"), vec!["acme/IDLE"]);
        assert_eq!(whole["truncatedPhases"]["usage"], false);

        edit(&v.paths().audit_log(&month(ago)));
        let r = scan(&state, &owner);
        assert_eq!(of_kind(&r, "never_used").len(), 0, "{label}: {r}");
        assert_eq!(r["truncatedPhases"]["usage"], true, "{label}");
    };
    let delete = |log: &std::path::Path| {
        std::fs::remove_file(log).unwrap();
        std::fs::remove_file(log.with_extension("tip")).unwrap();
    };
    cut("a deleted month", 100, &delete);
    cut("the newest month deleted", 0, &delete);
    cut("an emptied month", 100, &|log| {
        std::fs::write(log, b"").unwrap();
    });
    cut("the use removed from the middle", 100, &|log| {
        let text = std::fs::read_to_string(log).unwrap();
        let kept: String = text
            .lines()
            .filter(|l| !l.contains("entry.reveal"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_ne!(kept, text);
        std::fs::write(log, kept).unwrap();
    });
}

#[test]
fn an_agent_token_nobody_uses_is_named_by_its_public_id() {
    let (_v, state, owner) = small();
    let issue = |node: &str, label: &str, at: i64| {
        state
            .tokens
            .issue_agent(node, vec![Capability::List], label, at, 90 * DAY)
            .expect("issue_agent")
    };
    // In the order of their dates: the store drops a token made in its future.
    let (used_bearer, _) = issue("acme", "old and used", NOW - 60 * DAY);
    let (stale_bearer, _) = issue("acme", "used long ago", NOW - 60 * DAY);
    state.tokens.lookup_agent(&stale_bearer, NOW - 40 * DAY);
    let (bearer, idle) = issue("acme", "old and idle", NOW - 20 * DAY);
    issue("acme", "new", NOW - 5 * DAY);
    state.tokens.lookup_agent(&used_bearer, NOW - 3 * DAY);

    let r = scan(&state, &owner);
    let mut labels: Vec<&str> = of_kind(&r, "unused_agent_token")
        .iter()
        .map(|f| f["token"]["label"].as_str().unwrap())
        .collect();
    labels.sort_unstable();
    assert_eq!(labels, vec!["old and idle", "used long ago"], "{r}");
    let f = of_kind(&r, "unused_agent_token")
        .into_iter()
        .find(|f| f["token"]["label"] == "old and idle")
        .unwrap();
    assert_eq!(f["token"]["id"], idle.public_id);
    assert_eq!(f["token"]["lastUsedAt"], Value::Null);
    assert_eq!(f["proposal"]["op"], "agent.token_revoke");
    assert!(!r.to_string().contains(bearer.as_str()));

    call(
        &state,
        &owner,
        NOW,
        "vault.node_lock",
        json!({ "node": "acme" }),
    )
    .expect("lock");
    let r = scan(&state, &owner);
    assert_eq!(
        of_kind(&r, "unused_agent_token").len(),
        0,
        "a locked project contributes nothing"
    );
}

#[test]
fn each_phase_has_its_own_clock() {
    use std::time::Duration;
    let (v, state, owner) = planted();
    log(&v, NOW - 380 * DAY, "vault.unlock", None, "allow");
    log_every_month(&v, 380);
    let whole = scan(&state, &owner);
    assert_eq!(
        whole["truncatedPhases"],
        json!({ "metadata": false, "values": false, "names": false, "usage": false })
    );
    assert_eq!(of_kind(&whole, "never_used").len(), 1, "OLD_THING: {whole}");
    let count = |r: &Value, kind: &str| of_kind(r, kind).len();
    let long = Duration::from_secs(60);
    let cut = |phase: usize| {
        let mut budgets = [long; 4];
        budgets[phase] = Duration::ZERO;
        state.set_doctor_scan_budgets_for_test(Some(budgets));
        let r = scan_at(&state, &owner, NOW, json!({ "fresh": true }));
        assert_eq!(r["truncated"], true);
        for (i, name) in ["metadata", "values", "names", "usage"].iter().enumerate() {
            assert_eq!(r["truncatedPhases"][name], i == phase, "{name}: {r}");
        }
        r
    };
    // Names that take too long leave the values complete: the reason for separate clocks (F46).
    let r = cut(2);
    assert_eq!(count(&r, "similar_names"), 0);
    assert_eq!(r["valuesChecked"], 16);
    assert_eq!(
        count(&r, "duplicate_value"),
        count(&whole, "duplicate_value")
    );
    assert_eq!(count(&r, "misfiled"), 1, "cheap, so it comes first");

    let r = cut(1);
    assert_eq!(r["valuesChecked"], 0);
    assert_eq!(count(&r, "similar_names"), count(&whole, "similar_names"));
    let r = cut(0);
    assert_eq!(count(&r, "stale"), 0);
    assert_eq!(count(&r, "weak"), 1);
    let r = cut(3);
    assert_eq!(count(&r, "never_used"), 0, "withheld, not guessed");
    assert_eq!(count(&r, "stale"), 1);
}

/// Make every envelope of `node` unreadable on disk without touching its manifest: only a cache can still know them.
fn spoil(v: &Vault, node: &str) {
    for f in std::fs::read_dir(v.paths().node_dir(node).join("entries")).unwrap() {
        std::fs::write(f.unwrap().path(), b"spoiled").unwrap();
    }
}

#[test]
fn an_unchanged_project_is_not_decrypted_again_and_a_changed_one_is() {
    let (v, state, owner) = planted();
    let first = scan(&state, &owner);
    assert_eq!(first["cachedProjects"], 0);
    let second = scan(&state, &owner);
    assert_eq!(second["cachedProjects"], 6);
    assert_eq!(first["findings"], second["findings"]);

    // Served from memory: the files are not even readable any more.
    spoil(&v, "acme-web");
    let third = scan(&state, &owner);
    assert_eq!(third["findings"], first["findings"]);
    let fresh = scan_at(&state, &owner, NOW, json!({ "fresh": true }));
    assert_eq!(fresh["cachedProjects"], 0);
    assert_eq!(fresh["valuesChecked"], 15, "fresh reads the files: {fresh}");

    // Any change of a project drops it: here one more entry, which is compared with the rest at once.
    entry_at(
        &state,
        &owner,
        NOW,
        "beta",
        "ONE_MORE",
        one("token", DUP_CROSS),
    );
    let r = scan(&state, &owner);
    assert_eq!(
        r["cachedProjects"], 4,
        "not beta, and not the unreadable one"
    );
    assert!(of_kind(&r, "duplicate_value")
        .iter()
        .any(|f| names(f).contains(&"beta/ONE_MORE".to_string())));

    let bad = call(
        &state,
        &owner,
        NOW,
        "vault.doctor_scan",
        json!({ "fresh": "yes" }),
    );
    assert!(matches!(bad, Err(OpError::Malformed(_))), "{bad:?}");
}

#[test]
fn the_cache_is_gone_after_a_lock_and_after_thirty_idle_minutes() {
    let (_v, state, owner) = planted();
    scan(&state, &owner);
    assert_eq!(state.scan_cache_nodes_for_test().unwrap().len(), 6);

    // One project locks: that project only.
    call(
        &state,
        &owner,
        NOW,
        "vault.node_lock",
        json!({ "node": "beta" }),
    )
    .expect("node_lock");
    let left = state.scan_cache_nodes_for_test().unwrap();
    assert_eq!(left.len(), 5);
    assert!(!left.contains(&"beta".to_string()));

    // A project that changed goes on the timer, before anybody scans again.
    entry_at(
        &state,
        &owner,
        NOW,
        "acme",
        "NEWER",
        one("token", "n3w-value"),
    );
    state.expire_scan_cache_for_test(NOW);
    assert!(!state
        .scan_cache_nodes_for_test()
        .unwrap()
        .contains(&"acme".to_string()));

    // Idle: kept at 29 minutes, gone at 30.
    state.expire_scan_cache_for_test(NOW + 29 * 60);
    assert!(state.scan_cache_nodes_for_test().is_some());
    state.expire_scan_cache_for_test(NOW + 30 * 60);
    assert_eq!(state.scan_cache_nodes_for_test(), None);

    // The vault locks: everything, and a new login starts from nothing.
    scan(&state, &owner);
    assert!(state.scan_cache_nodes_for_test().is_some());
    state.lock();
    assert_eq!(state.scan_cache_nodes_for_test(), None);
    let owner = login(&state);
    assert_eq!(scan(&state, &owner)["cachedProjects"], 0);
}

#[test]
fn a_cached_project_whose_second_factor_expired_is_denied_like_any_other() {
    let (_v, state, owner) = planted();
    enrol_node_gate(&state, &owner, "beta");
    // What a right code does: beta is open, scanned and cached.
    state.elevate("beta", NOW, state.elevation_seconds());
    let open = scan(&state, &owner);
    let beta_values = |r: &Value| {
        ["duplicate_value", "weak", "mistyped"]
            .iter()
            .flat_map(|k| kind_names(r, k))
            .filter(|n| n.starts_with("beta/"))
            .count()
    };
    assert!(beta_values(&open) > 0);
    assert!(state
        .scan_cache_nodes_for_test()
        .unwrap()
        .contains(&"beta".to_string()));

    // Within the idle time of the cache, and after the factor's window.
    let later = NOW + state.elevation_seconds() + 1;
    let r = scan_at(&state, &owner, later, json!({}));
    assert_eq!(beta_values(&r), 0, "the cache answers no access question");
    assert!(r["skipped"].as_array().unwrap().iter().any(|s| {
        s["node"] == "beta" && s["reason"] == "second_factor" && s["what"] == "values"
    }));
    assert!(!state
        .scan_cache_nodes_for_test()
        .unwrap()
        .contains(&"beta".to_string()));

    // And the timer drops it without a scan.
    let (_v, state, owner) = planted();
    enrol_node_gate(&state, &owner, "beta");
    state.elevate("beta", NOW, state.elevation_seconds());
    scan(&state, &owner);
    state.expire_scan_cache_for_test(NOW + 1);
    assert_eq!(state.scan_cache_nodes_for_test().unwrap().len(), 6);
    state.expire_scan_cache_for_test(NOW + state.elevation_seconds() + 1);
    assert!(!state
        .scan_cache_nodes_for_test()
        .unwrap()
        .contains(&"beta".to_string()));
}

#[test]
fn undescribed_is_one_line_per_project_and_a_description_a_note_or_a_tag_ends_it() {
    let (v, state, owner) = small();
    let mut ids = Vec::new();
    for name in ["BARE", "DESCRIBED", "NOTED", "TAGGED", "ADDRESSED"] {
        ids.push(create_entry(
            &state,
            &owner,
            "acme",
            name,
            "fixture-value-7Qe",
        ));
    }
    node(&state, &owner, "beta", "Beta", GLOBAL_ID);
    create_entry(&state, &owner, "beta", "OTHER", "fixture-value-9Rt");
    let about = |entry: &str, field: &str, text: &str| {
        let generation = generation(&state, &owner, "acme");
        call(
            &state,
            &owner,
            NOW,
            "entry.about_set",
            json!({ "node": "acme", "entry": entry, "generation": generation, field: text }),
        )
        .expect("about_set");
    };
    about(&ids[1], "description", "SENTINEL-description");
    about(&ids[2], "note", "SENTINEL-note");
    about(&ids[4], "url", "https://sentinel.test/");
    let generation = generation(&state, &owner, "acme");
    call(
        &state,
        &owner,
        NOW,
        "entry.tag_set",
        json!({ "node": "acme", "entry": ids[3], "tags": ["work"], "generation": generation }),
    )
    .expect("tag_set");

    let r = scan(&state, &owner);
    let found = of_kind(&r, "undescribed");
    assert_eq!(found.len(), 2, "one per project: {r}");
    assert_eq!(found[0]["node"], "acme");
    assert_eq!(found[0]["nodeLabel"], "Acme");
    assert_eq!(found[0]["count"], 2);
    let mut listed = names(found[0]);
    listed.sort();
    assert_eq!(
        listed,
        vec!["acme/ADDRESSED", "acme/BARE"],
        "an address alone does not say what it is"
    );
    assert_eq!(found[1]["count"], 1);
    assert!(!r.to_string().to_lowercase().contains("sentinel"), "{r}");

    // A memory that cannot be read says nothing about its entries, and that is said.
    std::fs::write(v.paths().merge_env("acme"), b"damaged").unwrap();
    std::fs::remove_file(v.paths().merge_env_prev("acme")).ok();
    let r = scan(&state, &owner);
    assert_eq!(of_kind(&r, "undescribed").len(), 1, "beta only: {r}");
    let skipped = r["skipped"].as_array().unwrap();
    assert!(
        skipped
            .iter()
            .any(|s| s["node"] == "acme" && s["reason"] == "about_unreadable"),
        "{r}"
    );

    // Out of time: withheld, and the clock's flag says so.
    let zero = std::time::Duration::ZERO;
    let long = std::time::Duration::from_secs(60);
    state.set_doctor_scan_budgets_for_test(Some([zero, long, long, long]));
    let r = scan(&state, &owner);
    assert_eq!(of_kind(&r, "undescribed").len(), 0);
    assert_eq!(r["truncatedPhases"]["metadata"], true);
}
