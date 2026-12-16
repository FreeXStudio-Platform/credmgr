//! ADR-175 — a token-less look at `vault.status` / `vault.approval_get` that the broker answers is not written to
//! the audit trail. The desktop's approval notifier (ADR-173) and the Lock screen (ADR-090) ask every few
//! seconds; on 2026-11-27 they were 65% of a fresh vault's trail, all labelled `Agent`, burying the records that
//! matter. A refusal, and anything asked with a token, is still recorded.

mod common;

use common::*;
use serde_json::json;

fn actions(f: &Fixture) -> Vec<String> {
    let ym = credmgr_store::audit::year_month_for(NOW);
    let path = f.state.paths.audit_log(&ym);
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect()
}

#[test]
fn a_tokenless_status_poll_writes_no_record_and_a_logged_in_one_still_does() {
    let (f, owner, _entry) = with_acme();
    let before = actions(&f).len();
    for _ in 0..5 {
        send(&f, None, None, "vault.status", json!({})).expect("token-less status");
        send(
            &f,
            None,
            None,
            "vault.approval_get",
            json!({ "request": "r_none" }),
        )
        .ok();
    }
    let after_polls = actions(&f);
    assert_eq!(
        after_polls[before..]
            .iter()
            .filter(|a| *a == "vault.status")
            .count(),
        0,
        "a token-less status poll is not audited: {:?}",
        &after_polls[before..]
    );
    send(&f, None, Some(&owner), "vault.status", json!({})).expect("owner status");
    assert_eq!(
        actions(&f).last().map(String::as_str),
        Some("vault.status"),
        "the owner's own status is still recorded"
    );
    let ym = credmgr_store::audit::year_month_for(NOW);
    let rk = f.state.reauth_root_key("test").unwrap();
    use secrecy::ExposeSecret;
    credmgr_store::audit::verify(&f.state.paths, rk.expose_secret(), &ym)
        .expect("the trail still verifies");
}
