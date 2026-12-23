//! X09 (`docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §4`, ADR-188): session-lock observers in the broker.
//!
//! A fake `SessionObserver` drives each event through the real sink (§4.8); real child processes stand in for
//! `credmgr-session-watch` (small `/bin/sh` scripts speaking the §4.3 line protocol) to exercise the supervision:
//! ready and events, SL-1's heartbeat, SL-2's loss lock, restart with back-off, a never-ready helper, the
//! location check, and what reaches the helper's stdin. SL-3 runs with injected clocks. Unix only (the scripts).
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use common::{created_vault, login, send, Fixture, NOW, PASSPHRASE};
use credmgr_brokerd::session_watch::{
    self, fake::FakeObserver, HelperConfig, HelperObserver, LockReason, SessionEvent, WatchState,
    HELPER_EXITED, HELPER_MECHANISM, HELPER_NAME,
};

const READY_ALL: &str = r#"{"ready":{"power":true,"screen_lock":true,"console":true}}"#;

fn active() -> WatchState {
    WatchState::Active {
        mechanism: HELPER_MECHANISM,
    }
}

/// An unlocked durable vault (`vault.init_*` then a passphrase login), and the owner's token.
fn unlocked() -> (Fixture, String) {
    let f = created_vault();
    let token = login(&f);
    assert!(!f.state.is_locked());
    (f, token)
}

/// The newest audit records whose action is `vault.lock`, as `detail` strings.
fn lock_audit_details(f: &Fixture) -> Vec<String> {
    credmgr_store::audit::tail(&f.state.paths, 50)
        .expect("audit tail")
        .into_iter()
        .filter(|r| r.action == "vault.lock" && r.actor == "system:session_lock")
        .filter_map(|r| r.detail)
        .collect()
}

fn last_lock(f: &Fixture) -> Option<&'static str> {
    let (_, last) = f.state.session_lock_status();
    last.get("reason")
        .and_then(Value::as_str)
        .and_then(LockReason::from_word)
        .map(LockReason::as_str)
}

fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A broker directory holding a helper script with `body` (after `#!/bin/sh`). The helper runs with an empty
/// environment, so the script uses shell built-ins only.
fn helper_dir(body: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write_script(dir.path(), HELPER_NAME, body);
    (dir, path)
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write helper");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn quick(heartbeat_ms: u64, backoff_ms: u64) -> HelperConfig {
    HelperConfig {
        heartbeat: Duration::from_millis(heartbeat_ms),
        ready_timeout: Duration::from_millis(heartbeat_ms * 2),
        backoff_first: Duration::from_millis(backoff_ms),
        backoff_max: Duration::from_millis(backoff_ms * 4),
    }
}

fn install_helper(f: &Fixture, dir: &Path, config: HelperConfig) -> WatchState {
    let observer = HelperObserver::new(dir.join(HELPER_NAME), dir.to_path_buf(), config);
    session_watch::install(&f.state, Box::new(observer))
}

fn status(f: &Fixture) -> Value {
    send(f, None, None, "vault.status", json!({})).expect("vault.status")
}

// ---- the fake observer through the real sink (§4.8) ---------------------------------------------------------

#[test]
fn each_session_event_locks_zeroises_and_is_audited_with_its_word() {
    for (event, word) in [
        (SessionEvent::ScreenLocked, "screen_locked"),
        (SessionEvent::LeftConsole, "left_console"),
        (SessionEvent::WillSleep { ack: None }, "sleep"),
    ] {
        let (f, _token) = unlocked();
        let (observer, handle) = FakeObserver::new(active());
        assert_eq!(
            session_watch::install(&f.state, Box::new(observer)),
            active()
        );
        let hot = f.state.hot_key_node_ids_for_test();
        assert!(!hot.is_empty());

        handle.emit(event);

        assert!(f.state.is_locked(), "{word}: the vault is locked");
        for id in hot {
            assert_eq!(
                f.state.hot_key_bytes_for_test(&id),
                Some([0u8; 32]),
                "{word}: hot key {id} is zeroised in place"
            );
        }
        assert_eq!(last_lock(&f), Some(word));
        assert_eq!(lock_audit_details(&f), vec![format!("reason: {word}")]);
    }
}

#[test]
fn losing_an_active_observer_while_unlocked_locks_the_vault() {
    let (f, _token) = unlocked();
    let (observer, handle) = FakeObserver::new(active());
    session_watch::install(&f.state, Box::new(observer));
    handle.set_state(
        WatchState::Unavailable {
            reason: HELPER_EXITED,
        },
        false,
    );
    assert!(f.state.is_locked());
    assert_eq!(last_lock(&f), Some("session_watch_lost"));
    assert_eq!(lock_audit_details(&f), vec!["reason: session_watch_lost"]);
    // A fake restart reaches `active` again and counts.
    handle.set_state(active(), true);
    let s = status(&f);
    assert_eq!(s["sessionLock"]["state"], "active");
    assert_eq!(s["sessionLock"]["restarts"], 1);
}

#[test]
fn a_session_event_on_a_locked_vault_changes_nothing_and_writes_no_record() {
    let (f, token) = unlocked();
    send(&f, None, Some(&token), "vault.lock", json!({})).expect("vault.lock");
    assert_eq!(last_lock(&f), Some("owner"));
    let (observer, handle) = FakeObserver::new(active());
    session_watch::install(&f.state, Box::new(observer));
    handle.emit(SessionEvent::ScreenLocked);
    assert_eq!(
        last_lock(&f),
        Some("owner"),
        "the first lock's reason stays"
    );
    assert!(lock_audit_details(&f).is_empty());
}

#[test]
fn a_second_vault_lock_after_a_sleep_keeps_sleep_as_the_reason() {
    // §4.5: the app keeps sending `vault.lock` after its own clear; the Lock screen must still say "sleep".
    let (f, token) = unlocked();
    let (observer, handle) = FakeObserver::new(active());
    session_watch::install(&f.state, Box::new(observer));
    handle.emit(SessionEvent::WillSleep { ack: None });
    send(&f, None, Some(&token), "vault.lock", json!({})).expect("vault.lock");
    assert_eq!(last_lock(&f), Some("sleep"));
}

#[test]
fn the_idle_timer_records_idle() {
    let (f, _token) = unlocked();
    f.state.set_vault_idle_seconds(300);
    f.state.touch_activity("global", NOW);
    f.state.tick_autolock(NOW + 301);
    assert!(f.state.is_locked());
    assert_eq!(last_lock(&f), Some("idle"));
    assert!(
        lock_audit_details(&f).is_empty(),
        "the idle lock is not audited (unchanged)"
    );
}

// ---- vault.status and the doctor (§4.6) ---------------------------------------------------------------------

#[test]
fn vault_status_carries_session_lock_and_last_lock_on_the_passive_path() {
    let (f, token) = unlocked();
    // No observer installed: nothing is observed, and the broker says why.
    let s = status(&f);
    assert_eq!(
        s["sessionLock"],
        json!({ "state": "unavailable", "mechanism": null, "missing": [], "reason": "source_unavailable", "restarts": 0 })
    );
    assert_eq!(s["lastLock"], Value::Null);
    send(&f, None, Some(&token), "vault.lock", json!({})).expect("vault.lock");
    let s = status(&f);
    assert_eq!(s["lastLock"], json!({ "reason": "owner", "at": NOW }));
    // A degraded observer names what it misses.
    let (observer, _handle) =
        FakeObserver::new(session_watch::state_from_ready(true, false, false));
    session_watch::install(&f.state, Box::new(observer));
    let s = status(&f);
    assert_eq!(s["sessionLock"]["state"], "degraded");
    assert_eq!(s["sessionLock"]["mechanism"], HELPER_MECHANISM);
    assert_eq!(
        s["sessionLock"]["missing"],
        json!(["screen_lock", "console"])
    );
    assert_eq!(s["sessionLock"]["reason"], "no_gui_session");
}

#[test]
fn the_doctor_reports_an_unobserved_session_and_is_quiet_when_active() {
    let (f, token) = unlocked();
    let doctor = send(&f, None, Some(&token), "maintenance.doctor", json!({})).expect("doctor");
    let findings = doctor["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 1, "{doctor}");
    assert_eq!(findings[0]["kind"], "session_lock");
    assert_eq!(findings[0]["state"], "unavailable");
    assert_eq!(findings[0]["reason"], "source_unavailable");
    let message = findings[0]["message"].as_str().unwrap();
    assert!(
        message.starts_with("The vault will lock after ")
            && message.contains("minutes of inactivity, but not when"),
        "{message}"
    );
    let (observer, _handle) = FakeObserver::new(active());
    session_watch::install(&f.state, Box::new(observer));
    let doctor = send(&f, None, Some(&token), "maintenance.doctor", json!({})).expect("doctor");
    assert_eq!(doctor["findings"], json!([]));
}

// ---- SL-3 (§4.3), with injected clocks ------------------------------------------------------------------------

#[test]
fn a_wall_clock_jump_without_will_sleep_locks_on_the_next_tick() {
    let (f, _token) = unlocked();
    let wall = SystemTime::now();
    let mono = Instant::now();
    assert!(
        !f.state.tick_session_backstop(wall, mono, NOW),
        "the baseline"
    );
    assert!(!f.state.tick_session_backstop(
        wall + Duration::from_secs(30),
        mono + Duration::from_secs(30),
        NOW + 30
    ));
    assert!(!f.state.is_locked());
    // Asleep for an hour: the monotonic clock stood still.
    assert!(f.state.tick_session_backstop(
        wall + Duration::from_secs(3660),
        mono + Duration::from_secs(60),
        NOW + 3660
    ));
    assert!(f.state.is_locked());
    assert_eq!(last_lock(&f), Some("slept_unobserved"));
    assert_eq!(lock_audit_details(&f), vec!["reason: slept_unobserved"]);
}

#[test]
fn an_observed_sleep_is_not_counted_again_by_the_backstop() {
    let (f, token) = unlocked();
    let (observer, handle) = FakeObserver::new(active());
    session_watch::install(&f.state, Box::new(observer));
    let wall = SystemTime::now();
    let mono = Instant::now();
    f.state.tick_session_backstop(wall, mono, NOW);
    handle.emit(SessionEvent::WillSleep { ack: None });
    // Unlocked again on wake, before the next tick.
    send(
        &f,
        None,
        None,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE }),
    )
    .expect("unlock");
    let _ = token;
    assert!(!f.state.tick_session_backstop(
        wall + Duration::from_secs(3660),
        mono + Duration::from_secs(60),
        NOW + 3660
    ));
    assert!(!f.state.is_locked());
    assert_eq!(last_lock(&f), Some("sleep"));
}

// ---- the supervised helper process (§4.3) --------------------------------------------------------------------

#[test]
fn ready_then_a_lock_event_from_the_helper_locks_the_vault_and_audits_it() {
    let (f, _token) = unlocked();
    let (dir, _) = helper_dir(&format!(
        "echo '{READY_ALL}'\necho '{{\"event\":\"screen_locked\",\"seq\":1}}'\nread x"
    ));
    install_helper(&f, dir.path(), quick(5_000, 5_000));
    wait_until("the lock", Duration::from_secs(10), || f.state.is_locked());
    wait_until("active", Duration::from_secs(10), || {
        status(&f)["sessionLock"]["state"] == "active"
    });
    assert_eq!(last_lock(&f), Some("screen_locked"));
    assert_eq!(lock_audit_details(&f), vec!["reason: screen_locked"]);
}

#[test]
fn two_missed_heartbeats_count_as_an_exit_and_lock_with_session_watch_lost() {
    let (f, _token) = unlocked();
    // Ready, then silence without closing the pipe: what a SIGSTOPped helper looks like.
    let (dir, _) = helper_dir(&format!("echo '{READY_ALL}'\nread x"));
    // One second, not less: macOS checks a new script at its first start, and that alone can outlast a short silence limit.
    install_helper(&f, dir.path(), quick(1_000, 30_000));
    wait_until("active", Duration::from_secs(10), || {
        status(&f)["sessionLock"]["state"] == "active"
    });
    wait_until("the loss lock", Duration::from_secs(10), || {
        f.state.is_locked()
    });
    assert_eq!(last_lock(&f), Some("session_watch_lost"));
    assert_eq!(lock_audit_details(&f), vec!["reason: session_watch_lost"]);
    let s = status(&f);
    assert_eq!(s["sessionLock"]["state"], "unavailable");
    assert_eq!(s["sessionLock"]["reason"], "helper_exited");
}

#[test]
fn a_helper_that_keeps_its_heartbeat_stays_active() {
    let (f, _token) = unlocked();
    // `alive` every 100 ms against a 1 s heartbeat. `/bin/sleep` by its full path: the helper's environment is empty.
    let body =
        format!("echo '{READY_ALL}'\nwhile :; do echo '{{\"alive\":1}}'; /bin/sleep 0.1; done");
    let (dir, _) = helper_dir(&body);
    install_helper(&f, dir.path(), quick(1_000, 30_000));
    wait_until("active", Duration::from_secs(10), || {
        status(&f)["sessionLock"]["state"] == "active"
    });
    // Past the silence limit (2.25 heartbeats) more than once.
    std::thread::sleep(Duration::from_millis(3_000));
    assert!(!f.state.is_locked(), "a live heartbeat locks nothing");
    assert_eq!(status(&f)["sessionLock"]["state"], "active");
    assert_eq!(status(&f)["sessionLock"]["restarts"], 0);
}

#[test]
fn an_exited_helper_is_restarted_with_back_off_and_shows_helper_exited_meanwhile() {
    let (f, _token) = unlocked();
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran-once");
    write_script(
        dir.path(),
        HELPER_NAME,
        &format!(
            "if [ -e '{m}' ]; then echo '{READY_ALL}'; read x; else : > '{m}'; echo '{READY_ALL}'; exit 0; fi",
            m = marker.display()
        ),
    );
    install_helper(&f, dir.path(), quick(30_000, 600));
    wait_until(
        "helper_exited during the back-off",
        Duration::from_secs(10),
        || {
            let s = status(&f);
            s["sessionLock"]["state"] == "unavailable"
                && s["sessionLock"]["reason"] == "helper_exited"
        },
    );
    // The first run was active, so losing it locked the vault (SL-2).
    assert!(f.state.is_locked());
    assert_eq!(last_lock(&f), Some("session_watch_lost"));
    wait_until(
        "active again after the restart",
        Duration::from_secs(10),
        || {
            let s = status(&f);
            s["sessionLock"]["state"] == "active" && s["sessionLock"]["restarts"] == 1
        },
    );
}

#[test]
fn a_never_ready_helper_locks_nothing() {
    // An SSH start: the helper never reaches `ready`, so the broker starts unavailable and locks nothing.
    let (f, _token) = unlocked();
    let (dir, _) = helper_dir("read x");
    install_helper(&f, dir.path(), quick(150, 30_000));
    assert_eq!(status(&f)["sessionLock"]["reason"], "helper_starting");
    wait_until("helper_exited", Duration::from_secs(10), || {
        status(&f)["sessionLock"]["reason"] == "helper_exited"
    });
    assert!(!f.state.is_locked());
    assert_eq!(last_lock(&f), None);
}

#[test]
fn a_helper_outside_the_brokers_directory_is_not_started() {
    let (f, _token) = unlocked();
    let broker_dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let ran = elsewhere.path().join("ran");
    let body = format!(": > '{}'\necho '{READY_ALL}'\nread x", ran.display());
    let outside = write_script(elsewhere.path(), HELPER_NAME, &body);

    // Named directly, from outside the broker's directory.
    let observer = HelperObserver::new(
        outside.clone(),
        broker_dir.path().to_path_buf(),
        quick(150, 150),
    );
    assert_eq!(
        session_watch::install(&f.state, Box::new(observer)),
        WatchState::Unavailable {
            reason: "helper_untrusted"
        }
    );
    // A symbolic link in the broker's directory that leads outside it.
    std::os::unix::fs::symlink(&outside, broker_dir.path().join(HELPER_NAME)).unwrap();
    assert_eq!(
        install_helper(&f, broker_dir.path(), quick(150, 150)),
        WatchState::Unavailable {
            reason: "helper_untrusted"
        }
    );
    // Nothing there at all.
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        install_helper(&f, empty.path(), quick(150, 150)),
        WatchState::Unavailable {
            reason: "helper_missing"
        }
    );
    // In the right place, but writable by others.
    let (open_dir, open_helper) = helper_dir(&body);
    std::fs::set_permissions(&open_helper, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        install_helper(&f, open_dir.path(), quick(150, 150)),
        WatchState::Unavailable {
            reason: "helper_untrusted"
        }
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(!ran.exists(), "no refused helper was ever run");
    assert_eq!(status(&f)["sessionLock"]["reason"], "helper_untrusted");
    assert!(
        !f.state.is_locked(),
        "a refused helper locks nothing by itself"
    );
}

#[test]
fn the_helper_gets_nothing_but_the_sleep_ack() {
    let (f, token) = unlocked();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("stdin.log");
    let facts = dir.path().join("facts.txt");
    write_script(
        dir.path(),
        HELPER_NAME,
        &format!(
            "echo \"$#|${{HOME:-unset}}|${{CREDMGR_VAULT_DIR:-unset}}|$(pwd)\" > '{facts}'\n\
             echo '{READY_ALL}'\n\
             echo '{{\"event\":\"will_sleep\",\"seq\":7}}'\n\
             while read line; do echo \"$line\" >> '{log}'; done",
            facts = facts.display(),
            log = log.display()
        ),
    );
    install_helper(&f, dir.path(), quick(30_000, 30_000));
    wait_until("the ack", Duration::from_secs(10), || {
        std::fs::read_to_string(&log).is_ok_and(|s| s.contains('\n'))
    });
    assert!(f.state.is_locked());
    assert_eq!(last_lock(&f), Some("sleep"));
    // Unlock and use the vault while the helper runs: none of it may reach the helper.
    send(
        &f,
        None,
        None,
        "vault.unlock",
        json!({ "passphrase": PASSPHRASE }),
    )
    .expect("unlock");
    let _ = send(
        &f,
        None,
        Some(&token),
        "entry.list",
        json!({ "node": "global" }),
    );
    std::thread::sleep(Duration::from_millis(200));
    let got = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        got, "{\"ack\":7}\n",
        "stdin carries the ack and nothing else"
    );
    assert!(!got.contains(PASSPHRASE));
    let facts = std::fs::read_to_string(&facts).unwrap();
    assert_eq!(
        facts.trim(),
        "0|unset|unset|/",
        "no arguments, an empty environment, `/` as its folder"
    );
}
