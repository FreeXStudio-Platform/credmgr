//! The start-up probe (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §3.5 R18, §7.1): a device-key backend that
//! answers but fails its prompt-free self-test is reported `failed` and is not used; the test backend never
//! enrols presence in a release build (R8); and `keystore.status` carries the probe's words (R27).

mod common;

use std::sync::Arc;

use serde_json::json;

use credmgr_keystore::device::{self, DeviceKey, DeviceKeyError};
use credmgr_keystore::probe::Outcome;
use credmgr_keystore::test_software::TestSoftwareDeviceKey;

use common::*;

#[test]
fn a_backend_failing_its_self_test_is_reported_failed_and_unused() {
    let f = empty_broker();
    f.state
        .set_device_key_for_test(Some(Arc::new(TestSoftwareDeviceKey::failing_self_test())));
    // Before the start-up probe has run, nothing is held against the backend.
    assert!(f.state.device_key().is_some());

    let report = f.state.run_startup_probe();
    assert_eq!(report.device_summary(), Outcome::Failed);
    assert_eq!(report.device.len(), 1);
    assert_eq!(report.device[0].backend, "test-software");
    assert_eq!(report.device[0].outcome, Outcome::Failed);
    assert!(
        f.state.device_key().is_none(),
        "a backend that failed its self-test is not used"
    );

    // A working backend in its place is `ok` and used.
    f.state
        .set_device_key_for_test(Some(Arc::new(TestSoftwareDeviceKey::new())));
    let report = f.state.run_startup_probe();
    assert_eq!(report.device_summary(), Outcome::Ok);
    assert!(f.state.device_key().is_some());
}

#[test]
fn test_backend_cannot_enrol_presence_in_a_release_build() {
    let d = TestSoftwareDeviceKey::new();
    let probe = d.probe().unwrap();
    assert!(!probe.production);
    assert!(matches!(
        device::enrolment_allowed(&probe, true),
        Err(DeviceKeyError::Unavailable(_))
    ));
    // In a debug build (local-fast and PR runs) the test backend may enrol.
    assert_eq!(device::enrolment_allowed(&probe, false), Ok(()));
}

#[test]
fn keystore_status_carries_the_probe_and_its_words() {
    let f = created_vault();
    let owner = login(&f);
    f.state
        .set_device_key_for_test(Some(Arc::new(TestSoftwareDeviceKey::failing_self_test())));
    f.state.run_startup_probe();
    let s = send(&f, None, Some(&owner), "keystore.status", json!({})).expect("keystore.status");
    assert_eq!(s["probe"]["device"], "failed");
    assert_eq!(s["probe"]["seal"], "ok");
    assert_eq!(s["probe"]["anchor"], "unavailable");
    assert_eq!(s["downgraded"], json!([]));
    assert_eq!(s["rollback"]["anchor"], json!(null));
    assert_eq!(s["rollback"]["resists"]["folderCopy"], true);
    assert_eq!(s["rollback"]["resists"]["stateFolderRestore"], false);
    assert_eq!(s["rollback"]["resists"]["diskSnapshot"], false);
    for key in ["machineLock", "deviceWrap", "rollback"] {
        assert!(
            s["words"][key].as_str().is_some_and(|w| !w.is_empty()),
            "words.{key}"
        );
    }
    // The pre-X06 members are still there (R27: additive only).
    assert_eq!(s["bound"], false);
    assert_eq!(s["tier"], "off");
    assert_eq!(s["secureEnclave"], false);
}
