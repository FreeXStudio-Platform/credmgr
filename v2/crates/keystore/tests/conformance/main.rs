//! The keystore-backend conformance suite (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §7.1, register rows X06
//! and X13, `docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md` §5.3).
//!
//! One entry, [`run`], takes a harness (the constructor of any backend of one of the three traits) and that
//! trait's list of checks, runs every check against the backend, and returns a [`Report`]. Each check asserts
//! the same behaviour whatever the backend: round trip, wrong-key refusal, an honest capability report, counter
//! monotonicity, and refusal rather than fake presence. A new backend (a TPM through `swtpm` for Linux in 2.1, a
//! Windows backend) adds one harness and one `#[test]` here and nothing else.
//!
//! Run today:
//! * `DeviceKey`: the test backend (`test-software`) on every leg. The Secure Enclave through the unattended
//!   test helper (`target/native/credmgr-presence-test`) only on macOS and only when asked for (it is
//!   `#[ignore]`d: `cargo test -p credmgr-keystore --test conformance -- --ignored`, which `scripts/gates.sh`
//!   does on a Mac); off macOS it is not compiled and its test is reported ignored.
//! * `MachineSeal`: the file tier (ADR-165), on every leg.
//! * `CounterAnchor`: the test backend (`test-file`), on every leg. No production anchor exists (ADR-183).
//!
//! Plus `ms_file_tier_bytes_unchanged` (the file tier's bytes, R9) and `devkey_protocol_vectors`: the helper
//! replies in `tests/vectors/helper_replies.json`, which the desktop shell's own client parses in
//! `apps/desktop/src-tauri/tests/presence_vectors.rs`.
//!
//! **Skips (S26).** A backend that cannot run prints `SKIPPED (<reason>)` and its report says so; it is never
//! reported as `PASS`. A backend skipped for a reason known when the suite is compiled (the Secure Enclave off
//! macOS, or not asked for) is an `#[ignore]`d test whose reason is that same `SKIPPED (<reason>)` text, so the
//! test runner counts it as ignored, not passed. A single check a backend cannot exercise (a second Secure
//! Enclave standing for another machine) prints the same form and is listed as not run in the report. The
//! software backends must run every check: [`Report::complete`] fails their test if any check was skipped.

mod counter_anchor;
mod device_key;
mod machine_seal;
mod vectors;

use std::panic::{catch_unwind, AssertUnwindSafe};

use credmgr_keystore::anchor::{AnchorHandle, Resists, TestAnchorFault, TestFileAnchor};
use credmgr_keystore::device::{DeviceKey, Tier};
use credmgr_keystore::machine_lock::DeviceKey as FileKey;
use credmgr_keystore::machine_seal::{FileMachineSeal, MachineSeal, SealBackend};
use credmgr_keystore::test_software::{TestPrompt, TestSoftwareDeviceKey};

// ---- the entry ------------------------------------------------------------------------------------------

/// What every harness says about its backend, whatever the trait.
pub trait Harness {
    /// The backend's wire name (`BackendId::as_str`, `SealBackend::as_str`, `AnchorBackend::as_str`).
    fn name(&self) -> &'static str;
    /// `Ok` when the backend can run on this machine now; otherwise why not, printed as `SKIPPED (<reason>)`.
    fn ready(&self) -> Result<(), String> {
        Ok(())
    }
}

/// What one check did. A check that fails panics; [`run`] catches it and reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Check {
    /// Every assertion of the check ran and held.
    Ran,
    /// The backend cannot exercise this check; the reason is printed as `SKIPPED (<reason>)`.
    Skipped(String),
}

/// A check that this backend cannot exercise, for the stated reason.
pub fn skipped(reason: &str) -> Check {
    Check::Skipped(reason.to_string())
}

/// One check of a trait's suite, by its name in design 29 §7.1.
pub type Named<H> = (&'static str, fn(&H) -> Check);

/// What [`run`] found for one backend.
#[derive(Debug)]
#[must_use = "a report proves nothing until `conforms` or `complete` looks at it"]
pub struct Report {
    /// `<trait>/<backend>`, for example `device-key/test-software`.
    pub backend: String,
    /// Why the whole backend did not run, when it did not.
    pub not_run: Option<String>,
    pub ran: Vec<&'static str>,
    pub skipped: Vec<(&'static str, String)>,
    pub failed: Vec<(&'static str, String)>,
}

/// The one entry of the suite: run every check in `checks` against the backend `harness` makes.
///
/// Each check runs on its own, so one failing check does not hide the others; a backend that is not
/// [`Harness::ready`] runs nothing and its report says `SKIPPED (<reason>)`.
pub fn run<H: Harness>(suite: &str, harness: &H, checks: &[Named<H>]) -> Report {
    let mut report = Report {
        backend: format!("{suite}/{}", harness.name()),
        not_run: None,
        ran: Vec::new(),
        skipped: Vec::new(),
        failed: Vec::new(),
    };
    if let Err(reason) = harness.ready() {
        eprintln!("conformance {}: SKIPPED ({reason})", report.backend);
        report.not_run = Some(reason);
        return report;
    }
    for &(name, check) in checks {
        match catch_unwind(AssertUnwindSafe(|| check(harness))) {
            Ok(Check::Ran) => {
                eprintln!("conformance {}: {name} ok", report.backend);
                report.ran.push(name);
            }
            Ok(Check::Skipped(reason)) => {
                eprintln!("conformance {}: {name} SKIPPED ({reason})", report.backend);
                report.skipped.push((name, reason));
            }
            Err(panic) => {
                let why = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "a panic without a message".into());
                eprintln!("conformance {}: {name} FAILED: {why}", report.backend);
                report.failed.push((name, why));
            }
        }
    }
    report
}

impl Report {
    /// The backend's line: `PASS (n checks)`, `PASS (n checks run, k SKIPPED)`, `SKIPPED (<reason>)` or `FAIL`.
    pub fn verdict(&self) -> String {
        if let Some(reason) = &self.not_run {
            return format!("SKIPPED ({reason})");
        }
        if !self.failed.is_empty() {
            let names: Vec<&str> = self.failed.iter().map(|(n, _)| *n).collect();
            return format!(
                "FAIL ({} of {} checks: {})",
                self.failed.len(),
                self.ran.len() + self.skipped.len() + self.failed.len(),
                names.join(", ")
            );
        }
        if self.ran.is_empty() {
            return "FAIL (no check ran)".into();
        }
        if self.skipped.is_empty() {
            format!("PASS ({} checks)", self.ran.len())
        } else {
            format!(
                "PASS ({} checks run, {} SKIPPED)",
                self.ran.len(),
                self.skipped.len()
            )
        }
    }

    /// Print the backend's line and fail the test if any check failed, or if a backend that ran ran no check
    /// at all. A backend that did not run is reported `SKIPPED`, never `PASS`, and fails nothing here: see
    /// [`Report::must_run`].
    pub fn conforms(self) -> Self {
        let verdict = self.verdict();
        eprintln!("conformance {}: {verdict}", self.backend);
        assert!(
            self.not_run.is_some() || verdict.starts_with("PASS"),
            "conformance {}: {verdict}",
            self.backend
        );
        self
    }

    /// For a backend someone asked for explicitly: not running at all is a failure, not a skip.
    pub fn must_run(self) -> Self {
        if let Some(reason) = &self.not_run {
            panic!(
                "conformance {}: asked for, but it cannot run here: {reason}",
                self.backend
            );
        }
        self
    }

    /// For the software backends, which stand in for every backend on every leg: every check must run.
    pub fn complete(self) -> Self {
        let this = self.must_run();
        assert!(
            this.skipped.is_empty(),
            "conformance {}: a software backend skipped {:?}; it must exercise every check",
            this.backend,
            this.skipped
        );
        this
    }
}

// ---- DeviceKey ------------------------------------------------------------------------------------------

struct TestSoftwareHarness;

impl Harness for TestSoftwareHarness {
    fn name(&self) -> &'static str {
        credmgr_keystore::device::BackendId::TestSoftware.as_str()
    }
}

impl device_key::DeviceHarness for TestSoftwareHarness {
    type Device = TestSoftwareDeviceKey;
    fn device(&self) -> Self::Device {
        TestSoftwareDeviceKey::new()
    }
    fn other_machine(&self) -> Option<Self::Device> {
        Some(TestSoftwareDeviceKey::new())
    }
    fn absent(&self) -> Option<Box<dyn DeviceKey>> {
        Some(Box::new(TestSoftwareDeviceKey::unavailable()))
    }
    fn production(&self) -> bool {
        false
    }
    fn tier(&self) -> Tier {
        Tier::File
    }
    fn prompts(&self, device: &Self::Device) -> Option<u64> {
        Some(device.prompts())
    }
    fn dismiss_next_prompt(&self, device: &Self::Device, how: TestPrompt) -> bool {
        device.dismiss_next_prompt(how);
        true
    }
}

#[test]
fn device_key_test_software() {
    let _ = run("device-key", &TestSoftwareHarness, &device_key::checks())
        .conforms()
        .complete();
}

/// The real Secure Enclave through the unattended test helper (it signs without a prompt, so this runs
/// unattended at release). macOS only, and only when asked for (`-- --ignored`).
#[cfg(target_os = "macos")]
mod secure_enclave {
    use std::path::{Path, PathBuf};

    use credmgr_keystore::device::{BackendId, DeviceKey, Tier};
    use credmgr_keystore::secure_enclave::{Helper, SecureEnclaveDeviceKey};
    use credmgr_keystore::test_software::TestPrompt;

    use crate::{device_key, Harness};

    pub struct SecureEnclaveTestHelperHarness;

    fn test_helper_path() -> Option<PathBuf> {
        std::env::var_os("CREDMGR_PRESENCE_TEST_HELPER")
            .map(PathBuf::from)
            .or_else(|| {
                let guess = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/native/credmgr-presence-test");
                guess.is_file().then_some(guess)
            })
    }

    impl Harness for SecureEnclaveTestHelperHarness {
        fn name(&self) -> &'static str {
            BackendId::MacosSecureEnclave.as_str()
        }
        fn ready(&self) -> Result<(), String> {
            let Some(path) = test_helper_path() else {
                return Err("the unattended test helper is not built \
                            (v2/native/macos/presence/build.sh) and CREDMGR_PRESENCE_TEST_HELPER is not set"
                    .into());
            };
            match SecureEnclaveDeviceKey::new(Helper::at(path)).probe() {
                Ok(p) if p.available => Ok(()),
                Ok(_) => Err("this Mac has no Secure Enclave".into()),
                Err(e) => Err(format!("the test helper does not answer its probe ({e:?})")),
            }
        }
    }

    impl device_key::DeviceHarness for SecureEnclaveTestHelperHarness {
        type Device = SecureEnclaveDeviceKey;
        fn device(&self) -> Self::Device {
            SecureEnclaveDeviceKey::new(Helper::at(test_helper_path().expect("checked by ready()")))
        }
        fn other_machine(&self) -> Option<Self::Device> {
            // A second helper on the same Mac reaches the same chip.
            None
        }
        fn absent(&self) -> Option<Box<dyn DeviceKey>> {
            // The same backend with its helper gone: what a machine without it gets.
            Some(Box::new(SecureEnclaveDeviceKey::new(Helper::at(
                "/nonexistent/credmgr-presence-test",
            ))))
        }
        fn production(&self) -> bool {
            false
        }
        fn tier(&self) -> Tier {
            Tier::Hardware
        }
        fn prompts(&self, _device: &Self::Device) -> Option<u64> {
            None
        }
        fn dismiss_next_prompt(&self, _device: &Self::Device, _how: TestPrompt) -> bool {
            false
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "SKIPPED (the Secure Enclave run is opt-in: cargo test -p credmgr-keystore --test conformance -- --ignored)"]
fn device_key_macos_secure_enclave() {
    let _ = run(
        "device-key",
        &secure_enclave::SecureEnclaveTestHelperHarness,
        &device_key::checks(),
    )
    .must_run()
    .conforms();
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "SKIPPED (no Secure Enclave: this is not macOS)"]
fn device_key_macos_secure_enclave() {
    panic!("conformance device-key/macos-secure-enclave: SKIPPED (no Secure Enclave: this is not macOS)");
}

// ---- MachineSeal ----------------------------------------------------------------------------------------

/// The file tier: a fresh key per seal, and the same key read back from its file for `ms_key_id_is_stable`.
struct FileSealHarness;

impl Harness for FileSealHarness {
    fn name(&self) -> &'static str {
        SealBackend::File.as_str()
    }
}

impl machine_seal::SealHarness for FileSealHarness {
    fn fresh(&self) -> Box<dyn MachineSeal> {
        Box::new(FileMachineSeal::new(FileKey::generate()))
    }

    fn same_key_twice(&self) -> (Box<dyn MachineSeal>, Box<dyn MachineSeal>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine").join("lock.key");
        let (first, created) = FileMachineSeal::load_or_create(&path).unwrap();
        assert!(created);
        let second = FileMachineSeal::load(&path)
            .unwrap()
            .expect("the key file is there");
        (Box::new(first), Box::new(second))
    }

    fn backend(&self) -> SealBackend {
        SealBackend::File
    }

    fn tier(&self) -> Tier {
        Tier::File
    }
}

#[test]
fn machine_seal_file() {
    let _ = run("machine-seal", &FileSealHarness, &machine_seal::checks())
        .conforms()
        .complete();
}

// ---- CounterAnchor --------------------------------------------------------------------------------------

struct TestFileAnchorHarness;

impl Harness for TestFileAnchorHarness {
    fn name(&self) -> &'static str {
        credmgr_keystore::anchor::AnchorBackend::TestFile.as_str()
    }
}

impl counter_anchor::AnchorHarness for TestFileAnchorHarness {
    type Store = tempfile::TempDir;
    type Anchor = TestFileAnchor;
    fn store(&self) -> Self::Store {
        tempfile::tempdir().unwrap()
    }
    fn open(&self, store: &Self::Store) -> Self::Anchor {
        TestFileAnchor::open(&store.path().join("anchors")).unwrap()
    }
    fn tier(&self) -> Tier {
        Tier::File
    }
    fn resists(&self) -> Resists {
        // A file in the state folder: it survives an older copy of the vault folder put back, and nothing
        // that also restores the state folder or the disk.
        Resists {
            folder_copy: true,
            state_folder_restore: false,
            disk_snapshot: false,
        }
    }
    fn tamper(&self, _store: &Self::Store, anchor: &Self::Anchor, h: &AnchorHandle) -> bool {
        let path = anchor
            .file_of(h)
            .expect("a test-file handle names its file");
        let mut bytes = std::fs::read(&path).unwrap();
        // The value's last byte: a raised counter written by hand, without the key.
        let at = bytes.len() - 32 - 1;
        bytes[at] = bytes[at].wrapping_add(1);
        std::fs::write(&path, bytes).unwrap();
        true
    }
    fn interrupt_next_increment(&self, anchor: &Self::Anchor, after_durable: bool) -> bool {
        anchor.inject_fault(if after_durable {
            TestAnchorFault::AfterRename
        } else {
            TestAnchorFault::BeforeRename
        });
        true
    }
}

#[test]
fn counter_anchor_test_file() {
    let _ = run(
        "counter-anchor",
        &TestFileAnchorHarness,
        &counter_anchor::checks(),
    )
    .conforms()
    .complete();
}

// ---- the entry itself -----------------------------------------------------------------------------------

/// `run` reports a backend that is not ready as `SKIPPED (<reason>)` and never as a pass, reports a failing
/// check without hiding the others, and refuses a ready backend that ran no check; `complete` refuses a
/// software backend that skipped a check.
#[test]
fn run_never_reports_a_skip_or_a_failure_as_a_pass() {
    struct Absent;
    impl Harness for Absent {
        fn name(&self) -> &'static str {
            "absent"
        }
        fn ready(&self) -> Result<(), String> {
            Err("not on this machine".into())
        }
    }
    let checks: [Named<Absent>; 1] = [("never_runs", |_| {
        unreachable!("a skipped backend runs nothing")
    })];
    let r = run("device-key", &Absent, &checks);
    assert_eq!(r.verdict(), "SKIPPED (not on this machine)");
    assert!(r.ran.is_empty() && r.failed.is_empty());
    let r = r.conforms();
    assert!(catch_unwind(AssertUnwindSafe(|| r.must_run())).is_err());

    struct Present;
    impl Harness for Present {
        fn name(&self) -> &'static str {
            "present"
        }
    }
    let checks: [Named<Present>; 3] = [
        ("holds", |_| Check::Ran),
        ("cannot", |_| skipped("no second machine")),
        ("breaks", |_| panic!("a broken backend")),
    ];
    let r = run("device-key", &Present, &checks);
    assert_eq!(r.ran, ["holds"]);
    assert_eq!(r.skipped, [("cannot", "no second machine".to_string())]);
    assert_eq!(r.failed, [("breaks", "a broken backend".to_string())]);
    assert_eq!(r.verdict(), "FAIL (1 of 3 checks: breaks)");
    assert!(catch_unwind(AssertUnwindSafe(|| r.conforms())).is_err());

    let checks: [Named<Present>; 2] = [("holds", |_| Check::Ran), ("cannot", |_| skipped("why"))];
    let r = run("device-key", &Present, &checks);
    assert_eq!(r.verdict(), "PASS (1 checks run, 1 SKIPPED)");
    assert!(catch_unwind(AssertUnwindSafe(|| r.complete())).is_err());

    let checks: [Named<Present>; 1] = [("cannot", |_| skipped("why"))];
    let r = run("device-key", &Present, &checks);
    assert_eq!(r.verdict(), "FAIL (no check ran)");
    assert!(
        catch_unwind(AssertUnwindSafe(|| r.conforms())).is_err(),
        "a ready backend that ran no check has not passed"
    );
}
