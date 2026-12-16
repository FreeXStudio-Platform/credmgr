//! `CounterAnchor` conformance (§7.1): `ca_reports_tier_and_resists`, `ca_create_then_read`,
//! `ca_increment_by_one`, `ca_stale_expected_is_mismatch_and_changes_nothing`, `ca_never_decreases`,
//! `ca_persists_across_instances`, `ca_two_vaults_are_independent`, `ca_destroy_then_not_found`,
//! `ca_foreign_handle_is_not_found`, `ca_file_tamper_detected`, `ca_interrupted_increment_is_old_or_new`, listed
//! by [`checks`] for [`crate::run`].

use credmgr_keystore::anchor::{AnchorBackend, AnchorError, AnchorHandle, CounterAnchor, Resists};
use credmgr_keystore::Tier;

use crate::{skipped, Check, Harness, Named};

/// One storage place for anchors (a directory, a TPM), and the backend over it.
pub trait AnchorHarness: Harness {
    type Store;
    type Anchor: CounterAnchor;
    /// A fresh, empty storage place. Called only when [`Harness::ready`] said yes.
    fn store(&self) -> Self::Store;
    /// A new backend instance over `store` (as after a broker restart).
    fn open(&self, store: &Self::Store) -> Self::Anchor;
    /// The tier the backend should name.
    fn tier(&self) -> Tier;
    /// Which rollbacks the backend should say it survives.
    fn resists(&self) -> Resists;
    /// Change the stored counter of `h` behind the backend's back; `false` when the harness cannot.
    fn tamper(&self, store: &Self::Store, anchor: &Self::Anchor, h: &AnchorHandle) -> bool;
    /// Make the next `increment` on `anchor` stop as if the process died, before (`false`) or after (`true`) the
    /// new value is durable; `false` when the harness cannot inject that fault.
    fn interrupt_next_increment(&self, anchor: &Self::Anchor, after_durable: bool) -> bool;
}

/// Every `CounterAnchor` check.
pub fn checks<H: AnchorHarness>() -> Vec<Named<H>> {
    vec![
        (
            "ca_reports_tier_and_resists",
            ca_reports_tier_and_resists::<H>,
        ),
        ("ca_create_then_read", ca_create_then_read::<H>),
        ("ca_increment_by_one", ca_increment_by_one::<H>),
        (
            "ca_stale_expected_is_mismatch_and_changes_nothing",
            ca_stale_expected_is_mismatch_and_changes_nothing::<H>,
        ),
        ("ca_never_decreases", ca_never_decreases::<H>),
        (
            "ca_persists_across_instances",
            ca_persists_across_instances::<H>,
        ),
        (
            "ca_two_vaults_are_independent",
            ca_two_vaults_are_independent::<H>,
        ),
        ("ca_destroy_then_not_found", ca_destroy_then_not_found::<H>),
        (
            "ca_foreign_handle_is_not_found",
            ca_foreign_handle_is_not_found::<H>,
        ),
        ("ca_file_tamper_detected", ca_file_tamper_detected::<H>),
        (
            "ca_interrupted_increment_is_old_or_new",
            ca_interrupted_increment_is_old_or_new::<H>,
        ),
    ]
}

/// An honest capability report: the tier and the rollbacks it survives are the ones this backend has (what the
/// person is told, design 29 §3.8), and the backend's wire name reads back as itself.
pub fn ca_reports_tier_and_resists<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    assert_eq!(a.tier(), AnchorHarness::tier(h));
    assert_eq!(a.resists(), AnchorHarness::resists(h));
    assert_eq!(a.backend().as_str(), h.name());
    assert_eq!(
        AnchorBackend::parse(a.backend().as_str()),
        Some(a.backend())
    );
    // A file tier cannot claim to survive what restores its own file.
    if a.tier() == Tier::File {
        assert!(!a.resists().state_folder_restore && !a.resists().disk_snapshot);
    }
    Check::Ran
}

pub fn ca_create_then_read<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    assert_eq!(a.find("vault-a").unwrap(), None);
    let (handle, start) = a.create("vault-a").unwrap();
    assert_eq!(handle.backend, a.backend());
    assert_eq!(a.read(&handle).unwrap(), start);
    assert_eq!(a.find("vault-a").unwrap(), Some(handle));
    Check::Ran
}

pub fn ca_increment_by_one<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    let (handle, start) = a.create("vault-a").unwrap();
    assert_eq!(a.increment(&handle, start).unwrap(), start + 1);
    assert_eq!(a.read(&handle).unwrap(), start + 1);
    assert_eq!(a.increment(&handle, start + 1).unwrap(), start + 2);
    assert_eq!(a.read(&handle).unwrap(), start + 2);
    Check::Ran
}

pub fn ca_stale_expected_is_mismatch_and_changes_nothing<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    let (handle, start) = a.create("vault-a").unwrap();
    a.increment(&handle, start).unwrap();
    for stale in [start, start + 2, 0, u64::MAX] {
        if stale == start + 1 {
            continue;
        }
        assert_eq!(
            a.increment(&handle, stale).unwrap_err(),
            AnchorError::Mismatch { current: start + 1 }
        );
        assert_eq!(
            a.read(&handle).unwrap(),
            start + 1,
            "a mismatch changes nothing"
        );
    }
    Check::Ran
}

/// A small deterministic generator, so the property run is the same on every machine and needs no crate.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

pub fn ca_never_decreases<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let mut a = h.open(&store);
    let (handle, start) = a.create("vault-a").unwrap();
    let mut model = start;
    let mut seen = start;
    for seed in 1..=8u64 {
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15 ^ seed);
        for _ in 0..40 {
            match rng.next() % 4 {
                // The right expectation.
                0 => {
                    model = a.increment(&handle, model).unwrap();
                }
                // A wrong one, below or above.
                1 => {
                    let off = 1 + rng.next() % 3;
                    let wrong = if rng.next() & 1 == 0 {
                        model.saturating_sub(off)
                    } else {
                        model + off
                    };
                    if wrong != model {
                        assert_eq!(
                            a.increment(&handle, wrong).unwrap_err(),
                            AnchorError::Mismatch { current: model }
                        );
                    }
                }
                // A restart.
                2 => a = h.open(&store),
                _ => {}
            }
            let now = a.read(&handle).unwrap();
            assert_eq!(now, model);
            assert!(now >= seen, "the anchor went down from {seen} to {now}");
            seen = now;
        }
    }
    Check::Ran
}

pub fn ca_persists_across_instances<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let (handle, start) = {
        let a = h.open(&store);
        let (handle, start) = a.create("vault-a").unwrap();
        a.increment(&handle, start).unwrap();
        (handle, start)
    };
    let b = h.open(&store);
    assert_eq!(b.find("vault-a").unwrap(), Some(handle.clone()));
    assert_eq!(b.read(&handle).unwrap(), start + 1);
    Check::Ran
}

pub fn ca_two_vaults_are_independent<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    let (one, s1) = a.create("vault-one").unwrap();
    let (two, s2) = a.create("vault-two").unwrap();
    assert_ne!(one, two);
    a.increment(&one, s1).unwrap();
    a.increment(&one, s1 + 1).unwrap();
    assert_eq!(a.read(&two).unwrap(), s2);
    a.destroy(&two).unwrap();
    assert_eq!(a.read(&one).unwrap(), s1 + 2);
    assert_eq!(a.find("vault-one").unwrap(), Some(one));
    Check::Ran
}

pub fn ca_destroy_then_not_found<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    let (handle, start) = a.create("vault-a").unwrap();
    a.destroy(&handle).unwrap();
    assert_eq!(a.find("vault-a").unwrap(), None);
    assert_eq!(a.read(&handle).unwrap_err(), AnchorError::NotFound);
    assert_eq!(
        a.increment(&handle, start).unwrap_err(),
        AnchorError::NotFound
    );
    // A new anchor for the same vault (recovery re-creates one, ADR-183) is a different anchor: the old handle
    // stays dead.
    let (again, _) = a.create("vault-a").unwrap();
    assert_ne!(again, handle);
    assert_eq!(a.read(&handle).unwrap_err(), AnchorError::NotFound);
    Check::Ran
}

/// Refusal rather than a made-up counter: a handle this store never made (another machine's, or another state
/// folder's) is `NotFound` for read, increment and destroy, never a value; and the other store is untouched.
pub fn ca_foreign_handle_is_not_found<H: AnchorHarness>(h: &H) -> Check {
    let (here, there) = (h.store(), h.store());
    let a = h.open(&here);
    let b = h.open(&there);
    let (foreign, start) = b.create("vault-a").unwrap();
    assert_eq!(a.find("vault-a").unwrap(), None);
    assert_eq!(a.read(&foreign).unwrap_err(), AnchorError::NotFound);
    assert_eq!(
        a.increment(&foreign, start).unwrap_err(),
        AnchorError::NotFound
    );
    assert_eq!(a.destroy(&foreign).unwrap_err(), AnchorError::NotFound);
    assert_eq!(a.find("vault-a").unwrap(), None, "nothing was created here");
    assert_eq!(
        b.read(&foreign).unwrap(),
        start,
        "and nothing changed there"
    );
    Check::Ran
}

pub fn ca_file_tamper_detected<H: AnchorHarness>(h: &H) -> Check {
    let store = h.store();
    let a = h.open(&store);
    let (handle, _) = a.create("vault-a").unwrap();
    if !h.tamper(&store, &a, &handle) {
        return skipped("this backend's counter cannot be edited from outside");
    }
    assert_eq!(a.read(&handle).unwrap_err(), AnchorError::Tampered);
    assert_eq!(
        h.open(&store).read(&handle).unwrap_err(),
        AnchorError::Tampered
    );
    Check::Ran
}

pub fn ca_interrupted_increment_is_old_or_new<H: AnchorHarness>(h: &H) -> Check {
    for after_durable in [false, true] {
        let store = h.store();
        let a = h.open(&store);
        let (handle, start) = a.create("vault-a").unwrap();
        if !h.interrupt_next_increment(&a, after_durable) {
            return skipped("this harness cannot inject a fault");
        }
        assert!(a.increment(&handle, start).is_err());
        let after = h.open(&store).read(&handle).unwrap();
        assert!(
            after == start || after == start + 1,
            "an interrupted increment left {after}, not {start} or {}",
            start + 1
        );
        // And the counter carries on from whichever it is.
        assert_eq!(h.open(&store).increment(&handle, after).unwrap(), after + 1);
    }
    Check::Ran
}
