//! `DeviceKey` conformance (§7.1). Every check takes a harness and answers [`Check`]; [`checks`] lists them for
//! [`crate::run`]. A check the backend cannot exercise (another machine for the Secure Enclave) answers
//! `Skipped` with its reason instead of passing vacuously.

use credmgr_keystore::device::{DeviceKey, DeviceKeyError, KeyHandle, KeyPurpose, Tier};
use credmgr_keystore::test_software::{TestPrompt, TestSoftwareDeviceKey};
use secrecy::ExposeSecret;

use crate::{skipped, Check, Harness, Named};

/// How a backend under test is made and observed.
pub trait DeviceHarness: Harness {
    type Device: DeviceKey;
    /// A backend instance. Called only when [`Harness::ready`] said yes.
    fn device(&self) -> Self::Device;
    /// Whether the probe should say `production`.
    fn production(&self) -> bool;
    /// The tier the probe should name.
    fn tier(&self) -> Tier;
    /// An instance standing for another machine, or `None` when the harness cannot make one (the Secure Enclave:
    /// a second helper on the same Mac reaches the same chip).
    fn other_machine(&self) -> Option<Self::Device>;
    /// The same backend on a machine where its chip, helper or service is not there, or `None` when the harness
    /// cannot arrange that.
    fn absent(&self) -> Option<Box<dyn DeviceKey>>;
    /// The prompts `device` has shown so far, or `None` when the harness cannot observe them.
    fn prompts(&self, device: &Self::Device) -> Option<u64>;
    /// Make the next prompt on `device` answer as dismissed or timed out; `false` when that cannot be arranged.
    fn dismiss_next_prompt(&self, device: &Self::Device, how: TestPrompt) -> bool;
}

/// Every `DeviceKey` check, in the order of design 29 §7.1 (`devkey_protocol_vectors` is its own test, in
/// `vectors.rs`), then `dk_absent_backend_refuses`.
pub fn checks<H: DeviceHarness>() -> Vec<Named<H>> {
    vec![
        ("dk_probe_never_prompts", dk_probe_never_prompts::<H>),
        ("dk_probe_is_honest", dk_probe_is_honest::<H>),
        (
            "dk_enrol_returns_a_valid_point",
            dk_enrol_returns_a_valid_point::<H>,
        ),
        (
            "dk_sign_verifies_with_core",
            dk_sign_verifies_with_core::<H>,
        ),
        ("dk_ecdh_matches_ephemeral", dk_ecdh_matches_ephemeral::<H>),
        ("dk_ephemeral_is_fresh", dk_ephemeral_is_fresh::<H>),
        (
            "dk_foreign_handle_is_refused",
            dk_foreign_handle_is_refused::<H>,
        ),
        (
            "dk_corrupt_handle_is_refused",
            dk_corrupt_handle_is_refused::<H>,
        ),
        (
            "dk_cancel_maps_to_cancelled",
            dk_cancel_maps_to_cancelled::<H>,
        ),
        (
            "dk_unsupported_purpose_is_refused",
            dk_unsupported_purpose_is_refused::<H>,
        ),
        ("dk_debug_leaks_nothing", dk_debug_leaks_nothing::<H>),
        ("dk_absent_backend_refuses", dk_absent_backend_refuses::<H>),
    ]
}

/// Why a check that needs at least one key purpose did not run.
const NO_PURPOSE: &str = "this backend offers no key purpose to enrol";

fn digest(byte: u8) -> [u8; 32] {
    [byte; 32]
}

pub fn dk_probe_never_prompts<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let before = h.prompts(&d);
    let p = d.probe().unwrap();
    assert_eq!(p.backend, d.backend());
    assert!(!p.backend.as_str().is_empty());
    let mut public = None;
    for purpose in p.purposes.clone() {
        public = Some(d.enrol(purpose).unwrap().public);
    }
    if let Some(public) = public {
        d.ephemeral(&public).unwrap();
    }
    assert_eq!(
        h.prompts(&d),
        before,
        "probe, enrol and ephemeral never prompt (R4)"
    );
    Check::Ran
}

pub fn dk_probe_is_honest<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let p = d.probe().unwrap();
    assert_eq!(p.production, h.production());
    assert_eq!(p.tier, h.tier());
    assert!(p.available);
    Check::Ran
}

pub fn dk_enrol_returns_a_valid_point<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let purposes = d.probe().unwrap().purposes;
    if purposes.is_empty() {
        return skipped(NO_PURPOSE);
    }
    for purpose in purposes {
        let a = d.enrol(purpose).unwrap();
        let b = d.enrol(purpose).unwrap();
        for e in [&a, &b] {
            assert_eq!(e.public.as_bytes().len(), 65);
            assert_eq!(e.public.as_bytes()[0], 0x04, "uncompressed");
            assert!(
                p256::PublicKey::from_sec1_bytes(e.public.as_bytes()).is_ok(),
                "on the curve"
            );
            assert_eq!(e.handle.backend, d.backend());
        }
        assert_ne!(a.public, b.public, "two enrolments give two keys");
        assert_ne!(a.handle, b.handle);
    }
    Check::Ran
}

pub fn dk_sign_verifies_with_core<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    if !d.probe().unwrap().purposes.contains(&KeyPurpose::Presence) {
        return skipped("this backend offers no presence key");
    }
    let k = d.enrol(KeyPurpose::Presence).unwrap();
    let sig = d.sign(&k.handle, &digest(1), "conformance").unwrap();
    assert_eq!(
        credmgr_core::presence::verify(k.public.as_bytes(), &digest(1), &sig),
        Ok(())
    );
    assert!(credmgr_core::presence::verify(k.public.as_bytes(), &digest(2), &sig).is_err());
    Check::Ran
}

pub fn dk_ecdh_matches_ephemeral<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let mut agreed = false;
    for purpose in [KeyPurpose::Wrap, KeyPurpose::MachineSeal] {
        if !d.probe().unwrap().purposes.contains(&purpose) {
            continue;
        }
        agreed = true;
        let k = d.enrol(purpose).unwrap();
        let (eph, sender) = d.ephemeral(&k.public).unwrap();
        let receiver = d.ecdh(&k.handle, &eph, "conformance").unwrap();
        assert_eq!(sender.expose_secret(), receiver.expose_secret());
        // And the whole Touch ID wrap over it.
        let root = [0x6bu8; 32];
        let sealed = credmgr_keystore::device::seal_root(&d, &k.public, &root).unwrap();
        let back = credmgr_keystore::device::open_root(&d, &k.handle, &sealed, "conformance")
            .unwrap()
            .expect("the wrap opens with its own key");
        assert_eq!(back.expose_secret(), &root);
    }
    if agreed {
        Check::Ran
    } else {
        skipped("this backend offers no key-agreement key (wrap or machine seal)")
    }
}

pub fn dk_ephemeral_is_fresh<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let Some(&purpose) = d.probe().unwrap().purposes.first() else {
        return skipped(NO_PURPOSE);
    };
    let peer = d.enrol(purpose).unwrap().public;
    let (p1, s1) = d.ephemeral(&peer).unwrap();
    let (p2, s2) = d.ephemeral(&peer).unwrap();
    assert_ne!(p1, p2);
    assert_ne!(s1.expose_secret(), s2.expose_secret());
    Check::Ran
}

pub fn dk_foreign_handle_is_refused<H: DeviceHarness>(h: &H) -> Check {
    let a = h.device();
    let Some(b) = h.other_machine() else {
        return skipped("this harness cannot stand in another machine");
    };
    let purposes = a.probe().unwrap().purposes;
    if purposes.is_empty() {
        return skipped(NO_PURPOSE);
    }
    for purpose in purposes {
        let k = a.enrol(purpose).unwrap();
        let peer = a.enrol(purpose).unwrap().public;
        let err = match purpose {
            KeyPurpose::Presence => b.sign(&k.handle, &digest(3), "x").map(|_| ()).unwrap_err(),
            _ => b.ecdh(&k.handle, &peer, "x").map(|_| ()).unwrap_err(),
        };
        // Either answer is a refusal, never a panic.
        assert!(
            matches!(
                err,
                DeviceKeyError::WrongDevice | DeviceKeyError::Malformed(_)
            ),
            "{err:?}"
        );
    }
    Check::Ran
}

pub fn dk_corrupt_handle_is_refused<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let purposes = d.probe().unwrap().purposes;
    if purposes.is_empty() {
        return skipped(NO_PURPOSE);
    }
    for purpose in purposes {
        let k = d.enrol(purpose).unwrap();
        let peer = d.enrol(purpose).unwrap().public;
        let mut handles = Vec::new();
        for i in 0..k.handle.blob.len() {
            let mut blob = k.handle.blob.clone();
            blob[i] ^= 0x80;
            handles.push(blob);
        }
        for len in [0, 1, k.handle.blob.len() / 2, k.handle.blob.len() - 1] {
            handles.push(k.handle.blob[..len].to_vec());
        }
        for blob in handles {
            let bad = KeyHandle {
                backend: k.handle.backend,
                blob,
            };
            // Refused, or still this very key: macOS does not authenticate every byte of its blob (seen on 27.3), and a byte it
            // ignores does no harm. What may never happen is another key answering.
            let safe = match purpose {
                KeyPurpose::Presence => match d.sign(&bad, &digest(4), "x") {
                    Err(_) => true,
                    Ok(sig) => {
                        credmgr_core::presence::verify(k.public.as_bytes(), &digest(4), &sig)
                            .is_ok()
                    }
                },
                _ => match d.ecdh(&bad, &peer, "x") {
                    Err(_) => true,
                    Ok(got) => {
                        got.expose_secret()
                            == d.ecdh(&k.handle, &peer, "x").unwrap().expose_secret()
                    }
                },
            };
            assert!(safe, "a corrupt handle opened another key");
        }
    }
    Check::Ran
}

pub fn dk_cancel_maps_to_cancelled<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let purposes = d.probe().unwrap().purposes;
    if !purposes.contains(&KeyPurpose::Presence) && !purposes.contains(&KeyPurpose::Wrap) {
        return skipped("this backend offers no key that prompts (presence or wrap)");
    }
    for how in [TestPrompt::Dismiss, TestPrompt::TimeOut] {
        for purpose in [KeyPurpose::Presence, KeyPurpose::Wrap] {
            if !purposes.contains(&purpose) {
                continue;
            }
            let k = d.enrol(purpose).unwrap();
            if !h.dismiss_next_prompt(&d, how) {
                return skipped("this backend cannot arrange a dismissed prompt unattended");
            }
            let err = match purpose {
                KeyPurpose::Presence => d.sign(&k.handle, &digest(5), "x").map(|_| ()),
                _ => d.ecdh(&k.handle, &k.public, "x").map(|_| ()),
            }
            .unwrap_err();
            assert_eq!(err, DeviceKeyError::Cancelled, "{how:?} on {purpose:?}");
        }
    }
    Check::Ran
}

pub fn dk_unsupported_purpose_is_refused<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let offered = d.probe().unwrap().purposes;
    let mut refused = 0;
    for purpose in [
        KeyPurpose::Presence,
        KeyPurpose::Wrap,
        KeyPurpose::MachineSeal,
    ] {
        if offered.contains(&purpose) {
            continue;
        }
        assert!(
            matches!(d.enrol(purpose), Err(DeviceKeyError::Unsupported(_))),
            "{purpose:?} is not offered and must be refused"
        );
        refused += 1;
    }
    if refused == 0 {
        return skipped("this backend offers every purpose, so none can be refused");
    }
    Check::Ran
}

pub fn dk_debug_leaks_nothing<H: DeviceHarness>(h: &H) -> Check {
    let d = h.device();
    let Some(&purpose) = d.probe().unwrap().purposes.first() else {
        return skipped(NO_PURPOSE);
    };
    let k = d.enrol(purpose).unwrap();
    let (_, secret) = d.ephemeral(&k.public).unwrap();
    let blob_hex: String = k.handle.blob.iter().map(|b| format!("{b:02x}")).collect();
    let secret_hex: String = secret
        .expose_secret()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let texts = [
        format!("{:?}", k.handle),
        format!("{k:?}"),
        format!("{secret:?}"),
        format!("{:?}", DeviceKeyError::Malformed("a handle".into())),
    ];
    for text in texts {
        let lower = text.to_lowercase().replace([' ', ','], "");
        assert!(
            !lower.contains(&blob_hex[..16.min(blob_hex.len())]),
            "{text}"
        );
        assert!(!lower.contains(&secret_hex[..16]), "{text}");
        let blob_dec = format!("{:?}", &k.handle.blob[..4.min(k.handle.blob.len())]);
        assert!(!text.contains(&blob_dec[1..blob_dec.len() - 1]), "{text}");
    }
    Check::Ran
}

/// Refusal rather than fake presence: the backend on a machine where its chip, helper or service is gone says
/// so in its probe and refuses every operation. It never answers with a key, a signature or a shared secret made
/// up in place of the missing one, and never claims a purpose it cannot serve.
pub fn dk_absent_backend_refuses<H: DeviceHarness>(h: &H) -> Check {
    let Some(gone) = h.absent() else {
        return skipped("this harness cannot take the backend away");
    };
    let present = h.device();
    assert_eq!(
        gone.backend(),
        present.backend(),
        "the same backend, absent"
    );
    match gone.probe() {
        Ok(p) => {
            assert!(!p.available, "an absent backend reports itself unavailable");
            assert!(
                p.purposes.is_empty(),
                "an absent backend offers no purpose: {:?}",
                p.purposes
            );
            assert_eq!(p.backend, gone.backend());
        }
        Err(e) => assert!(matches!(e, DeviceKeyError::Unavailable(_)), "{e:?}"),
    }
    for purpose in [
        KeyPurpose::Presence,
        KeyPurpose::Wrap,
        KeyPurpose::MachineSeal,
    ] {
        match gone.enrol(purpose) {
            Ok(_) => panic!("an absent backend enrolled a {purpose:?} key"),
            Err(e) => assert!(
                matches!(
                    e,
                    DeviceKeyError::Unavailable(_) | DeviceKeyError::Unsupported(_)
                ),
                "{purpose:?}: {e:?}"
            ),
        }
    }
    // A real peer point and handles shaped like this backend's own: still nothing but refusals.
    let peer = TestSoftwareDeviceKey::new()
        .enrol(KeyPurpose::Wrap)
        .unwrap()
        .public;
    match gone.ephemeral(&peer) {
        Ok(_) => panic!("an absent backend made up a shared secret"),
        Err(e) => assert!(matches!(e, DeviceKeyError::Unavailable(_)), "{e:?}"),
    }
    let mut handles = vec![KeyHandle {
        backend: gone.backend(),
        blob: vec![0x42; 32],
    }];
    for purpose in present.probe().unwrap().purposes {
        handles.push(present.enrol(purpose).unwrap().handle);
    }
    for handle in handles {
        assert!(
            gone.sign(&handle, &digest(6), "x").is_err(),
            "an absent backend signed"
        );
        assert!(
            gone.ecdh(&handle, &peer, "x").is_err(),
            "an absent backend agreed a key"
        );
    }
    Check::Ran
}
