//! The start-up probe (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §3.5 R18): what this machine can do now, found
//! once at broker start before it listens, never prompting.
//!
//! For each device-key backend: `probe()`, then a prompt-free self-test (`ephemeral` against a fixed point twice:
//! two different public points and two different shared secrets). A backend that answers but fails its self-test is
//! `failed`, not degraded, and is not used. For the machine seal: the file tier's key, when there is one, seals and
//! opens 32 random bytes. For counter anchors: availability only (creating one is an owner action, R19).
//!
//! The report holds backend names and outcome words only (ADR-159): it goes to the diagnostic log and to
//! `keystore.status`, never to the vault.

use rand_core::{OsRng, RngCore};
use secrecy::ExposeSecret;

use crate::anchor::CounterAnchor;
use crate::device::{DeviceKey, DeviceKeyError, DeviceProbe, PublicKey, Tier};
use crate::machine_seal::{MachineSeal, SealBackend, SealError};

/// One backend's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Found and working.
    Ok,
    /// Found, but it failed its self-test: reported, and not used.
    Failed,
    /// Not on this machine now.
    Unavailable,
}

impl Outcome {
    /// The wire word (`keystore.status` `probe.*`, `credmgr_core::keystore_words::PROBE_WORDS`).
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Failed => "failed",
            Outcome::Unavailable => "unavailable",
        }
    }
}

/// One backend in the report: its wire name, its tier when it answered, and its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub backend: &'static str,
    pub tier: Option<Tier>,
    pub outcome: Outcome,
}

/// `ProbeReport { device, seal, anchor }` (R18 step 4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeReport {
    pub device: Vec<Entry>,
    pub seal: Vec<Entry>,
    pub anchor: Vec<Entry>,
}

fn summary(entries: &[Entry]) -> Outcome {
    if entries.iter().any(|e| e.outcome == Outcome::Ok) {
        Outcome::Ok
    } else if entries.iter().any(|e| e.outcome == Outcome::Failed) {
        Outcome::Failed
    } else {
        Outcome::Unavailable
    }
}

impl ProbeReport {
    /// One word for the device keys: `ok` when one works, else `failed` when one failed, else `unavailable`.
    pub fn device_summary(&self) -> Outcome {
        summary(&self.device)
    }

    pub fn seal_summary(&self) -> Outcome {
        summary(&self.seal)
    }

    pub fn anchor_summary(&self) -> Outcome {
        summary(&self.anchor)
    }

    /// The first device-key backend that works, if any.
    pub fn usable_device(&self) -> Option<&Entry> {
        self.device.iter().find(|e| e.outcome == Outcome::Ok)
    }

    /// Whether the backend named `backend` may be used: not when it failed its self-test (R18 step 2).
    pub fn device_may_be_used(&self, backend: &str) -> bool {
        !self
            .device
            .iter()
            .any(|e| e.backend == backend && e.outcome == Outcome::Failed)
    }
}

/// The point the self-test does its ephemeral ECDH against: the P-256 base point `G`, a public constant (any
/// valid point would do; no key of anyone's is involved).
pub fn self_test_point() -> PublicKey {
    const G: [u8; 65] = [
        0x04, // uncompressed
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, //
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
        0x96, //
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, //
        0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
        0xf5, //
    ];
    PublicKey(G)
}

fn self_test(device: &dyn DeviceKey) -> bool {
    let point = self_test_point();
    let (Ok((p1, s1)), Ok((p2, s2))) = (device.ephemeral(&point), device.ephemeral(&point)) else {
        return false;
    };
    p1 != p2
        && s1.expose_secret() != s2.expose_secret()
        && p256::PublicKey::from_sec1_bytes(p1.as_bytes()).is_ok()
        && p256::PublicKey::from_sec1_bytes(p2.as_bytes()).is_ok()
}

/// Probe one device-key backend (R18 steps 1–2). Never prompts: `probe` and `ephemeral` never do (R4).
pub fn probe_device(device: &dyn DeviceKey) -> Entry {
    let backend = device.backend().as_str();
    let probe: Result<DeviceProbe, DeviceKeyError> = device.probe();
    match probe {
        Err(DeviceKeyError::Unavailable(_)) => Entry {
            backend,
            tier: None,
            outcome: Outcome::Unavailable,
        },
        Err(_) => Entry {
            backend,
            tier: None,
            outcome: Outcome::Failed,
        },
        Ok(p) if !p.available => Entry {
            backend,
            tier: Some(p.tier),
            outcome: Outcome::Unavailable,
        },
        Ok(p) => Entry {
            backend,
            tier: Some(p.tier),
            outcome: if self_test(device) {
                Outcome::Ok
            } else {
                Outcome::Failed
            },
        },
    }
}

/// Probe one machine-seal backend from the result of loading its key. No key yet is `ok` for a backend that
/// makes its key at bind (the file tier); a key that is there seals and opens 32 random bytes.
pub fn probe_seal(
    backend: SealBackend,
    tier: Tier,
    loaded: Result<Option<&dyn MachineSeal>, &SealError>,
) -> Entry {
    let outcome = match loaded {
        Ok(None) => Outcome::Ok,
        Ok(Some(seal)) => {
            let mut plain = [0u8; 32];
            OsRng.fill_bytes(&mut plain);
            let round_trip = seal
                .seal(&plain, b"credmgr/v2/probe")
                .and_then(|sealed| seal.open(&sealed, b"credmgr/v2/probe"));
            match round_trip {
                Ok(back) if back[..] == plain[..] => Outcome::Ok,
                _ => Outcome::Failed,
            }
        }
        Err(SealError::Unavailable(_)) => Outcome::Unavailable,
        Err(_) => Outcome::Failed,
    };
    Entry {
        backend: backend.as_str(),
        tier: Some(tier),
        outcome,
    }
}

/// Probe one counter-anchor backend: availability only (R18 step 3).
pub fn probe_anchor(anchor: &dyn CounterAnchor) -> Entry {
    Entry {
        backend: anchor.backend().as_str(),
        tier: Some(anchor.tier()),
        outcome: Outcome::Ok,
    }
}

#[cfg(all(test, feature = "test-utils"))]
mod tests {
    use super::*;
    use crate::test_software::TestSoftwareDeviceKey;

    #[test]
    fn the_self_test_point_is_on_the_curve() {
        assert!(p256::PublicKey::from_sec1_bytes(self_test_point().as_bytes()).is_ok());
    }

    #[test]
    fn a_working_backend_is_ok_and_a_repeating_one_failed() {
        let ok = probe_device(&TestSoftwareDeviceKey::new());
        assert_eq!(ok.outcome, Outcome::Ok);
        assert_eq!(ok.backend, "test-software");
        let bad = probe_device(&TestSoftwareDeviceKey::failing_self_test());
        assert_eq!(bad.outcome, Outcome::Failed);
        let report = ProbeReport {
            device: vec![bad],
            ..ProbeReport::default()
        };
        assert_eq!(report.device_summary(), Outcome::Failed);
        assert!(!report.device_may_be_used("test-software"));
        assert!(report.device_may_be_used("macos-secure-enclave"));
        assert_eq!(
            ProbeReport::default().anchor_summary(),
            Outcome::Unavailable
        );
    }
}
