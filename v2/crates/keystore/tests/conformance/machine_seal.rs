//! `MachineSeal` conformance (§7.1): `ms_reports_backend_and_tier`, `ms_round_trip`, `ms_wrong_aad_fails`,
//! `ms_other_key_fails`, `ms_key_id_is_stable`, `ms_tamper_and_truncation_fail` through [`checks`] and
//! [`crate::run`], and, for the file tier alone, `ms_file_tier_bytes_unchanged`.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use credmgr_keystore::machine_lock::{self, DeviceKey as FileKey, HEADER_LEN, KEY_ID_LEN, MAGIC};
use credmgr_keystore::machine_seal::{FileMachineSeal, MachineSeal, SealBackend, SealError};
use credmgr_keystore::Tier;
use sha2::{Digest, Sha256};

use crate::{Check, Harness, Named};

/// How a backend under test is made.
pub trait SealHarness: Harness {
    /// A seal with a key of its own, never shared with another `fresh()`.
    fn fresh(&self) -> Box<dyn MachineSeal>;
    /// Two instances over the same persisted key (made, then found again the way the broker finds it).
    fn same_key_twice(&self) -> (Box<dyn MachineSeal>, Box<dyn MachineSeal>);
    /// The backend the seal should name.
    fn backend(&self) -> SealBackend;
    /// The tier the seal should name: what the person is told protects the wrap.
    fn tier(&self) -> Tier;
}

/// Every generic `MachineSeal` check.
pub fn checks<H: SealHarness>() -> Vec<Named<H>> {
    vec![
        (
            "ms_reports_backend_and_tier",
            ms_reports_backend_and_tier::<H>,
        ),
        ("ms_round_trip", ms_round_trip::<H>),
        ("ms_wrong_aad_fails", ms_wrong_aad_fails::<H>),
        ("ms_other_key_fails", ms_other_key_fails::<H>),
        ("ms_key_id_is_stable", ms_key_id_is_stable::<H>),
        (
            "ms_tamper_and_truncation_fail",
            ms_tamper_and_truncation_fail::<H>,
        ),
    ]
}

/// A plain passphrase wrap's length: what the broker actually seals.
const PLAIN: [u8; 76] = [0x5a; 76];

/// An honest capability report: the backend and the tier are the ones this backend is, and the backend's wire
/// name reads back as itself (the name the registry records, design 29 §3.6).
pub fn ms_reports_backend_and_tier<H: SealHarness>(h: &H) -> Check {
    let seal = h.fresh();
    assert_eq!(seal.backend(), SealHarness::backend(h));
    assert_eq!(seal.tier(), SealHarness::tier(h));
    assert_eq!(seal.backend().as_str(), h.name());
    assert_eq!(
        SealBackend::parse(seal.backend().as_str()),
        Some(seal.backend())
    );
    Check::Ran
}

pub fn ms_round_trip<H: SealHarness>(h: &H) -> Check {
    let seal = h.fresh();
    for aad in [&b""[..], b"credmgr wrap v2 header"] {
        let sealed = seal.seal(&PLAIN, aad).unwrap();
        assert_ne!(
            &sealed[..],
            &PLAIN[..],
            "the seal must not be the plain bytes"
        );
        assert_eq!(&seal.open(&sealed, aad).unwrap()[..], &PLAIN[..]);
    }
    let a = seal.seal(&PLAIN, b"").unwrap();
    let b = seal.seal(&PLAIN, b"").unwrap();
    assert_ne!(
        a, b,
        "two seals of the same bytes differ (a fresh nonce each time)"
    );
    Check::Ran
}

pub fn ms_wrong_aad_fails<H: SealHarness>(h: &H) -> Check {
    let seal = h.fresh();
    let sealed = seal.seal(&PLAIN, b"one header").unwrap();
    for wrong in [&b"another header"[..], b"", b"one heade"] {
        assert_eq!(seal.open(&sealed, wrong).unwrap_err(), SealError::Damaged);
    }
    Check::Ran
}

pub fn ms_other_key_fails<H: SealHarness>(h: &H) -> Check {
    let (a, b) = (h.fresh(), h.fresh());
    assert_ne!(a.key_id(), b.key_id());
    let sealed = a.seal(&PLAIN, b"").unwrap();
    assert_eq!(b.open(&sealed, b"").unwrap_err(), SealError::WrongKey);
    Check::Ran
}

pub fn ms_key_id_is_stable<H: SealHarness>(h: &H) -> Check {
    let (first, second) = h.same_key_twice();
    assert_eq!(first.key_id(), second.key_id());
    assert_eq!(first.backend(), second.backend());
    assert_eq!(first.tier(), second.tier());
    let sealed = first.seal(&PLAIN, b"x").unwrap();
    assert_eq!(&second.open(&sealed, b"x").unwrap()[..], &PLAIN[..]);
    Check::Ran
}

pub fn ms_tamper_and_truncation_fail<H: SealHarness>(h: &H) -> Check {
    let seal = h.fresh();
    let sealed = seal.seal(&PLAIN, b"").unwrap();
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        assert!(
            seal.open(&bad, b"").is_err(),
            "a flipped byte at {i} opened"
        );
    }
    for len in 0..sealed.len() {
        assert!(
            seal.open(&sealed[..len], b"").is_err(),
            "a seal cut to {len} bytes opened"
        );
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert!(seal.open(&longer, b"").is_err());
    Check::Ran
}

/// R9: the file tier produces the bytes the ADR-165 code opens, and the reverse; and its format is the one
/// written down in `machine_lock.rs` (`MAGIC ‖ key id ‖ nonce ‖ ChaCha20-Poly1305(key, plain, aad = MAGIC ‖ key
/// id)`), checked here with the AEAD and the key-id hash computed independently of the code under test.
#[test]
fn ms_file_tier_bytes_unchanged() {
    let raw = [0x37u8; 32];
    let key = FileKey::from_bytes(&raw);
    let seal = FileMachineSeal::new(FileKey::from_bytes(&raw));
    assert_eq!(seal.backend(), SealBackend::File);
    assert_eq!(seal.backend().as_str(), "file");
    assert_eq!(seal.tier(), Tier::File);

    // The key id: the first 8 bytes of SHA-256("credmgr/v2/machine-lock/key-id\0" ‖ key).
    let digest = Sha256::new()
        .chain_update(b"credmgr/v2/machine-lock/key-id\0")
        .chain_update(raw)
        .finalize();
    assert_eq!(&seal.key_id()[..], &digest[..KEY_ID_LEN]);
    assert_eq!(seal.key_id(), key.id());

    // The trait's bytes open with the ADR-165 code, and the ADR-165 code's bytes open with the trait.
    let by_trait = seal.seal(&PLAIN, b"").unwrap();
    assert_eq!(machine_lock::open(&key, &by_trait).unwrap(), PLAIN.to_vec());
    let by_adr165 = machine_lock::seal(&key, &PLAIN);
    assert_eq!(&seal.open(&by_adr165, b"").unwrap()[..], &PLAIN[..]);

    // The layout, opened by hand.
    for sealed in [&by_trait, &by_adr165] {
        assert_eq!(sealed.len(), HEADER_LEN + PLAIN.len() + 16);
        assert_eq!(&sealed[..8], &MAGIC);
        assert_eq!(&sealed[8..8 + KEY_ID_LEN], &seal.key_id());
        let aad = &sealed[..8 + KEY_ID_LEN];
        let nonce = &sealed[8 + KEY_ID_LEN..HEADER_LEN];
        let (ct, tag) = sealed[HEADER_LEN..].split_at(sealed.len() - HEADER_LEN - 16);
        let mut buf = ct.to_vec();
        ChaCha20Poly1305::new(Key::from_slice(&raw))
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                aad,
                &mut buf,
                Tag::from_slice(tag),
            )
            .expect("the file-tier format is unchanged");
        assert_eq!(buf, PLAIN.to_vec());
    }

    // A plain wrap is refused as not sealed, with ADR-165's own reason word.
    let err = seal.open(&[0u8; 76], b"").unwrap_err();
    assert_eq!(err, SealError::NotSealed);
    assert_eq!(err.reason(), "not_sealed");
}
