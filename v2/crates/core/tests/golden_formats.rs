//! T12 (design 31 §10.2): the released on-disk byte formats this crate owns, pinned.
//!
//! 1. `v2/fixtures/golden/rc3-v2-envelope.cmv2`: one version-2 (field-document) envelope, sealed
//!    once by the unmodified `2.0.0-rc.3` code (commit 80108c0282ae, toolchain 1.78.0) with node
//!    secret `[7; 32]`, node `n_aaaaaaaa`, entry `e_bbbbbbbbbbbb` and the two-field document below.
//!    Sealing is randomised (ephemeral key and nonce), so the file cannot be re-produced; it is
//!    the companion of the inline alpha.6 version-1 vector in `src/envelope.rs`. This build must
//!    parse its header exactly, open it, and re-encode its plaintext byte for byte.
//! 2. The wrap and key files of every fixture vault in `v2/fixtures/vaults/` (written by the real
//!    beta.1, rc.1, rc.2 and rc.3 builds): each `root.wrap.recovery` and `keys/nodes/*.key`
//!    parses and re-encodes byte for byte; the recovery wrap opens with the fixture's recovery
//!    code to the root key that signed the fixture's registry; every node key opens under that
//!    root key to the public key the registry records; the passphrase wrap has the 76-byte
//!    layout `salt (16) ‖ nonce (12) ‖ ciphertext‖tag (48)` (opened by the broker's fixture tests).

use std::path::{Path, PathBuf};

use secrecy::ExposeSecret;
use x25519_dalek::{PublicKey, StaticSecret};

use credmgr_core::envelope::{
    self, PayloadKind, MAGIC, NODE_ID_FIELD_LEN, SUITE_X25519_HKDF_SHA512_CHACHA20POLY1305,
    VERSION_FIELD_DOCUMENT,
};
use credmgr_core::error::CryptoError;
use credmgr_core::fields;
use credmgr_core::keys::{unwrap_node_key, WrappedNodeKey};
use credmgr_core::recovery::{
    parse_recovery_code, unwrap_root_with_recovery_code, RootRecoveryWrap,
};

const RC3_V2_ENVELOPE: &[u8] = include_bytes!("../../../fixtures/golden/rc3-v2-envelope.cmv2");
const GOLDEN_NODE: &str = "n_aaaaaaaa";
const GOLDEN_ENTRY: &str = "e_bbbbbbbbbbbb";
/// The canonical field document the rc.3 code encoded and sealed (synthetic values).
const RC3_V2_PLAINTEXT: &str = concat!(
    r#"{"v":1,"fields":[{"id":"f_00000001","label":"username","value":"golden-rc3-user-not-a-secret"},"#,
    r#"{"id":"f_00000002","label":"password","value":"golden-rc3-password-not-a-secret","masked":true}]}"#
);
/// `crates/store`'s `REGISTRY_HMAC_LABEL` (this crate cannot depend on the store).
const REGISTRY_HMAC_LABEL: &str = "registry-hmac";

const HEADER_LEN: usize = 4 + 1 + 1 + NODE_ID_FIELD_LEN + 32 + 12;
const TAG_LEN: usize = 16;

#[test]
fn the_rc3_version_2_envelope_header_parses_exactly() {
    let env = RC3_V2_ENVELOPE;
    assert_eq!(&env[..4], &MAGIC);
    assert_eq!(env[4], VERSION_FIELD_DOCUMENT);
    assert_eq!(env[5], SUITE_X25519_HKDF_SHA512_CHACHA20POLY1305);
    let mut node_field = [0u8; NODE_ID_FIELD_LEN];
    node_field[..GOLDEN_NODE.len()].copy_from_slice(GOLDEN_NODE.as_bytes());
    assert_eq!(&env[6..6 + NODE_ID_FIELD_LEN], &node_field);
    assert_eq!(
        env.len(),
        HEADER_LEN + RC3_V2_PLAINTEXT.len() + TAG_LEN,
        "header, ciphertext as long as the plaintext, tag"
    );
}

#[test]
fn the_rc3_version_2_envelope_opens_and_re_encodes_byte_for_byte() {
    let node_priv = StaticSecret::from([7u8; 32]);
    let (kind, plaintext) =
        envelope::open_any(RC3_V2_ENVELOPE, &node_priv, GOLDEN_NODE, GOLDEN_ENTRY).unwrap();
    assert_eq!(kind, PayloadKind::FieldDocument);
    let plaintext = plaintext.expose_secret();
    assert_eq!(plaintext.as_slice(), RC3_V2_PLAINTEXT.as_bytes());

    let doc = fields::decode(plaintext).unwrap();
    let got: Vec<(&str, &str, &str, Option<bool>)> = doc
        .fields
        .iter()
        .map(|f| (f.id.as_str(), f.label.as_str(), f.value.as_str(), f.masked))
        .collect();
    assert_eq!(
        got,
        [
            (
                "f_00000001",
                "username",
                "golden-rc3-user-not-a-secret",
                None
            ),
            (
                "f_00000002",
                "password",
                "golden-rc3-password-not-a-secret",
                Some(true)
            ),
        ]
    );
    assert_eq!(fields::encode(&doc).unwrap(), plaintext.as_slice());

    // Sealing it again under this build gives an envelope this build opens to the same bytes,
    // with the same header apart from the random ephemeral key and nonce.
    let node_pub = PublicKey::from(&node_priv);
    let again = envelope::seal_as(
        PayloadKind::FieldDocument,
        plaintext,
        &node_pub,
        GOLDEN_NODE,
        GOLDEN_ENTRY,
    )
    .unwrap();
    assert_eq!(again.len(), RC3_V2_ENVELOPE.len());
    assert_eq!(
        &again[..6 + NODE_ID_FIELD_LEN],
        &RC3_V2_ENVELOPE[..6 + NODE_ID_FIELD_LEN]
    );
    let (_, reopened) = envelope::open_any(&again, &node_priv, GOLDEN_NODE, GOLDEN_ENTRY).unwrap();
    assert_eq!(reopened.expose_secret().as_slice(), plaintext.as_slice());
}

#[test]
fn the_rc3_version_2_envelope_is_bound_to_its_kind_node_and_entry() {
    let node_priv = StaticSecret::from([7u8; 32]);
    // The raw-value reader (notes) refuses a field document by its version byte.
    assert_eq!(
        envelope::open(RC3_V2_ENVELOPE, &node_priv, GOLDEN_NODE, GOLDEN_ENTRY).unwrap_err(),
        CryptoError::UnsupportedVersion(VERSION_FIELD_DOCUMENT)
    );
    assert!(
        envelope::open_any(RC3_V2_ENVELOPE, &node_priv, GOLDEN_NODE, "e_cccccccccccc").is_err()
    );
    assert!(envelope::open_any(RC3_V2_ENVELOPE, &node_priv, "n_bbbbbbbb", GOLDEN_ENTRY).is_err());
    // A newer version byte is refused by name, before any decryption.
    let mut newer = RC3_V2_ENVELOPE.to_vec();
    newer[4] = VERSION_FIELD_DOCUMENT + 1;
    assert_eq!(
        envelope::open_any(&newer, &node_priv, GOLDEN_NODE, GOLDEN_ENTRY).unwrap_err(),
        CryptoError::UnsupportedVersion(VERSION_FIELD_DOCUMENT + 1)
    );
}

fn fixture_vaults() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vaults");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("fixture.json").is_file())
        .collect();
    dirs.sort();
    dirs
}

fn hex32(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64, "{s}");
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn every_fixture_vaults_wrap_and_key_files_parse_and_open() {
    let vaults = fixture_vaults();
    assert!(
        vaults.len() >= 4,
        "the beta.1, rc.1, rc.2 and rc.3 fixtures"
    );
    for dir in vaults {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("fixture.json")).unwrap()).unwrap();
        let vault = dir.join("vault");

        let pass = std::fs::read(vault.join("keys/root.wrap.pass")).unwrap();
        assert_eq!(
            pass.len(),
            16 + 12 + 48,
            "{name}: the plain Argon2id passphrase wrap"
        );

        let recovery_bytes = std::fs::read(vault.join("keys/root.wrap.recovery")).unwrap();
        assert_eq!(recovery_bytes.len(), 60, "{name}");
        let recovery = RootRecoveryWrap::from_bytes(&recovery_bytes).unwrap();
        assert_eq!(recovery.to_bytes(), recovery_bytes, "{name}: re-encoded");
        let code = parse_recovery_code(meta["recoveryCode"].as_str().unwrap()).unwrap();
        let root_key = unwrap_root_with_recovery_code(&code, &recovery).unwrap();

        let registry_bytes = std::fs::read(vault.join("registry.json")).unwrap();
        let sig = std::fs::read_to_string(vault.join("registry.sig")).unwrap();
        assert!(
            credmgr_core::signing::verify(
                &root_key,
                REGISTRY_HMAC_LABEL,
                &registry_bytes,
                &hex32(sig.trim())
            ),
            "{name}: the recovery wrap holds the key that signed the registry"
        );
        let registry: serde_json::Value = serde_json::from_slice(&registry_bytes).unwrap();
        assert_eq!(
            registry["format"], 2,
            "{name}: every release so far writes format 2"
        );

        let mut opened = 0;
        for item in std::fs::read_dir(vault.join("keys/nodes")).unwrap() {
            let path = item.unwrap().path();
            let node = path.file_stem().unwrap().to_string_lossy().to_string();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(bytes.len(), 60, "{name}: {node}.key");
            let wrapped = WrappedNodeKey::from_bytes(&bytes).unwrap();
            assert_eq!(wrapped.to_bytes(), bytes, "{name}: {node}.key re-encoded");
            let private = unwrap_node_key(&root_key, &node, &wrapped).unwrap();
            let public = PublicKey::from(&private);
            assert_eq!(
                public.as_bytes(),
                &hex32(registry["nodes"][&node]["publicKey"].as_str().unwrap()),
                "{name}: {node}'s key matches the registry"
            );
            opened += 1;
        }
        assert!(opened >= 3, "{name}: global and the two live projects");
    }
}

/// Every file a fixture's `fixture.json` lists is on disk, and nothing else is: a fixture with a
/// file missing (git ignores `*.key`, `*.log` and `archive/` outside `v2/fixtures/`) or one too
/// many would test something other than what the older release wrote.
#[test]
fn every_fixture_holds_exactly_the_files_it_lists() {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for item in std::fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    for dir in fixture_vaults() {
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("fixture.json")).unwrap()).unwrap();
        let mut listed: Vec<String> = meta["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        listed.push("fixture.json".to_string());
        listed.sort();
        let mut found = Vec::new();
        walk(&dir, &dir, &mut found);
        found.sort();
        assert_eq!(found, listed, "{}", dir.display());
        for must in [
            "vault/keys/cold/orphan.key",
            "vault/keys/nodes/global.key",
            "vault/registry.json",
        ] {
            assert!(
                listed.iter().any(|f| f == must),
                "{}: {must}",
                dir.display()
            );
        }
        assert!(listed
            .iter()
            .any(|f| f.starts_with("vault/audit/") && f.ends_with(".log")));
        assert!(listed.iter().any(|f| f.starts_with("vault/archive/")));
    }
}
