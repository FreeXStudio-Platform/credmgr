//! ADR-196 — `registry.intent`: what an interrupted write-through may leave, written down before it is left.
//!
//! Manifests are written before the registry that binds them, so a crash between the two leaves manifests ahead of
//! their bindings. One generation ahead is accepted as that case (ADR-063). A request that writes several entries,
//! or a write after a failed save, gets further ahead, and "any manifest ahead" cannot be the rule: it would let an
//! abandoned manifest be put back over a registry it was never written for. So the write-through first says, signed
//! under the root key: *over exactly this registry, exactly these manifests*. The loader takes a manifest further
//! than one ahead only on that word.
//!
//! The registry is named by its generation **and** the SHA-256 of its bytes: `maintenance.doctor` re-signs a registry
//! without a new generation, and a registry whose counter write failed is replaced by another of the same number. So
//! the word is void the moment any other registry is on disk. A file that does not verify, or names another registry,
//! says nothing: it is never an error by itself, and the next write-through or load removes it.
//!
//! It lives beside the registry, is in no backup (`backup.rs` lists what is), and is not part of the vault format: a
//! build that does not know it never opens it and refuses such a vault, as it always did.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, StoreError};
use crate::manifest::ManifestDoc;
use crate::paths::VaultPaths;
use crate::registry_file::ManifestBinding;
use crate::{atomic, hexutil};

/// The HMAC subkey's label: no other signed file verifies as an intent, nor an intent as another.
const INTENT_LABEL: &str = "write-intent/v1";
const INTENT_VERSION: u32 = 1;

/// The registry on disk an intent is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryId {
    pub vault_generation: u64,
    /// SHA-256 of the exact `registry.json` bytes.
    pub registry_sha256: String,
}

impl RegistryId {
    pub fn of(vault_generation: u64, registry_json: &[u8]) -> Self {
        RegistryId {
            vault_generation,
            registry_sha256: hexutil::encode(&Sha256::digest(registry_json)),
        }
    }
}

/// Node id → every manifest that may be found on disk for it: the one about to be written and, on a retry, the one an
/// earlier attempt left there.
pub type Allowed = BTreeMap<String, Vec<ManifestBinding>>;

#[derive(Serialize, Deserialize)]
struct Body {
    v: u32,
    #[serde(flatten)]
    registry: RegistryId,
    manifests: Allowed,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    /// The signed text itself, so what is verified is what was signed and not a re-serialisation of it.
    intent: String,
    hmac: String,
}

fn json_err(paths: &VaultPaths, source: serde_json::Error) -> StoreError {
    StoreError::Json {
        path: paths.write_intent(),
        source,
    }
}

/// Write the intent durably. The caller holds the persist lock and has written no manifest yet.
pub fn save(
    paths: &VaultPaths,
    root_key: &[u8; 32],
    registry: &RegistryId,
    manifests: &Allowed,
) -> Result<()> {
    let intent = serde_json::to_string(&Body {
        v: INTENT_VERSION,
        registry: registry.clone(),
        manifests: manifests.clone(),
    })
    .map_err(|e| json_err(paths, e))?;
    let tag = credmgr_core::signing::sign(root_key, INTENT_LABEL, intent.as_bytes());
    let bytes = serde_json::to_vec(&Signed {
        intent,
        hmac: hexutil::encode(&tag),
    })
    .map_err(|e| json_err(paths, e))?;
    atomic::write(&paths.write_intent(), &bytes)
}

/// What the file allows over `registry`: empty when there is none, it does not verify, or it names another registry.
pub fn allowed(paths: &VaultPaths, root_key: &[u8; 32], registry: &RegistryId) -> Allowed {
    read(paths, root_key)
        .filter(|body| body.v == INTENT_VERSION && body.registry == *registry)
        .map(|body| body.manifests)
        .unwrap_or_default()
}

fn read(paths: &VaultPaths, root_key: &[u8; 32]) -> Option<Body> {
    let bytes = atomic::read(&paths.write_intent()).ok()?;
    let signed: Signed = serde_json::from_slice(&bytes).ok()?;
    let tag = hexutil::decode_32(&signed.hmac)?;
    credmgr_core::signing::verify(root_key, INTENT_LABEL, signed.intent.as_bytes(), &tag)
        .then(|| serde_json::from_str(&signed.intent).ok())?
}

/// Whether `allowed` names exactly this (already verified) manifest.
pub fn names(allowed: &Allowed, manifest: &ManifestDoc) -> bool {
    allowed.get(&manifest.body.node_id).is_some_and(|list| {
        list.iter()
            .any(|b| b.generation == manifest.body.generation && b.manifest_hmac == manifest.hmac)
    })
}

/// Whether a manifest on disk is acceptable over the registry `registry_json` only on the intent's word.
pub fn needed(paths: &VaultPaths, root_key: &[u8; 32], registry_json: &[u8]) -> bool {
    let Some(body) = read(paths, root_key).filter(|b| {
        b.v == INTENT_VERSION
            && b.registry == RegistryId::of(b.registry.vault_generation, registry_json)
    }) else {
        return false;
    };
    body.manifests.keys().any(|node| {
        crate::manifest::load(paths, root_key, node).is_ok_and(|m| names(&body.manifests, &m))
    })
}

/// Remove the file, and any temporary one a crash left of it. Nothing depends on it going.
pub fn clear(paths: &VaultPaths) {
    let path = paths.write_intent();
    let _ = atomic::remove_stray_temps(&path);
    if atomic::exists(&path) {
        let _ = atomic::remove_durable(&path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{self, ManifestBody};

    const ROOT: [u8; 32] = [7; 32];

    fn fixture() -> (tempfile::TempDir, VaultPaths, RegistryId, ManifestDoc) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let mut body = ManifestBody::new("acme");
        body.generation = 9;
        let binding = manifest::save(&paths, &ROOT, &body).unwrap();
        let doc = manifest::load(&paths, &ROOT, "acme").unwrap();
        let registry = RegistryId::of(4, b"the registry");
        save(
            &paths,
            &ROOT,
            &registry,
            &Allowed::from([("acme".to_string(), vec![binding])]),
        )
        .unwrap();
        (dir, paths, registry, doc)
    }

    #[test]
    fn it_names_one_manifest_over_one_registry_and_nothing_else() {
        let (_dir, paths, registry, doc) = fixture();
        assert!(names(&allowed(&paths, &ROOT, &registry), &doc));

        assert!(needed(&paths, &ROOT, b"the registry"));
        assert!(!needed(&paths, &ROOT, b"another registry"));
        assert!(!needed(&paths, &[8; 32], b"the registry"));

        let mut other = doc.clone();
        other.body.generation += 1;
        assert!(!names(&allowed(&paths, &ROOT, &registry), &other));
        let mut other = doc.clone();
        other.hmac = "00".repeat(32);
        assert!(!names(&allowed(&paths, &ROOT, &registry), &other));
        let mut other = doc.clone();
        other.body.node_id = "beta".into();
        assert!(!names(&allowed(&paths, &ROOT, &registry), &other));

        for wrong in [
            RegistryId::of(5, b"the registry"),
            RegistryId::of(4, b"another registry"),
        ] {
            assert!(allowed(&paths, &ROOT, &wrong).is_empty(), "{wrong:?}");
        }
        assert!(
            allowed(&paths, &[8; 32], &registry).is_empty(),
            "another root key"
        );
    }

    #[test]
    fn a_changed_cut_or_foreign_file_says_nothing_and_clear_removes_it() {
        let (_dir, paths, registry, _) = fixture();
        let good = std::fs::read(paths.write_intent()).unwrap();
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            std::fs::write(paths.write_intent(), &bad).unwrap();
            assert!(allowed(&paths, &ROOT, &registry).is_empty(), "byte {at}");
        }
        std::fs::write(paths.write_intent(), &good[..good.len() / 2]).unwrap();
        assert!(allowed(&paths, &ROOT, &registry).is_empty());
        std::fs::write(paths.write_intent(), b"").unwrap();
        assert!(allowed(&paths, &ROOT, &registry).is_empty());
        let temp = atomic::write_temp(&paths.write_intent(), b"half").unwrap();
        clear(&paths);
        assert!(!paths.write_intent().exists() && !temp.exists());
        clear(&paths);
        assert!(allowed(&paths, &ROOT, &registry).is_empty());
    }
}
