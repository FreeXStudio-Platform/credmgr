//! ADR-135 — a node's own second factor. The gate machinery was always keyed by scope (the `gate`,
//! `gate_replay` and `elevations` maps take any string, and `registry.json` stores one `gate.twofa` per
//! node); the vault's gate is the scope `global`. A node with a confirmed gate of its own is asked for
//! **that** gate's code, by the owner too, and the code opens that node only.

use credmgr_core::registry::GLOBAL_ID;
use credmgr_store::error::StoreError;
use credmgr_store::registry_file;
use secrecy::{ExposeSecret, SecretBox};

use super::BrokerState;

impl BrokerState {
    /// Whether `node_id` has a confirmed second factor of its own (never true for the vault's `global`).
    pub fn node_has_own_gate(&self, node_id: &str) -> bool {
        node_id != GLOBAL_ID && self.is_gate_confirmed(node_id)
    }

    /// Remove `scope`'s gate (confirmed or half-enrolled), its pending re-enrolment and its elevation, and
    /// write the vault through. For a holder who has just proved the factor being removed. Returns whether
    /// a confirmed gate was in force.
    ///
    /// The one-writer guard is held from the first memory change to the outcome, so no other write-through can
    /// commit a removal that then fails. The registry write is the commit point: when the persist fails before
    /// it, the gate is put back ("not removed" means still protected); when it fails after it (only the external
    /// generation counter is behind), the removal has landed and is reported as done, as a restart would see it.
    pub fn gate_drop(&self, scope: &str, now: i64) -> Result<bool, StoreError> {
        let root = if self.is_durable() {
            Some(
                self.session_root
                    .read()
                    .expect("session root poisoned")
                    .as_ref()
                    .map(|r| SecretBox::new(Box::new(*r.expose_secret())))
                    .ok_or(StoreError::VaultLocked)?,
            )
        } else {
            None
        };
        let one_writer = self.lock_persist();
        let gate = self.gate.write().expect("gate poisoned").remove(scope);
        let pending = self
            .gate_pending
            .write()
            .expect("gate pending poisoned")
            .remove(scope);
        self.elevations
            .write()
            .expect("elevations poisoned")
            .remove(scope);
        let had = gate.as_ref().is_some_and(|g| g.confirmed);
        let Some(root) = root else { return Ok(had) };
        let root = root.expose_secret();
        if let Err(e) = self.persist_with_root_edit_locked(&one_writer, root, now, &mut |_| {}) {
            let landed = registry_file::load(&self.paths, root).is_ok_and(|doc| {
                doc.nodes
                    .get(scope)
                    .is_some_and(|node| node.gate.twofa.is_none())
            });
            if landed {
                let _ = self.refresh_registry_meta(root);
                return Ok(had);
            }
            if let Some(g) = gate {
                self.gate
                    .write()
                    .expect("gate poisoned")
                    .insert(scope.to_string(), g);
            }
            if let Some(p) = pending {
                self.gate_pending
                    .write()
                    .expect("gate pending poisoned")
                    .insert(scope.to_string(), p);
            }
            return Err(e);
        }
        Ok(had)
    }
}
