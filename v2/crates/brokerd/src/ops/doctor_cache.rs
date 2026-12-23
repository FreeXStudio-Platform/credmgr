//! ADR-194 — what one doctor scan leaves for the next: for each project, the verdicts on its entries under the manifest generation they were
//! read at, so a project that did not change is not decrypted again (`docs/25_VAULT_HYGIENE.md` §5).
//!
//! **In memory only, and no value.** A verdict is reason codes, a JWT's own expiry, and digests under one random key that
//! lives and dies with the cache. The label of a field is kept only where a finding names that field.
//!
//! **It answers no question of access.** The scan asks whether this caller could reveal an entry now, every time, before it
//! looks here. The cache also goes away by itself: all of it when the vault locks or after thirty idle minutes, one project
//! when that project locks, changes, or its own second factor is no longer fresh.

use std::collections::HashMap;

use zeroize::Zeroizing;

use credmgr_core::doctor::{
    is_blank, is_otpauth_uri, is_placeholder, jwt_expiry, key_environment, normalised,
    note_as_secret, skip_for_duplicates, wallet_gap, wallet_seed, weak_password, KeyEnvironment,
    ScanKey, WalletGap, WeakReason,
};
use credmgr_core::fields::{effective, EntryDoc};
use credmgr_core::inference::{EntryType, FieldType};

use crate::state::BrokerState;

/// A cache nobody used for this long is dropped.
pub(crate) const IDLE_SECONDS: i64 = 30 * 60;

pub(crate) type Digest = [u8; 32];

/// What the scan needs to know about one field of an opened entry.
pub(super) struct FieldVerdict {
    pub id: String,
    /// Empty when no finding would name this field.
    pub label: Zeroizing<String>,
    pub raw: Option<Digest>,
    pub norm: Option<Digest>,
    pub seed: Option<Digest>,
    pub weak: Vec<WeakReason>,
    pub jwt_expiry: Option<i64>,
    pub otpauth_mistyped: bool,
    pub key_environment: Option<KeyEnvironment>,
    pub placeholder: bool,
    pub note: bool,
}

/// What the scan needs to know about one opened entry. Independent of the request's day counts and of every name, so it
/// stays true for as long as the project's generation does.
pub(super) struct EntryVerdict {
    pub fields: Vec<FieldVerdict>,
    pub empty: bool,
    pub wallet_gap: Option<WalletGap>,
}

/// Judge one opened entry. The only place of the scan that looks at values.
pub(super) fn judge(key: &ScanKey, entry_type: EntryType, doc: &EntryDoc) -> EntryVerdict {
    let fields: Vec<FieldVerdict> = doc
        .fields
        .iter()
        .map(|field| {
            let value = field.value.as_str();
            let (field_type, masked) = effective(field);
            let (raw, norm) = if skip_for_duplicates(value) {
                (None, None)
            } else {
                let raw = key.digest(value.as_bytes());
                let norm = normalised(value)
                    .map(Zeroizing::new)
                    .map_or(raw, |n| key.digest(n.as_bytes()));
                (Some(raw), Some(norm))
            };
            let mut verdict = FieldVerdict {
                id: field.id.clone(),
                label: Zeroizing::default(),
                raw,
                norm,
                seed: wallet_seed(field_type, value).map(|s| key.digest(s.as_bytes())),
                weak: if field_type == FieldType::Password && !is_otpauth_uri(value) {
                    weak_password(value)
                } else {
                    Vec::new()
                },
                jwt_expiry: jwt_expiry(value),
                otpauth_mistyped: field_type != FieldType::TotpSeed && is_otpauth_uri(value),
                key_environment: key_environment(value),
                placeholder: masked && is_placeholder(value),
                note: masked && note_as_secret(value),
            };
            if verdict.names_its_field() {
                verdict.label = Zeroizing::new(field.label.clone());
            }
            verdict
        })
        .collect();
    let empty = doc.fields.iter().all(|f| is_blank(&f.value));
    EntryVerdict {
        fields,
        empty,
        // An entry with nothing in it is reported as empty, not as a wallet that misses its key as well.
        wallet_gap: (entry_type == EntryType::Wallet && !empty)
            .then(|| {
                let typed: Vec<(FieldType, &str)> = doc
                    .fields
                    .iter()
                    .map(|f| (effective(f).0, f.value.as_str()))
                    .collect();
                wallet_gap(typed)
            })
            .flatten(),
    }
}

impl FieldVerdict {
    fn names_its_field(&self) -> bool {
        !self.weak.is_empty()
            || self.jwt_expiry.is_some()
            || self.otpauth_mistyped
            || self.key_environment.is_some()
            || self.placeholder
            || self.note
    }
}

struct CachedNode {
    generation: u64,
    entries: HashMap<String, EntryVerdict>,
}

/// See the module text.
pub(crate) struct ScanCache {
    key: ScanKey,
    last_used: i64,
    nodes: HashMap<String, CachedNode>,
}

impl ScanCache {
    fn new(now: i64) -> Self {
        ScanCache {
            key: ScanKey::generate(),
            last_used: now,
            nodes: HashMap::new(),
        }
    }

    pub(super) fn key(&self) -> &ScanKey {
        &self.key
    }

    /// Keep only the projects `current` still names, each at the generation it is at now.
    pub(super) fn keep_only(&mut self, current: &HashMap<&str, u64>) {
        self.nodes
            .retain(|id, n| current.get(id.as_str()) == Some(&n.generation));
    }

    pub(super) fn get(&self, node: &str, entry: &str) -> Option<&EntryVerdict> {
        self.nodes.get(node)?.entries.get(entry)
    }

    pub(super) fn put(&mut self, node: &str, generation: u64, entry: &str, verdict: EntryVerdict) {
        self.nodes
            .entry(node.to_string())
            .or_insert_with(|| CachedNode {
                generation,
                entries: HashMap::new(),
            })
            .entries
            .insert(entry.to_string(), verdict);
    }

    /// Unused for thirty minutes. A clock that went backwards says nothing about idleness, so it counts as idle.
    fn idle(&self, now: i64) -> bool {
        !(0..IDLE_SECONDS).contains(&now.saturating_sub(self.last_used))
    }
}

impl BrokerState {
    /// The cache for one scan, taken out while the scan runs (one at a time). A new one when there is none, when it idled
    /// out, or when the request asked for a fresh look.
    pub(super) fn take_scan_cache(&self, fresh: bool, now: i64) -> ScanCache {
        let held = self
            .stable
            .doctor_cache
            .lock()
            .expect("doctor cache poisoned")
            .take();
        match held {
            Some(mut cache) if !fresh && !cache.idle(now) => {
                cache.last_used = now;
                cache
            }
            _ => ScanCache::new(now),
        }
    }

    /// Put the cache back after a scan that began under lock epoch `epoch`. A vault that locked meanwhile keeps nothing:
    /// `lock` sets its flag and counts the epoch before it empties the slot, and both are read here under the slot's own lock.
    pub(super) fn keep_scan_cache(&self, mut cache: ScanCache, epoch: u64) {
        let mut slot = self
            .stable
            .doctor_cache
            .lock()
            .expect("doctor cache poisoned");
        if self.is_locked() || self.lock_epoch() != epoch {
            return;
        }
        cache.nodes.retain(|id, _| !self.is_node_locked(id));
        *slot = Some(cache);
    }

    /// The vault locked, or every elevation was dropped.
    pub(crate) fn drop_scan_cache(&self) {
        self.stable
            .doctor_cache
            .lock()
            .expect("doctor cache poisoned")
            .take();
    }

    /// One project locked.
    pub(crate) fn drop_scan_cache_of(&self, node: &str) {
        if let Some(cache) = self
            .stable
            .doctor_cache
            .lock()
            .expect("doctor cache poisoned")
            .as_mut()
        {
            cache.nodes.remove(node);
        }
    }

    /// The timer's part: an idle cache, a project that changed or is gone, and one whose own second factor is no longer
    /// fresh. The next scan would refuse all of them anyway; this is so they do not stay in memory until then.
    pub(crate) fn expire_scan_cache(&self, now: i64) {
        let cached: Vec<(String, u64)> = {
            let mut slot = self
                .stable
                .doctor_cache
                .lock()
                .expect("doctor cache poisoned");
            if slot.as_ref().is_some_and(|c| c.idle(now)) {
                slot.take();
            }
            match slot.as_ref() {
                Some(c) => c
                    .nodes
                    .iter()
                    .map(|(id, n)| (id.clone(), n.generation))
                    .collect(),
                None => return,
            }
        };
        for (node, generation) in cached {
            let changed = self
                .manifests
                .read()
                .expect("manifests poisoned")
                .get(&node)
                .is_none_or(|m| m.generation != generation);
            if changed || (self.node_has_own_gate(&node) && !self.is_elevated(&node, now)) {
                self.drop_scan_cache_of(&node);
            }
        }
    }

    /// The timer's part alone, without the locks the whole tick may set (test seam).
    #[cfg(feature = "test-utils")]
    pub fn expire_scan_cache_for_test(&self, now: i64) {
        self.expire_scan_cache(now);
    }

    /// The projects the scan cache holds right now (test seam).
    #[cfg(feature = "test-utils")]
    pub fn scan_cache_nodes_for_test(&self) -> Option<Vec<String>> {
        let slot = self
            .stable
            .doctor_cache
            .lock()
            .expect("doctor cache poisoned");
        slot.as_ref().map(|c| {
            let mut ids: Vec<String> = c.nodes.keys().cloned().collect();
            ids.sort();
            ids
        })
    }

    /// Replace the four phase budgets (metadata, values, names, usage) for this broker (test seam).
    #[cfg(feature = "test-utils")]
    pub fn set_doctor_scan_budgets_for_test(&self, budgets: Option<[std::time::Duration; 4]>) {
        *self
            .stable
            .doctor_scan_budgets
            .lock()
            .expect("doctor scan budgets poisoned") = budgets;
    }
}
