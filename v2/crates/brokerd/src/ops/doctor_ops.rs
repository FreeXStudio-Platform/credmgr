//! ADR-161 — the body of `vault.doctor_scan`, phase 1 of the doctor's tidy-up scan (doc 25, research memo 03
//! §3, plan 26 §7). It reads the vault and **returns a report and a preview plan; it writes nothing**. The
//! one kind of proposal that can be applied (moving an entry: a "misfiled" entry, or one copy of a value two
//! sub-nodes of one project share, to where both can read it) carries the exact `entry.move` parameters,
//! and the person applies each one through `entry.move` with its own gates (second factor, Touch ID).
//!
//! **No value leaves here.** Values are opened inside the broker, one entry at a time, only to compute:
//! an HMAC under a random key that never leaves memory (raw and normalised forms, so two entries can be
//! said to "share a value" without any digest, length or part of either leaving), the weak password
//! heuristics, a JWT's `exp` claim, and the checks of `credmgr_core::doctor`. The report carries entry and
//! node ids, refs, names, field ids and labels (what `entry.list` and `entry.get` already show the owner),
//! a reason code, and timestamps — never a value, a hash or a fragment. Nothing is written and nothing is
//! logged beyond the generic audit record of the request. ADR-194: the verdicts of a project that has not
//! changed are kept in memory for the next scan (`doctor_cache.rs`), consulted only after the access checks.
//!
//! **Who.** The owner's login only (`owner_session`), with `Admin` on `global`, the gate `audit.report`
//! has: no agent session, agent token or cwd-scoped process ever runs it. No second factor and no presence
//! proof, because nothing is revealed and nothing changes — the same reasoning as `audit.report`. Within
//! that, every node is read under the checks `entry.list` applies (the caller may list it, is not
//! name-blind there, and is not asked for a second factor to read it), the orphan node is never read, a
//! locked node contributes nothing, and values are read only where the caller could reveal them without
//! being asked for anything more (a node with its own second factor that is not open right now is
//! scanned by name and metadata only and said so in `skipped`).
//!
//! **Bounded.** One scan at a time (a second is `rate_limited`), at most [`ENTRY_CAP`] entries, at most
//! [`FINDINGS_CAP`] findings of each kind, and four phases (metadata, values, names, usage) that each have
//! their own [`PHASE_BUDGETS`] clock, so a slow one never takes another's time; anything cut is
//! `truncated: true`, and `truncatedPhases` says which clock ran out. It runs under the ordinary shared barrier, never the exclusive one, and holds the
//! manifest lock only long enough to copy the metadata it reads.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use credmgr_core::doctor::{name_environment, KeyEnvironment};
use credmgr_core::names::{canonical_name, compact_key, similar_keys};
use credmgr_core::registry::{Capability, GLOBAL_ID, ORPHAN_ID};
use credmgr_store::manifest::ManifestEntry;

use super::doctor_cache::{judge, Digest};
use super::quick_ops::{listable, scannable};
use super::{
    human_admin_on, node_is_locked, owner_session, resolve_capability, resolve_entry_capability,
    second_factor_gate, GateKind,
};
use crate::protocol::OpError;
use crate::scope::BrokerScope;
use crate::state::BrokerState;

/// "Not rotated for this many days" when the request names none (memo 03 §3.1's policy age).
pub(super) const STALE_DAYS_DEFAULT: u64 = 365;
/// "Expires within this many days" when the request names none (memo 03 §3.1, `entry.expiring`'s window).
pub(super) const EXPIRING_DAYS_DEFAULT: u64 = 30;
/// The widest either window may be (ten years, as `entry.expiring`).
pub(super) const DAYS_MAX: u64 = 3650;
/// The most entries one scan looks at.
pub(crate) const ENTRY_CAP: usize = 10_000;
/// The longest each phase runs: metadata, values, names, usage (doc 25 §5).
const PHASE_BUDGETS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(10),
    Duration::from_secs(3),
    Duration::from_secs(2),
];
/// The most findings of one kind one report carries.
pub(crate) const FINDINGS_CAP: usize = 500;
/// How long a second scan that met a running one is told to wait.
const BUSY_RETRY_SECONDS: u64 = 5;
const DAY: i64 = 86_400;
/// `never_used`: no use for this long ...
const UNUSED_DAYS: i64 = 365;
/// ... on an entry unchanged for this long, by a log that reaches back at least as far.
const UNCHANGED_DAYS: i64 = 90;
/// `unused_agent_token`: a token older than this ...
const TOKEN_AGE_DAYS: i64 = 14;
/// ... that was never used, or not for this long.
const TOKEN_IDLE_DAYS: i64 = 30;

/// One entry as the report names it.
#[derive(Clone)]
struct Seen {
    node: String,
    entry: String,
    r#ref: u32,
    name: String,
    generation: u64,
}

impl Seen {
    fn to_json(&self, labels: &HashMap<String, NodeInfo>) -> Value {
        json!({
            "node": self.node,
            "nodeLabel": labels.get(&self.node).map(|n| n.label.as_str()),
            "entry": self.entry,
            "ref": self.r#ref,
            "name": self.name,
            "generation": self.generation,
        })
    }
}

#[derive(Clone)]
struct NodeInfo {
    label: String,
    parent: Option<String>,
    depth: u8,
}

/// The report under construction.
struct Report {
    findings: BTreeMap<&'static str, Vec<Value>>,
    truncated: bool,
}

impl Report {
    fn push(&mut self, kind: &'static str, finding: Value) {
        let list = self.findings.entry(kind).or_default();
        if list.len() >= FINDINGS_CAP {
            self.truncated = true;
        } else {
            list.push(finding);
        }
    }
}

/// One phase's own clock.
struct Clock {
    started: Instant,
    budget: Duration,
}

impl Clock {
    fn start(budget: Duration) -> Self {
        Clock {
            started: Instant::now(),
            budget,
        }
    }

    fn ran_out(&self) -> bool {
        self.started.elapsed() >= self.budget
    }
}

/// The kinds a report may carry, in the order the app shows them.
pub(crate) const KINDS: &[&str] = &[
    "duplicate_value",
    "same_seed",
    "misfiled",
    "similar_names",
    "weak",
    "mistyped",
    "placeholder",
    "empty",
    "note_as_secret",
    "incomplete_wallet",
    "expired",
    "expiring",
    "stale",
    "never_used",
    "undescribed",
    "unused_agent_token",
];

pub(super) fn doctor_scan(
    state: &BrokerState,
    scope: &BrokerScope,
    stale_days: u64,
    expiring_days: u64,
    include_dismissed: bool,
    fresh: bool,
    now: i64,
) -> Result<Value, OpError> {
    owner_session(state, scope)?;
    human_admin_on(state, scope, GLOBAL_ID, now)?;
    for (days, key) in [(stale_days, "staleDays"), (expiring_days, "expiringDays")] {
        if days == 0 || days > DAYS_MAX {
            return Err(OpError::Malformed(format!(
                "params.{key} is 1 to {DAYS_MAX}"
            )));
        }
    }
    // One scan at a time: a second one waits rather than doubling the work.
    let Ok(_running) = state.stable.doctor_scan_running.try_lock() else {
        return Err(OpError::RateLimited {
            retry_after_seconds: BUSY_RETRY_SECONDS,
        });
    };
    let entry_cap = state.doctor_scan_entry_cap();
    let [metadata_budget, values_budget, names_budget, usage_budget] = phase_budgets(state);
    let lock_epoch = state.lock_epoch();

    // ---- what the caller may see: nodes and entries, copied out of the locks --------------------------
    let nodes: HashMap<String, NodeInfo> = state
        .registry
        .read()
        .expect("registry poisoned")
        .nodes
        .values()
        .map(|n| {
            (
                n.id.clone(),
                NodeInfo {
                    label: n.label.clone(),
                    parent: n.parent_id.clone(),
                    depth: n.depth,
                },
            )
        })
        .collect();
    let mut node_ids: Vec<&String> = nodes.keys().collect();
    node_ids.sort();

    let mut skipped: Vec<Value> = Vec::new();
    let mut seen: Vec<Seen> = Vec::new();
    let mut meta: Vec<ManifestEntry> = Vec::new();
    let mut value_nodes: Vec<(String, bool)> = Vec::new(); // (node, node-wide reveal)
    let mut truncated = false;
    let mut scanned: HashSet<String> = HashSet::new();
    for node in node_ids {
        if node == ORPHAN_ID {
            continue;
        }
        let skip = |reason: &str, what: &str| json!({ "node": node, "nodeLabel": nodes[node].label, "reason": reason, "what": what });
        if node_is_locked(state, node) {
            skipped.push(skip("locked", "all"));
            continue;
        }
        if !scannable(state, scope, node, now) {
            skipped.push(skip("second_factor", "all"));
            continue;
        }
        let (generation, visible): (u64, Vec<ManifestEntry>) = {
            let manifests = state.manifests.read().expect("manifests poisoned");
            let Some(body) = manifests.get(node.as_str()) else {
                continue;
            };
            match listable(state, scope, node, &body.entries, now) {
                Ok(v) => (body.generation, v.into_iter().cloned().collect()),
                Err(_) => {
                    skipped.push(skip("not_listed", "all"));
                    continue;
                }
            }
        };
        scanned.insert(node.clone());
        let before = seen.len();
        for e in visible {
            if seen.len() >= entry_cap {
                truncated = true;
                break;
            }
            seen.push(Seen {
                node: node.clone(),
                entry: e.id.clone(),
                r#ref: e.r#ref,
                name: e.name.clone(),
                generation,
            });
            meta.push(e);
        }
        if seen.len() > before {
            // Values: only where the caller could reveal them now without being asked for more.
            if second_factor_gate(state, scope, node, GateKind::Reveal, now).is_err() {
                skipped.push(skip("second_factor", "values"));
            } else {
                let wide =
                    resolve_capability(state, scope, node, Capability::Reveal, now).is_allow();
                value_nodes.push((node.clone(), wide));
            }
        }
    }

    let mut report = Report {
        findings: BTreeMap::new(),
        truncated,
    };

    // ---- metadata: stale, expired, expiring ------------------------------------------------------------
    let stale_before = now.saturating_sub((stale_days as i64).saturating_mul(DAY));
    let horizon = now.saturating_add((expiring_days as i64).saturating_mul(DAY));
    let clock = Clock::start(metadata_budget);
    let mut metadata_cut = false;
    unused_token_findings(state, &nodes, &scanned, now, &mut report);
    for (s, m) in seen.iter().zip(&meta) {
        if clock.ran_out() {
            metadata_cut = true;
            break;
        }
        if let Some(at) = m.expires_at {
            if at <= horizon {
                let kind = if at <= now { "expired" } else { "expiring" };
                report.push(
                    kind,
                    json!({ "kind": kind, "entries": [s.to_json(&nodes)], "expiresAt": at, "source": "manifest" }),
                );
            }
        }
        let (last, basis) = match m.rotated_at {
            Some(r) => (r, "rotated"),
            None => (m.modified, "modified"),
        };
        if last < stale_before {
            report.push(
                "stale",
                json!({ "kind": "stale", "entries": [s.to_json(&nodes)], "lastChanged": last, "basis": basis }),
            );
        }
    }

    metadata_cut |= undescribed_findings(
        state,
        &seen,
        &meta,
        &nodes,
        &clock,
        &mut report,
        &mut skipped,
    );

    // ---- values: opened one entry at a time, unless the last scan already judged this generation -------
    let clock = Clock::start(values_budget);
    let mut values_cut = false;
    let mut cache = state.take_scan_cache(fresh, now);
    let wide: HashMap<&str, bool> = value_nodes.iter().map(|(n, w)| (n.as_str(), *w)).collect();
    // Only projects this caller may open right now stay in the cache, each at the generation just listed.
    cache.keep_only(
        &seen
            .iter()
            .filter(|s| wide.contains_key(s.node.as_str()))
            .map(|s| (s.node.as_str(), s.generation))
            .collect(),
    );
    let mut groups = ValueGroups::default();
    let mut values_checked = 0u64;
    let (mut from_cache, mut not_from_cache): (HashSet<&str>, HashSet<&str>) = Default::default();
    for (idx, (s, m)) in seen.iter().zip(&meta).enumerate() {
        // The access checks come first, for a cached entry as for any other.
        let Some(&node_wide) = wide.get(s.node.as_str()) else {
            continue;
        };
        if !node_wide
            && !resolve_entry_capability(state, scope, &s.node, &s.entry, Capability::Reveal, now)
                .is_allow()
        {
            continue;
        }
        if cache.get(&s.node, &s.entry).is_some() {
            from_cache.insert(&s.node);
        } else {
            not_from_cache.insert(&s.node);
            if clock.ran_out() {
                values_cut = true;
                continue; // what the cache holds still costs nothing
            }
            let Some(node_priv) = state.hot_node_key(&s.node) else {
                continue; // locked since the listing: contributes nothing
            };
            let Ok(loaded) = crate::entry_doc::load(state, &s.node, &s.entry, &node_priv, Some(m))
            else {
                continue;
            };
            let verdict = judge(cache.key(), m.entry_type, &loaded.doc);
            cache.put(&s.node, s.generation, &s.entry, verdict);
        }
        let Some(verdict) = cache.get(&s.node, &s.entry) else {
            continue;
        };
        values_checked += 1;
        let entry_json = s.to_json(&nodes);
        if verdict.empty {
            report.push("empty", json!({ "kind": "empty", "entries": [entry_json] }));
        }
        if let Some(gap) = verdict.wallet_gap {
            report.push(
                "incomplete_wallet",
                json!({ "kind": "incomplete_wallet", "entries": [entry_json], "reason": gap.as_str() }),
            );
        }
        let place = name_environment(&s.name)
            .or_else(|| name_environment(&s.node))
            .or_else(|| name_environment(&nodes[&s.node].label));
        for field in &verdict.fields {
            groups.add(idx, field.raw, field.norm, field.seed);
            let mut push = |kind: &'static str, extra: Value| {
                let mut f = json!({
                    "kind": kind,
                    "entries": [entry_json],
                    "field": field.id,
                    "fieldLabel": field.label.as_str(),
                });
                if let (Some(o), Some(e)) = (f.as_object_mut(), extra.as_object()) {
                    for (k, v) in e {
                        o.insert(k.clone(), v.clone());
                    }
                }
                report.push(kind, f);
            };
            if !field.weak.is_empty() {
                let reasons: Vec<&str> = field.weak.iter().map(|r| r.as_str()).collect();
                push("weak", json!({ "reasons": reasons }));
            }
            // ADR-161: the one value-derived datum a report carries — a JWT's own expiry, which is what
            // `entry.set_expiry` would store for it (memo 03 §3.1), and only when it is in the window.
            if let Some(exp) = field.jwt_expiry.filter(|e| *e <= horizon) {
                if m.expires_at.is_none() {
                    let kind = if exp <= now { "expired" } else { "expiring" };
                    push(kind, json!({ "expiresAt": exp, "source": "jwt" }));
                }
            }
            if field.otpauth_mistyped {
                push("mistyped", json!({ "reason": "otpauth_uri" }));
            }
            match (field.key_environment, place) {
                (Some(KeyEnvironment::Live), Some(KeyEnvironment::Test)) => {
                    push("mistyped", json!({ "reason": "live_key_in_test" }));
                }
                (Some(KeyEnvironment::Test), Some(KeyEnvironment::Live)) => {
                    push("mistyped", json!({ "reason": "test_key_in_live" }));
                }
                _ => {}
            }
            if field.placeholder {
                push("placeholder", json!({}));
            }
            if field.note {
                push("note_as_secret", json!({}));
            }
        }
    }
    let cached_projects = from_cache.difference(&not_from_cache).count();
    state.keep_scan_cache(cache, lock_epoch);
    groups.findings(&seen, &meta, &nodes, &mut report);

    // ---- names: entries misfiled in global, then near-duplicates across the whole vault ---------------
    let clock = Clock::start(names_budget);
    misfiled_findings(&seen, &nodes, &mut report);
    let names_cut = similar_name_findings(&seen, &nodes, &clock, &mut report);

    // ---- usage: the audit log, newest month first -----------------------------------------------------
    let usage_cut = never_used_findings(
        state,
        &seen,
        &meta,
        &nodes,
        now,
        &Clock::start(usage_budget),
        &mut report,
    );

    // The vault locked under this scan: what it read belongs to an unlock that is over.
    if state.lock_epoch() != lock_epoch {
        return Err(OpError::VaultLocked);
    }

    let dismissed = apply_dismissals(state, &mut report, include_dismissed);

    let mut counts = serde_json::Map::new();
    let mut findings: Vec<Value> = Vec::new();
    for kind in KINDS {
        let list = report.findings.remove(kind).unwrap_or_default();
        counts.insert((*kind).to_string(), json!(list.len()));
        findings.extend(list);
    }
    Ok(json!({
        "now": now,
        "staleDays": stale_days,
        "expiringDays": expiring_days,
        "nodesScanned": scanned.len(),
        "entriesScanned": seen.len(),
        "valuesChecked": values_checked,
        "skipped": skipped,
        "cachedProjects": cached_projects,
        "truncated": report.truncated || metadata_cut || values_cut || names_cut || usage_cut,
        "truncatedPhases": {
            "metadata": metadata_cut,
            "values": values_cut,
            "names": names_cut,
            "usage": usage_cut,
        },
        "dismissed": dismissed,
        "counts": counts,
        "findings": findings,
    }))
}

/// ADR-192: a group the owner dismissed (`merge.dismiss`) stays out of the report, or comes back marked
/// `dismissed: true` when the request asked for those too. Only a group inside one project can be dismissed, and it is
/// keyed as `merge.suggestions` keys it. A project whose memory cannot be read counts as having dismissed nothing: the
/// finding is shown rather than lost (`maintenance.verify` is what reports a damaged file). Returns how many there are.
fn apply_dismissals(state: &BrokerState, report: &mut Report, include: bool) -> usize {
    let mut memories: HashMap<String, HashSet<String>> = HashMap::new();
    let mut found = 0;
    for kind in ["duplicate_value", "same_seed", "similar_names"] {
        let Some(list) = report.findings.get_mut(kind) else {
            continue;
        };
        list.retain_mut(|finding| {
            let Some((node, key)) = one_project_group(finding) else {
                return true;
            };
            let memory = memories
                .entry(node.clone())
                .or_insert_with(|| super::merge_ops::dismissed_keys(state, &node));
            if !memory.contains(&key) {
                return true;
            }
            found += 1;
            finding["dismissed"] = json!(true);
            include
        });
    }
    found
}

/// `(node, key)` of a finding whose entries all sit in one project: the key is their ids, sorted, joined with `+`.
fn one_project_group(finding: &Value) -> Option<(String, String)> {
    let entries = finding["entries"].as_array()?;
    let node = entries.first()?["node"].as_str()?;
    if entries.iter().any(|e| e["node"].as_str() != Some(node)) {
        return None;
    }
    let mut ids: Vec<&str> = entries.iter().filter_map(|e| e["entry"].as_str()).collect();
    ids.sort_unstable();
    Some((node.to_string(), ids.join("+")))
}

/// Pairs of names one separator or one edit apart (`credmgr_core::names::similar_names`, the check
/// `entry.similar` makes in one node), across every node scanned. Compared within a sliding window of
/// compact-key lengths, since a pair more than one character apart in length is never one edit apart.
/// Answers whether the clock cut it short.
fn similar_name_findings(
    seen: &[Seen],
    nodes: &HashMap<String, NodeInfo>,
    clock: &Clock,
    report: &mut Report,
) -> bool {
    let keys: Vec<(String, String)> = seen
        .iter()
        .map(|s| (canonical_name(&s.name), compact_key(&s.name)))
        .collect();
    let mut order: Vec<(usize, usize)> = keys
        .iter()
        .enumerate()
        .map(|(i, (_, k))| (k.chars().count(), i))
        .collect();
    order.sort_unstable();
    let mut compared = 0u64;
    for (pos, &(len_a, a)) in order.iter().enumerate() {
        if clock.ran_out() {
            return true;
        }
        for &(len_b, b) in &order[pos + 1..] {
            if len_b > len_a + 1 {
                break;
            }
            compared += 1;
            if compared.is_multiple_of(4096) && clock.ran_out() {
                return true;
            }
            let Some(similarity) = similar_keys(&keys[a].0, &keys[a].1, &keys[b].0, &keys[b].1)
            else {
                continue;
            };
            let (first, second) = if a < b { (a, b) } else { (b, a) };
            report.push(
                "similar_names",
                json!({
                    "kind": "similar_names",
                    "similarity": similarity.as_str(),
                    "sameNode": seen[first].node == seen[second].node,
                    "entries": [seen[first].to_json(nodes), seen[second].to_json(nodes)],
                    "proposal": { "action": "rename_or_merge", "op": null },
                }),
            );
        }
    }
    false
}

/// Doc 25's "misfiled scope": an entry in `global` (which every project and every agent reads) whose name
/// starts with one project's id or label as a whole word (`ACME_API_KEY` beside a project `acme`). Proposed:
/// move it to that project with `entry.move`. A name that matches more than one project proposes nothing.
fn misfiled_findings(seen: &[Seen], nodes: &HashMap<String, NodeInfo>, report: &mut Report) {
    let mut projects: Vec<(&String, Vec<String>)> = nodes
        .iter()
        .filter(|(id, n)| n.depth == 1 && id.as_str() != ORPHAN_ID)
        .map(|(id, n)| {
            let mut keys = vec![compact_key(id), compact_key(&n.label)];
            keys.retain(|k| k.chars().count() >= 3);
            keys.dedup();
            (id, keys)
        })
        .filter(|(_, keys)| !keys.is_empty())
        .collect();
    projects.sort_by(|a, b| a.0.cmp(b.0));
    for s in seen {
        if s.node != GLOBAL_ID {
            continue;
        }
        let first_word = s
            .name
            .split(|c: char| !c.is_alphanumeric())
            .find(|w| !w.is_empty())
            .map(compact_key)
            .unwrap_or_default();
        if first_word.is_empty() {
            continue;
        }
        let hits: Vec<&String> = projects
            .iter()
            .filter(|(_, keys)| keys.contains(&first_word))
            .map(|(id, _)| *id)
            .collect();
        if let [to] = hits.as_slice() {
            report.push(
                "misfiled",
                json!({
                    "kind": "misfiled",
                    "entries": [s.to_json(nodes)],
                    "proposal": move_proposal(s, to, nodes, "move_to_project"),
                }),
            );
        }
    }
}

/// The applicable proposal: the exact `entry.move` parameters (the source's generation as the scan read
/// it, so a change since is `conflict` and the person re-scans).
fn move_proposal(s: &Seen, to: &str, nodes: &HashMap<String, NodeInfo>, action: &str) -> Value {
    json!({
        "action": action,
        "op": "entry.move",
        "to": to,
        "toLabel": nodes.get(to).map(|n| n.label.as_str()),
        "move": { "node": s.node, "entry": s.entry, "to": to, "generation": s.generation },
    })
}

/// The nodes from `node` up to `global`, nearest first.
fn ancestry(node: &str, nodes: &HashMap<String, NodeInfo>) -> Vec<String> {
    let mut out = vec![node.to_string()];
    let mut at = node.to_string();
    while let Some(parent) = nodes.get(&at).and_then(|n| n.parent.clone()) {
        if out.contains(&parent) {
            break;
        }
        out.push(parent.clone());
        at = parent;
    }
    out
}

/// Which entries hold which digest. `true` beside an entry: there it is a wallet's own seed.
#[derive(Default)]
struct ValueGroups {
    raw: HashMap<Digest, Vec<(usize, bool)>>,
    norm: HashMap<Digest, Vec<(usize, bool)>>,
    seed: HashMap<Digest, Vec<(usize, bool)>>,
}

impl ValueGroups {
    fn add(&mut self, idx: usize, raw: Option<Digest>, norm: Option<Digest>, seed: Option<Digest>) {
        let is_seed = seed.is_some();
        for (map, digest) in [
            (&mut self.raw, raw),
            (&mut self.norm, norm),
            (&mut self.seed, seed),
        ] {
            if let Some(d) = digest {
                map.entry(d).or_default().push((idx, is_seed));
            }
        }
    }

    /// Groups of entries that share a value: an exact (raw) match, or a probable one (equal only once
    /// normalised). Each group gets the proposal memo 03 §3.2 orders by where the copies sit. ADR-194 (F01): one
    /// wallet's seed in several entries is `same_seed` instead, because those are separate accounts of one wallet
    /// and merging or removing one of them would lose it.
    fn findings(
        self,
        seen: &[Seen],
        meta: &[ManifestEntry],
        nodes: &HashMap<String, NodeInfo>,
        report: &mut Report,
    ) {
        let groups = |map: HashMap<Digest, Vec<(usize, bool)>>, seeds: bool| -> Vec<Vec<usize>> {
            let mut out: Vec<Vec<usize>> = map
                .into_values()
                // A group that is a wallet's seed everywhere belongs to `same_seed` alone.
                .filter(|v| seeds || !v.iter().all(|(_, is_seed)| *is_seed))
                .map(|v| {
                    let mut v: Vec<usize> = v.into_iter().map(|(idx, _)| idx).collect();
                    v.sort_unstable();
                    v.dedup();
                    v
                })
                .filter(|v| v.len() > 1)
                .collect();
            out.sort();
            out.dedup();
            out
        };
        let entries = |group: &[usize]| -> Vec<Value> {
            group.iter().map(|i| seen[*i].to_json(nodes)).collect()
        };
        for group in groups(self.seed, true) {
            // A tag every one of them already carries: the person can see the group is already grouped.
            let shared: Vec<&String> = meta[group[0]]
                .tags
                .iter()
                .filter(|t| group.iter().all(|i| meta[*i].tags.contains(t)))
                .collect();
            report.push(
                "same_seed",
                json!({
                    "kind": "same_seed",
                    "entries": entries(&group),
                    "sharedTags": shared,
                    "proposal": { "action": "group_as_wallet", "op": "entry.tag_set" },
                }),
            );
        }
        let exact = groups(self.raw, false);
        let exact_sets: Vec<HashSet<usize>> =
            exact.iter().map(|g| g.iter().copied().collect()).collect();
        let probable: Vec<Vec<usize>> = groups(self.norm, false)
            .into_iter()
            .filter(|g| {
                let set: HashSet<usize> = g.iter().copied().collect();
                !exact_sets.iter().any(|e| set.is_subset(e))
            })
            .collect();
        for (group, matched) in exact
            .iter()
            .map(|g| (g, "exact"))
            .chain(probable.iter().map(|g| (g, "probable")))
        {
            report.push(
                "duplicate_value",
                json!({
                    "kind": "duplicate_value",
                    "match": matched,
                    "entries": entries(group),
                    "proposal": duplicate_proposal(group, seen, nodes),
                }),
            );
        }
    }
}

/// ADR-194: a live agent token nobody uses. Tokens live in memory, so this knows only the time since the service
/// started. A project the scan skipped contributes none, as with everything else.
fn unused_token_findings(
    state: &BrokerState,
    nodes: &HashMap<String, NodeInfo>,
    scanned: &HashSet<String>,
    now: i64,
    report: &mut Report,
) {
    for t in state.tokens.agent_tokens(now) {
        // A rotated token has a new bearer, which had only that long to be used.
        let issued = t.rotated_at.unwrap_or(t.created_at).max(t.created_at);
        let idle = t
            .last_used_at
            .is_none_or(|at| at < now.saturating_sub(TOKEN_IDLE_DAYS * DAY));
        if !scanned.contains(&t.node_id)
            || issued >= now.saturating_sub(TOKEN_AGE_DAYS * DAY)
            || !idle
        {
            continue;
        }
        report.push(
            "unused_agent_token",
            json!({
                "kind": "unused_agent_token",
                "entries": [],
                "token": {
                    "id": t.public_id,
                    "node": t.node_id,
                    "nodeLabel": nodes.get(&t.node_id).map(|n| n.label.as_str()),
                    "label": t.label,
                    "createdAt": t.created_at,
                    "lastUsedAt": t.last_used_at,
                    "expiresAt": t.expires_at,
                },
                "proposal": { "action": "revoke", "op": "agent.token_revoke" },
            }),
        );
    }
}

/// ADR-194: per project, the entries with no description, no note and no tag, as **one** finding with their count; the names
/// it lists are capped over the whole kind, so `count` can be more than `entries`. A project whose memory cannot be read is
/// in `skipped`, never reported as undescribed. Answers whether the clock cut it short.
fn undescribed_findings(
    state: &BrokerState,
    seen: &[Seen],
    meta: &[ManifestEntry],
    nodes: &HashMap<String, NodeInfo>,
    clock: &Clock,
    report: &mut Report,
    skipped: &mut Vec<Value>,
) -> bool {
    let mut room = FINDINGS_CAP;
    let mut start = 0;
    // `seen` holds each project's entries side by side.
    while let Some(first) = seen.get(start) {
        if clock.ran_out() {
            return true;
        }
        let node = first.node.as_str();
        let end = start + seen[start..].partition_point(|s| s.node == node);
        let rows = start..end;
        start = end;
        let label = nodes.get(node).map(|n| n.label.as_str());
        let Ok(memory) = super::node_memory::read_memory(state, node) else {
            skipped.push(json!({
                "node": node, "nodeLabel": label, "reason": "about_unreadable", "what": "descriptions",
            }));
            continue;
        };
        let bare: Vec<&Seen> = rows
            .filter(|i| meta[*i].tags.is_empty())
            .map(|i| &seen[i])
            .filter(|s| super::node_memory::is_undescribed(&memory, &s.entry))
            .collect();
        if bare.is_empty() {
            continue;
        }
        let named: Vec<Value> = bare.iter().take(room).map(|s| s.to_json(nodes)).collect();
        room -= named.len();
        report.push(
            "undescribed",
            json!({
                "kind": "undescribed", "node": node, "nodeLabel": label,
                "count": bare.len(), "entries": named,
            }),
        );
    }
    false
}

/// ADR-194: entries nobody used for a year, by the audit log: an `allow` record of `entry.reveal` or `totp.code` that
/// names the entry is a use. Said only when the log can show it (it reaches back [`UNCHANGED_DAYS`] and is whole from there
/// to now, `walk_window`), never guessed. Answers whether the clock, or a log that is not whole, cut it short.
fn never_used_findings(
    state: &BrokerState,
    seen: &[Seen],
    meta: &[ManifestEntry],
    nodes: &HashMap<String, NodeInfo>,
    now: i64,
    clock: &Clock,
    report: &mut Report,
) -> bool {
    use credmgr_store::audit::{walk_window, year_months, AuditRecord, Window};
    use std::ops::ControlFlow;
    let unchanged_since = now.saturating_sub(UNCHANGED_DAYS * DAY);
    let mut unused: HashMap<&str, usize> = seen
        .iter()
        .zip(meta)
        .enumerate()
        .filter(|(_, (_, m))| m.modified.max(m.rotated_at.unwrap_or(i64::MIN)) <= unchanged_since)
        .map(|(idx, (s, _))| (s.entry.as_str(), idx))
        .collect();
    if unused.is_empty() {
        return false;
    }
    if clock.ran_out() {
        return true;
    }
    let Ok(months) = year_months(&state.paths) else {
        return true;
    };
    let Some(oldest) = months.first() else {
        return false; // no log at all: nothing can be said, and nothing was cut
    };
    let oldest = credmgr_store::atomic::read(&state.paths.audit_log(oldest)).ok();
    let Some(first) = oldest.and_then(|bytes| {
        let line = bytes.split(|b| *b == b'\n').next()?;
        serde_json::from_slice::<AuditRecord>(line).ok()
    }) else {
        return true;
    };
    if first.timestamp > unchanged_since {
        return false; // a young log says nothing about a year
    }
    let since = now.saturating_sub(UNUSED_DAYS * DAY).max(first.timestamp);
    use secrecy::ExposeSecret;
    let Ok(root_key) = state.reauth_root_key("tidy-up scan") else {
        return true;
    };
    let mut read = 0usize;
    let window = walk_window(
        &state.paths,
        root_key.expose_secret(),
        since,
        now,
        &mut |record| {
            read += 1;
            if read.is_multiple_of(256) && clock.ran_out() {
                return ControlFlow::Break(());
            }
            if record.timestamp >= since
                && record.decision.as_deref() == Some("allow")
                && matches!(record.action.as_str(), "entry.reveal" | "totp.code")
            {
                if let Some(entry) = &record.entry_id {
                    unused.remove(entry.as_str());
                }
            }
            if unused.is_empty() {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        },
    );
    if unused.is_empty() {
        return false; // every one was used: there is no claim that a cut log could make wrong
    }
    if window != Window::Whole {
        return true;
    }
    let mut unused: Vec<usize> = unused.into_values().collect();
    unused.sort_unstable();
    for idx in unused {
        report.push(
            "never_used",
            json!({ "kind": "never_used", "entries": [seen[idx].to_json(nodes)], "since": since }),
        );
    }
    false
}

/// The four phases' budgets (others under a test's override).
fn phase_budgets(state: &BrokerState) -> [Duration; 4] {
    #[cfg(feature = "test-utils")]
    if let Some(budgets) = *state
        .stable
        .doctor_scan_budgets
        .lock()
        .expect("doctor scan budgets poisoned")
    {
        return budgets;
    }
    let _ = state;
    PHASE_BUDGETS
}

/// Memo 03 §3.2, phase 1:
/// - every copy in one node → `merge` (one entry, the other names its aliases; report only);
/// - one copy already in a node every other copy's node descends from → `remove_copies` (the others are
///   redundant; report only);
/// - the copies' nearest common ancestor is a project (below `global`) → `move_to_parent`: move the first
///   copy there with `entry.move`, so every copy's node reads it; the person then removes the rest;
/// - otherwise (different projects) → `share`: keep it in one project and grant the others, or a shared
///   node (report only — grants need their own presence proof, a later phase).
fn duplicate_proposal(group: &[usize], seen: &[Seen], nodes: &HashMap<String, NodeInfo>) -> Value {
    let node_set: Vec<&str> = {
        let mut v: Vec<&str> = group.iter().map(|i| seen[*i].node.as_str()).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    if node_set.len() == 1 {
        return json!({ "action": "merge", "op": null });
    }
    let chains: Vec<Vec<String>> = node_set.iter().map(|n| ancestry(n, nodes)).collect();
    // The nearest node on the first chain that every chain contains.
    let common = chains[0]
        .iter()
        .find(|candidate| chains.iter().all(|c| c.contains(candidate)))
        .cloned();
    if let Some(common) = common {
        if let Some(keeper) = group.iter().find(|i| seen[**i].node == common) {
            let k = &seen[*keeper];
            return json!({
                "action": "remove_copies",
                "op": null,
                "keep": { "node": k.node, "entry": k.entry, "name": k.name },
            });
        }
        if common != GLOBAL_ID {
            return move_proposal(&seen[group[0]], &common, nodes, "move_to_parent");
        }
    }
    json!({ "action": "share", "op": null, "options": ["grant", "shared_node"] })
}
