//! ADR-156 — the bodies of the post-launch quick-win read ops and the expiry write: `entry.set_expiry`,
//! `entry.expiring`, `entry.history`, `search`, `entry.search` and `entry.get_by_ref`. The dispatch arms in `ops.rs`
//! read the request's parameters (with literal keys, so the desktop bridge's drift guard can see them) and
//! call in here; this is a child module of `ops`, so it shares the authorisation helpers every other op uses.
//!
//! None of these answers ever carries a value: expiry, rotation time, name, ref and audit action are all
//! plaintext metadata the signed manifest or the audit log already holds.

use serde_json::{json, Value};

use credmgr_core::access::{Origin, Rule};
use credmgr_core::inference::EntryType;
use credmgr_core::registry::Capability;
use credmgr_store::manifest::ManifestEntry;

use super::node_memory::{read_memory, AboutRow};
use super::stable_ops::Usage;
use super::{
    access_denied_error, locked_refusal, narrow_entries, node_hides_names, node_is_locked,
    owner_session, resolve_capability, resolve_entry_capability, rule_name, sealed_change_guard,
    second_factor_gate, GateKind,
};
use crate::protocol::OpError;
use crate::scope::BrokerScope;
use crate::state::BrokerState;

/// `entry.expiring`: the widest look-ahead, in days (ten years).
pub(super) const EXPIRING_DAYS_MAX: u64 = 3650;
/// `entry.expiring`: the look-ahead when none is given.
pub(super) const EXPIRING_DAYS_DEFAULT: u64 = 30;
/// `entry.set_expiry`: the latest expiry accepted (year 9999, unix seconds) — anything later is a typo.
const EXPIRY_MAX: i64 = 253_402_300_799;
/// `entry.history`: the most records one answer carries (the newest are kept).
pub(super) const HISTORY_LIMIT_MAX: u64 = 500;
pub(super) const HISTORY_LIMIT_DEFAULT: u64 = 100;
/// ADR-158: how the destination's `entry.move` audit record names where the entry came from.
pub(super) const MOVED_FROM: &str = "moved from ";
/// `entry.search` / `entry.get_by_ref`: a term this long is not a name.
const TERM_MAX: usize = 200;

/// Human sessions only: the person at the keyboard, not an agent (ADR-077's reading of rotation and expiry
/// metadata, kept for the new ops until it is decided deliberately).
fn human_only(scope: &BrokerScope) -> Result<(), OpError> {
    if scope.origin == Origin::Agent {
        return Err(OpError::CapabilityNotHeld {
            capability: Capability::Admin,
        });
    }
    Ok(())
}

/// The entries of `node` this caller may list (node-wide `list`, or per-entry grants narrowed), the same way
/// `entry.list` decides. `Err` when the caller may list none of the node and was not allowed it outright.
pub(super) fn listable<'a>(
    state: &BrokerState,
    scope: &BrokerScope,
    node: &str,
    entries: &'a [ManifestEntry],
    now: i64,
) -> Result<Vec<&'a ManifestEntry>, OpError> {
    let decision = resolve_capability(state, scope, node, Capability::List, now);
    let visible = if decision.is_allow() {
        entries.iter().collect::<Vec<_>>()
    } else {
        narrow_entries(state, scope, node, Capability::List, entries, now)
    };
    if visible.is_empty() && !decision.is_allow() {
        return Err(access_denied_error(
            state,
            scope,
            node,
            Capability::List,
            rule_name(decision),
            now,
        ));
    }
    Ok(visible)
}

fn require_list(scope: &BrokerScope) -> Result<(), OpError> {
    if scope.holds(Capability::List) {
        Ok(())
    } else {
        Err(OpError::CapabilityNotHeld {
            capability: Capability::List,
        })
    }
}

fn all_node_ids(state: &BrokerState) -> Vec<String> {
    state
        .registry
        .read()
        .expect("registry poisoned")
        .nodes
        .keys()
        .cloned()
        .collect()
}

/// A node a cross-node scan may read names from: the caller is not name-blind there (ADR-083) and the node
/// is not asking for a second factor on every read (ADR-085). A node that fails either contributes nothing,
/// exactly as in `search`.
pub(super) fn scannable(state: &BrokerState, scope: &BrokerScope, node: &str, now: i64) -> bool {
    !node_hides_names(state, scope, node)
        && second_factor_gate(state, scope, node, GateKind::Read, now).is_ok()
}

// ---- entry.set_expiry --------------------------------------------------------

/// Sets (`Some`) or clears (`None`) an entry's expiry. Expiry is plaintext manifest metadata, so the sealed
/// envelope is not touched; the gate is `entry.update`'s (the `update` capability, R1 → locked refusal,
/// the Sealed-node agent guard, F-9's generation check under the node's write lock).
pub(super) fn set_expiry(
    state: &BrokerState,
    scope: &BrokerScope,
    node: &str,
    entry: &str,
    expected_generation: u64,
    expires_at: Option<i64>,
    now: i64,
) -> Result<Value, OpError> {
    if let Some(at) = expires_at {
        if !(0..=EXPIRY_MAX).contains(&at) {
            return Err(OpError::Malformed(
                "params.expiresAt is unix seconds between 1970 and 9999, or null to clear it"
                    .into(),
            ));
        }
    }
    if !scope.holds(Capability::Update) {
        return Err(OpError::CapabilityNotHeld {
            capability: Capability::Update,
        });
    }
    let decision = resolve_capability(state, scope, node, Capability::Update, now);
    if !decision.is_allow() {
        if decision.rule() == Rule::R1 {
            return Err(locked_refusal(state, node));
        }
        return Err(access_denied_error(
            state,
            scope,
            node,
            Capability::Update,
            rule_name(decision),
            now,
        ));
    }
    sealed_change_guard(state, scope, node, Capability::Update)?;

    let node_lock = state.node_write_lock(node);
    let _guard = node_lock.lock().expect("node write lock poisoned");
    let (current_generation, exists) = {
        let manifests = state.manifests.read().expect("manifests poisoned");
        match manifests.get(node) {
            Some(body) => (body.generation, body.entries.iter().any(|e| e.id == entry)),
            None => (0, false),
        }
    };
    if !exists {
        return Err(OpError::NotFound(format!(
            "no entry {entry} on node {node}"
        )));
    }
    if expected_generation != current_generation {
        return Err(OpError::Conflict {
            node_id: node.to_string(),
            expected_generation,
            current_generation,
        });
    }
    let generation = state
        .update_manifest_entry(node, entry, |e| e.expires_at = expires_at)
        .expect("presence checked above, under the same held write lock");
    Ok(json!({
        "node": node, "entry": entry, "generation": generation, "expiresAt": expires_at,
    }))
}

// ---- entry.expiring ----------------------------------------------------------

/// The entries that expire within `days` from `now` (already expired included), across every node the
/// caller may list — or one node — soonest first. Names, ids, refs, `expiresAt` and `rotatedAt`; never a
/// value. Human sessions only.
pub(super) fn expiring(
    state: &BrokerState,
    scope: &BrokerScope,
    only_node: Option<&str>,
    days: u64,
    now: i64,
) -> Result<Value, OpError> {
    human_only(scope)?;
    require_list(scope)?;
    if days == 0 || days > EXPIRING_DAYS_MAX {
        return Err(OpError::Malformed(format!(
            "params.days is 1 to {EXPIRING_DAYS_MAX}"
        )));
    }
    let horizon = now.saturating_add((days as i64).saturating_mul(86_400));
    let manifests = state.manifests.read().expect("manifests poisoned");
    let nodes = match only_node {
        Some(n) => vec![n.to_string()],
        None => all_node_ids(state),
    };
    let mut rows = Vec::new();
    for node in &nodes {
        let entries = manifests
            .get(node.as_str())
            .map(|m| m.entries.as_slice())
            .unwrap_or(&[]);
        let visible = match only_node {
            // One named node: refuse it like `entry.list` does.
            Some(_) => {
                let visible = listable(state, scope, node, entries, now)?;
                second_factor_gate(state, scope, node, GateKind::Read, now)?;
                if node_hides_names(state, scope, node) {
                    return Err(access_denied_error(
                        state,
                        scope,
                        node,
                        Capability::List,
                        "private_names",
                        now,
                    ));
                }
                visible
            }
            // Every node: one the caller cannot read names from contributes nothing (I-3).
            None => {
                if !scannable(state, scope, node, now) {
                    continue;
                }
                match listable(state, scope, node, entries, now) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            }
        };
        for e in visible {
            if let Some(at) = e.expires_at {
                if at <= horizon {
                    rows.push(json!({
                        "node": node, "id": e.id, "name": e.name, "ref": e.r#ref,
                        "expiresAt": at, "rotatedAt": e.rotated_at, "expired": at <= now,
                    }));
                }
            }
        }
    }
    rows.sort_by_key(|r| r["expiresAt"].as_i64().unwrap_or(i64::MAX));
    Ok(json!({ "days": days, "now": now, "entries": rows }))
}

// ---- entry.history -----------------------------------------------------------

/// One entry's trail: every audit record that names it (on its node, and on every node it was moved from,
/// ADR-158), oldest first (the newest `limit` kept), plus the rotation and edit times the manifest holds.
/// Actions, times, decisions and the redacted actor only — values are never written to the audit log, so
/// none can leave here. Gated on `list` for the entry, like
/// `entry.list`; a name-blind reader of a private node is refused. Human sessions only.
pub(super) fn history(
    state: &BrokerState,
    scope: &BrokerScope,
    node: &str,
    entry: &str,
    limit: u64,
    now: i64,
) -> Result<Value, OpError> {
    human_only(scope)?;
    require_list(scope)?;
    let limit = limit.clamp(1, HISTORY_LIMIT_MAX) as usize;
    let current = {
        let manifests = state.manifests.read().expect("manifests poisoned");
        let entries = manifests
            .get(node)
            .map(|m| m.entries.as_slice())
            .unwrap_or(&[]);
        let decision = resolve_capability(state, scope, node, Capability::List, now);
        let found = entries.iter().find(|e| e.id == entry).cloned();
        // Without node-wide `list`, the entry itself must be one of the caller's narrowed entries.
        let reachable = decision.is_allow()
            || found.as_ref().is_some_and(|f| {
                narrow_entries(
                    state,
                    scope,
                    node,
                    Capability::List,
                    std::slice::from_ref(f),
                    now,
                )
                .len()
                    == 1
            });
        if !reachable {
            return Err(access_denied_error(
                state,
                scope,
                node,
                Capability::List,
                rule_name(decision),
                now,
            ));
        }
        found
    };
    second_factor_gate(state, scope, node, GateKind::Read, now)?;
    if node_hides_names(state, scope, node) {
        return Err(access_denied_error(
            state,
            scope,
            node,
            Capability::List,
            "private_names",
            now,
        ));
    }
    let records = credmgr_store::audit::range(&state.paths, 0, now.saturating_add(1))
        .map_err(|e| OpError::Internal(format!("reading the audit log: {e}")))?;
    // ADR-158: an entry keeps its id when it moves, and the destination's `entry.move` record says where it
    // came from — so its trail before the move is followed back, node by node, through every node the caller
    // could read on its own (one it cannot contributes nothing, as in `search`).
    let mut trail: Vec<String> = vec![node.to_string()];
    loop {
        let came_from: Vec<String> = records
            .iter()
            .filter(|r| {
                r.action == "entry.move"
                    && r.decision.as_deref() == Some("allow")
                    && r.entry_id.as_deref() == Some(entry)
                    && r.node_id
                        .as_deref()
                        .is_some_and(|n| trail.iter().any(|t| t == n))
            })
            .filter_map(|r| {
                r.detail
                    .as_deref()?
                    .strip_prefix(MOVED_FROM)
                    .map(str::to_string)
            })
            .filter(|from| !trail.contains(from))
            .filter(|from| {
                scannable(state, scope, from, now)
                    && resolve_capability(state, scope, from, Capability::List, now).is_allow()
            })
            .collect();
        if came_from.is_empty() {
            break;
        }
        for from in came_from {
            if !trail.contains(&from) {
                trail.push(from);
            }
        }
    }
    let mut rows: Vec<Value> = records
        .into_iter()
        .filter(|r| {
            r.entry_id.as_deref() == Some(entry)
                && r.node_id.as_deref().is_some_and(|n| trail.iter().any(|t| t == n))
                // Looking at the history is not part of it.
                && r.action != "entry.history"
        })
        .map(|r| {
            json!({
                "id": r.id, "timestamp": r.timestamp, "node": r.node_id,
                // ADR-077: a record from a build that wrote the bearer as the actor is redacted on the way out.
                "actor": crate::token::redact_bearer_tokens(&r.actor),
                "action": r.action, "decision": r.decision, "generation": r.generation,
            })
        })
        .collect();
    let truncated = rows.len() > limit;
    if truncated {
        rows.drain(..rows.len() - limit);
    }
    let mut body = json!({
        "node": node, "entry": entry, "records": rows, "truncated": truncated,
        "exists": current.is_some(),
    });
    if let Some(e) = current {
        body["name"] = json!(e.name);
        body["ref"] = json!(e.r#ref);
        body["modified"] = json!(e.modified);
        body["rotatedAt"] = json!(e.rotated_at);
        body["expiresAt"] = json!(e.expires_at);
    }
    Ok(body)
}

// ---- search and entry.search -------------------------------------------------

/// `search` / `entry.search`: an entry counts as unused when nobody opened it in the last year, it has not changed for
/// 90 days, and the log goes back at least that far (doc 25 §4's `never_used`).
const UNUSED_LOOKBACK: i64 = 365 * 86_400;
const UNUSED_SETTLED: i64 = 90 * 86_400;

/// What a search looks for: a term, filters, or both.
pub(super) struct Query {
    /// Lower case; empty when only filters were given.
    term: String,
    tag: Option<String>,
    entry_type: Option<EntryType>,
    favourite: bool,
    unused: bool,
}

impl Query {
    /// Read and check the parameters as the arms got them. `type`, `favourite` and `unused` belong to the owner's login:
    /// anyone else is refused for asking, so the answer never says what is a favourite or what is used.
    pub(super) fn new(
        state: &BrokerState,
        scope: &BrokerScope,
        term: Option<&Value>,
        tag: Option<String>,
        entry_type: Option<&Value>,
        favourite: Option<&Value>,
        unused: Option<&Value>,
    ) -> Result<Query, OpError> {
        require_list(scope)?;
        let given = |v: Option<&Value>| v.is_some_and(|v| !v.is_null());
        if given(entry_type) || given(favourite) || given(unused) {
            owner_session(state, scope)?;
        }
        let term = match term {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Err(OpError::Malformed("params.term must be a string".into())),
        };
        if term.chars().count() > TERM_MAX {
            return Err(OpError::Malformed(format!(
                "params.term is at most {TERM_MAX} characters"
            )));
        }
        let entry_type = match entry_type {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                serde_json::from_value::<EntryType>(v.clone())
                    .map_err(|_| OpError::Malformed("params.type is not an entry type".into()))?,
            ),
        };
        let flag = |v: Option<&Value>, what: &str| match v {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(OpError::Malformed(format!(
                "params.{what} must be true or false"
            ))),
        };
        let query = Query {
            term: term.to_lowercase(),
            tag,
            entry_type,
            favourite: flag(favourite, "favourite")?,
            unused: flag(unused, "unused")?,
        };
        if query.term.is_empty()
            && query.tag.is_none()
            && query.entry_type.is_none()
            && !query.favourite
            && !query.unused
        {
            return Err(OpError::Malformed(format!(
                "give params.term (1 to {TERM_MAX} characters) or a filter"
            )));
        }
        Ok(query)
    }

    /// The use of every entry, when the query asks for unused ones; `None` when the log is too short, was cut or cannot
    /// be read, and then nothing is called unused.
    fn usage(&self, state: &BrokerState, now: i64) -> Option<Usage> {
        self.unused
            .then(|| Usage::read(state, now - UNUSED_LOOKBACK, now.saturating_add(1), now).ok())
            .flatten()
            .filter(|u| u.intact && u.since.is_some_and(|s| s <= now - UNUSED_SETTLED))
    }

    /// The part of the answer that says a filter could not be applied.
    fn note_usage(&self, body: &mut Value, usage: Option<&Usage>) {
        if self.unused && usage.is_none() {
            body["usageUnknown"] = json!(true);
        }
    }
}

/// One node's matches among `visible`, the entries the caller may already list there. The node shows this caller its
/// names. What the owner wrote about an entry is looked at only where the caller holds `read` on it, and only on an
/// unlocked project; a memory that cannot be read matches nothing.
fn matches_on_node(
    state: &BrokerState,
    scope: &BrokerScope,
    node: &str,
    visible: &[&ManifestEntry],
    query: &Query,
    usage: Option<&Usage>,
    now: i64,
) -> Vec<Value> {
    let owner = state.is_owner_session(scope);
    let wants_memory = !query.term.is_empty() || query.favourite;
    let memory = (wants_memory
        && !visible.is_empty()
        && scope.holds(Capability::Read)
        && !node_is_locked(state, node))
    .then(|| read_memory(state, node).ok())
    .flatten()
    .filter(|m| !m.about.is_empty());
    let node_read = memory.is_some()
        && resolve_capability(state, scope, node, Capability::Read, now).is_allow();

    let hit = |text: &str| text.to_lowercase().contains(&query.term);
    let mut out = Vec::new();
    for e in visible {
        let about = memory
            .as_ref()
            .and_then(|m| m.about.get(&e.id))
            .filter(|_| {
                node_read
                    || resolve_entry_capability(state, scope, node, &e.id, Capability::Read, now)
                        .is_allow()
            });
        let kept = query.tag.as_ref().is_none_or(|t| e.tags.contains(t))
            && query.entry_type.is_none_or(|t| e.entry_type == t)
            && (!query.favourite || about.is_some_and(|a| a.is_favourite()))
            && (!query.unused
                || usage.is_some_and(|u| {
                    !u.uses.contains_key(&e.id) && e.modified <= now - UNUSED_SETTLED
                }));
        if !kept {
            continue;
        }
        let mut row = json!({ "id": e.id, "name": e.name });
        if !query.term.is_empty() {
            let text =
                |f: fn(&AboutRow) -> Option<&String>| about.and_then(f).is_some_and(|t| hit(t));
            let matched = if hit(&e.name) {
                "name"
            } else if let Some(alias) = e.aliases.iter().find(|a| hit(a)) {
                // ADR-121: found by an alias - the row says which, and still names the entry.
                row["alias"] = json!(alias);
                "alias"
            } else if text(|a| a.description.as_ref()) {
                "description"
            } else if text(|a| a.url.as_ref()) {
                "url"
            } else if owner && text(|a| a.note.as_ref()) {
                "note"
            } else if e.tags.iter().any(|t| hit(t)) {
                "tag"
            } else {
                continue;
            };
            row["matched"] = json!(matched);
        } else if query.tag.is_some() {
            row["matched"] = json!("tag");
        }
        out.push(row);
    }
    out
}

/// `search`: every node, each contributing only the entries the caller could already list there (I-3). ADR-083: a
/// name-blind reader's search never matches on, or returns, anything of a private node; ADR-085: nor does it read a node
/// that is asking for a second factor on every read.
pub(super) fn search(
    state: &BrokerState,
    scope: &BrokerScope,
    query: &Query,
    now: i64,
) -> Result<Value, OpError> {
    let usage = query.usage(state, now);
    let mut results = Vec::new();
    for node in all_node_ids(state) {
        if !scannable(state, scope, &node, now) {
            continue;
        }
        // A copy, so the manifests are not borrowed while the memory is read (it reads them too).
        let entries = entries_of(state, &node);
        let Ok(visible) = listable(state, scope, &node, &entries, now) else {
            continue;
        };
        for mut row in matches_on_node(state, scope, &node, &visible, query, usage.as_ref(), now) {
            row["node"] = json!(node);
            results.push(row);
        }
    }
    let mut body = json!({ "results": results });
    query.note_usage(&mut body, usage.as_ref());
    Ok(body)
}

fn entries_of(state: &BrokerState, node: &str) -> Vec<ManifestEntry> {
    state
        .manifests
        .read()
        .expect("manifests poisoned")
        .get(node)
        .map(|m| m.entries.clone())
        .unwrap_or_default()
}

/// The node-scoped variant of `search`: the same matching on one node. Never values (F-18). The same gate as `entry.list`.
pub(super) fn search_in_node(
    state: &BrokerState,
    scope: &BrokerScope,
    node: &str,
    query: &Query,
    now: i64,
) -> Result<Value, OpError> {
    let entries = entries_of(state, node);
    let visible = listable(state, scope, node, &entries, now)?;
    second_factor_gate(state, scope, node, GateKind::Read, now)?;
    if node_hides_names(state, scope, node) {
        return Err(access_denied_error(
            state,
            scope,
            node,
            Capability::List,
            "private_names",
            now,
        ));
    }
    let usage = query.usage(state, now);
    let results = matches_on_node(state, scope, node, &visible, query, usage.as_ref(), now);
    let mut body = json!({ "node": node, "results": results });
    if let Some(t) = &query.tag {
        body["tag"] = json!(t);
    }
    query.note_usage(&mut body, usage.as_ref());
    Ok(body)
}

// ---- entry.get_by_ref --------------------------------------------------------

/// Resolves a vault-global short reference to `{node, entry, name, ref}`. Only entries the caller could
/// already list are candidates, so "no such ref" and "a ref in a node you cannot reach" are the same
/// `not_found` (I-3).
pub(super) fn get_by_ref(
    state: &BrokerState,
    scope: &BrokerScope,
    wanted: u64,
    now: i64,
) -> Result<Value, OpError> {
    require_list(scope)?;
    let manifests = state.manifests.read().expect("manifests poisoned");
    for node in all_node_ids(state) {
        if !scannable(state, scope, &node, now) {
            continue;
        }
        let entries = manifests
            .get(node.as_str())
            .map(|m| m.entries.as_slice())
            .unwrap_or(&[]);
        let Ok(visible) = listable(state, scope, &node, entries, now) else {
            continue;
        };
        if let Some(e) = visible.into_iter().find(|e| u64::from(e.r#ref) == wanted) {
            return Ok(json!({ "node": node, "entry": e.id, "name": e.name, "ref": e.r#ref }));
        }
    }
    Err(OpError::NotFound(format!("no entry with ref {wanted}")))
}
