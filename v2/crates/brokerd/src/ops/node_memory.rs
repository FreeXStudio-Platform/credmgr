//! ADR-193 — the project memory (`nodes/<id>/merge.env`): dismissed look-alikes, and each entry's description, web address, note and
//! favourite mark. The one place that reads and writes the file; `docs/37_BATCH2_BUILD_SPEC.md` §2.1 has its shapes and its write order.
//!
//! * **Shape 1** (`{"v":1,"dismissed":[…]}`) is what every build since ADR-168 reads. A project with no `about` row keeps it, byte for byte.
//! * **Shape 2** (`{"v":2,"memory":{"dismissed":[…],"about":{…}}}`) has no top-level `dismissed`, so an older build refuses to read it
//!   instead of rewriting it without the rows.
//!
//! Who sees what is decided by the callers through [`about_json`]: `description` and `url` for whoever may `read` the entry, `note` and
//! `favourite` for the owner's login only. `state/memory_file.rs` keeps the text safe across a crash.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Map;
use zeroize::{Zeroize, Zeroizing};

use super::*;

/// The memory's "entry id" in its envelope (the AAD binds the file to its node and its purpose).
pub(crate) const MEMORY_ENVELOPE_ID: &str = "merge-memory";

const DESCRIPTION_MAX: usize = 200;
const URL_MAX: usize = 2_000;
const NOTE_MAX: usize = 4_000;
/// One project's memory in all, before it is sealed.
const MEMORY_MAX_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// what is remembered
// ---------------------------------------------------------------------------

/// A project's memory. Keys this build does not know are kept (`extra`), so a later 2.x's additions survive a write here.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Memory {
    #[serde(default)]
    pub(crate) dismissed: Vec<Dismissed>,
    #[serde(default)]
    pub(crate) about: BTreeMap<String, AboutRow>,
    #[serde(flatten)]
    extra: Map<String, Value>,
    /// Unknown keys beside `memory` in shape 2's outer object.
    #[serde(skip)]
    beside: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Dismissed {
    pub(crate) key: String,
    pub(crate) at: i64,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Dismissed {
    pub(crate) fn new(key: &str, at: i64) -> Self {
        Self {
            key: key.to_string(),
            at,
            extra: Map::new(),
        }
    }
}

/// What the owner wrote about one entry; an absent field was never written, or was cleared.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct AboutRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) favourite: Option<bool>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

/// People write secrets in notes, so no opened row stays in freed memory.
impl Drop for AboutRow {
    fn drop(&mut self) {
        self.description.zeroize();
        self.url.zeroize();
        self.note.zeroize();
    }
}

impl AboutRow {
    fn is_empty(&self) -> bool {
        self.description.is_none()
            && self.url.is_none()
            && self.note.is_none()
            && self.favourite.is_none()
            && self.extra.is_empty()
    }

    pub(super) fn is_favourite(&self) -> bool {
        self.favourite == Some(true)
    }

    /// Take from `other` what this row does not have (a merge); whether anything was taken.
    fn fill_blanks_from(&mut self, other: &AboutRow) -> bool {
        let before = self.clone();
        for (mine, theirs) in [
            (&mut self.description, &other.description),
            (&mut self.url, &other.url),
            (&mut self.note, &other.note),
        ] {
            if mine.is_none() {
                mine.clone_from(theirs);
            }
        }
        if !self.is_favourite() && other.is_favourite() {
            self.favourite = Some(true);
        }
        *self != before
    }
}

#[derive(Serialize, Deserialize)]
struct Shape1 {
    v: u32,
    dismissed: Vec<Dismissed>,
}

#[derive(Serialize, Deserialize)]
struct Shape2 {
    v: u32,
    memory: Memory,
    #[serde(flatten)]
    beside: Map<String, Value>,
}

impl Memory {
    pub(crate) fn holds(&self, key: &str) -> bool {
        self.dismissed.iter().any(|d| d.key == key)
    }

    /// The bytes to seal, `None` when there is nothing to remember.
    fn encode(&self) -> Option<Zeroizing<Vec<u8>>> {
        let bytes = if !self.about.is_empty() || !self.extra.is_empty() || !self.beside.is_empty() {
            serde_json::to_vec(&Shape2 {
                v: 2,
                memory: self.clone(),
                beside: self.beside.clone(),
            })
        } else if !self.dismissed.is_empty() {
            serde_json::to_vec(&Shape1 {
                v: 1,
                dismissed: self.dismissed.clone(),
            })
        } else {
            return None;
        };
        Some(Zeroizing::new(
            bytes.expect("a project memory always serialises"),
        ))
    }

    fn decode(bytes: &[u8]) -> Option<Memory> {
        #[derive(Deserialize)]
        struct Version {
            v: u32,
        }
        match serde_json::from_slice::<Version>(bytes).ok()?.v {
            1 => serde_json::from_slice::<Shape1>(bytes)
                .ok()
                .map(|s| Memory {
                    dismissed: s.dismissed,
                    ..Memory::default()
                }),
            2 => serde_json::from_slice::<Shape2>(bytes)
                .ok()
                .map(|s| Memory {
                    beside: s.beside,
                    ..s.memory
                }),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// reading and writing it
// ---------------------------------------------------------------------------

/// The node's memory, opened under its key; empty when the manifest records none. A project whose recorded memory is
/// in neither file, does not open or has a shape this build does not know is refused, never read as empty.
pub(crate) fn read_memory(state: &BrokerState, node: &str) -> Result<Memory, OpError> {
    let Some(bytes) = state.memory_bytes(node).map_err(|_| {
        OpError::Internal(
            "the merge memory is missing or does not match the digest its manifest records".into(),
        )
    })?
    else {
        return Ok(Memory::default());
    };
    let Some(node_priv) = state.hot_node_key(node) else {
        return Err(locked_refusal(state, node));
    };
    let plain = envelope::open(&bytes, &node_priv, node, MEMORY_ENVELOPE_ID)
        .map_err(|_| OpError::Internal("the merge memory failed to open".into()))?;
    use secrecy::ExposeSecret;
    Memory::decode(plain.expose_secret())
        .ok_or_else(|| OpError::Internal("the merge memory is not in the expected shape".into()))
}

/// The groups dismissed on `node`, for the tidy-up scan (ADR-192); none when the memory cannot be read.
pub(super) fn dismissed_keys(state: &BrokerState, node: &str) -> HashSet<String> {
    read_memory(state, node)
        .map(|m| m.dismissed.into_iter().map(|d| d.key).collect())
        .unwrap_or_default()
}

/// Whether the owner wrote nothing about `entry`: no description and no note (`undescribed`, doc 25 §4; an address alone says
/// where a credential is used, not what it is).
pub(super) fn is_undescribed(memory: &Memory, entry: &str) -> bool {
    memory
        .about
        .get(entry)
        .is_none_or(|row| row.description.is_none() && row.note.is_none())
}

/// A memory ready to be written: its sealed bytes (`None` removes the file) and the digest to record.
pub(crate) struct Prepared {
    pub(crate) sealed: Option<Vec<u8>>,
    pub(crate) digest: Option<String>,
}

/// Prune, check and seal `memory` for `node`; writes nothing. A row goes when its entry is neither in the manifest nor in
/// the removal archive it could still come back from. `arriving` is an entry that joins the node in this same commit.
fn prepare(
    state: &BrokerState,
    node: &str,
    mut memory: Memory,
    arriving: Option<&str>,
) -> Result<Prepared, OpError> {
    {
        let manifests = state.manifests.read().expect("manifests poisoned");
        let live: HashSet<&str> = manifests
            .get(node)
            .map(|m| m.entries.iter().map(|e| e.id.as_str()).collect())
            .unwrap_or_default();
        memory.about.retain(|id, row| {
            !row.is_empty()
                && (live.contains(id.as_str())
                    || arriving == Some(id.as_str())
                    || (is_plain_id(id)
                        && credmgr_store::atomic::exists(&state.paths.removed_entry_env(node, id))))
        });
    }
    let Some(payload) = memory.encode() else {
        return Ok(Prepared {
            sealed: None,
            digest: None,
        });
    };
    if payload.len() > MEMORY_MAX_BYTES {
        return Err(OpError::Malformed(format!(
            "this project's descriptions and notes would take more than {} MiB in all",
            MEMORY_MAX_BYTES / (1024 * 1024)
        )));
    }
    let node_pub = state
        .node_public_key(node)
        .ok_or_else(|| OpError::NotFound(format!("no node {node}")))?;
    let sealed = envelope::seal(&payload, &node_pub, node, MEMORY_ENVELOPE_ID)
        .map_err(|_| OpError::Internal("failed to seal the merge memory".into()))?;
    Ok(Prepared {
        digest: Some(sha256_hex(&sealed)),
        sealed: Some(sealed),
    })
}

/// A row's key is joined into a path only when it could be an entry id.
fn is_plain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Seal `memory` to the node's key (or remove the file when it is empty) and record its digest; returns the
/// node's new generation. The caller holds the node's write lock; the dispatcher's write-through commits it.
pub(super) fn write_memory(
    state: &BrokerState,
    node: &str,
    memory: Memory,
) -> Result<u64, OpError> {
    let prepared = prepare(state, node, memory, None)?;
    // Held from the first file to the digest, so another request's write-through never commits one without the other.
    let one_writer = state.hold_persist_lock();
    state
        .lay_down_memory(&one_writer, node, prepared.sealed.as_deref())
        .map_err(|e| OpError::Internal(format!("writing the merge memory: {e}")))?;
    let generation = state.set_manifest_merge(node, prepared.digest);
    #[cfg(feature = "test-utils")]
    state
        .memory_fault_point(crate::state::MemoryFault::AfterDigest)
        .map_err(|e| OpError::Internal(e.to_string()))?;
    Ok(generation)
}

/// Both memories of an `entry.move` when the entry has a row: `(source without it, destination with it)`, sealed and
/// ready. `None` when it has none, and then neither memory is touched. Refuses, before anything is written, when the
/// source's memory cannot be read (it might hold a row) or the destination's cannot take the row.
pub(crate) fn prepare_move(
    state: &BrokerState,
    from: &str,
    to: &str,
    entry: &str,
) -> Result<Option<(Prepared, Prepared)>, OpError> {
    let explain = |node: &str, e: OpError| {
        match e {
        OpError::Internal(why) => OpError::Internal(format!(
            "{node}'s descriptions and notes cannot be read ({why}) — nothing was moved; run `credmgr doctor`"
        )),
        other => other,
    }
    };
    let mut source = read_memory(state, from).map_err(|e| explain(from, e))?;
    let Some(row) = source.about.remove(entry) else {
        return Ok(None);
    };
    let mut destination = read_memory(state, to).map_err(|e| explain(to, e))?;
    destination.about.insert(entry.to_string(), row);
    Ok(Some((
        prepare(state, from, source, None)?,
        prepare(state, to, destination, Some(entry))?,
    )))
}

/// After a merge: each kept entry's row takes what it lacks from the merged entries' rows, in their order (theirs stay, for
/// the seven days an undo can bring them back). Answers the node's generation when a row changed. The caller holds the
/// node's write lock.
pub(super) fn absorb_rows(
    state: &BrokerState,
    node: &str,
    merges: &[(&str, Vec<&str>)],
) -> Result<Option<u64>, OpError> {
    let mut memory = read_memory(state, node)?;
    let mut changed = false;
    for (keep, dropped) in merges {
        let mut row = memory.about.get(*keep).cloned().unwrap_or_default();
        let mut filled = false;
        for id in dropped {
            if let Some(theirs) = memory.about.get(*id) {
                filled |= row.fill_blanks_from(theirs);
            }
        }
        if filled {
            memory.about.insert((*keep).to_string(), row);
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    write_memory(state, node, memory).map(Some)
}

// ---------------------------------------------------------------------------
// showing it
// ---------------------------------------------------------------------------

/// One entry's `about`: `{description, url}`, and `note`, `favourite` when `owner` (the owner's login, ADR-193 point 5).
pub(super) fn about_json(row: Option<&AboutRow>, owner: bool) -> Value {
    let mut about = json!({
        "description": row.and_then(|r| r.description.as_deref()),
        "url": row.and_then(|r| r.url.as_deref()),
    });
    if owner {
        about["note"] = json!(row.and_then(|r| r.note.as_deref()));
        about["favourite"] = json!(row.is_some_and(AboutRow::is_favourite));
    }
    about
}

/// What a row of `entry.list` says for the owner's login: the description, the favourite mark, and that there is a note.
pub(super) fn add_to_list_row(body: &mut Value, memory: &Memory, entry: &str) {
    let row = memory.about.get(entry);
    body["description"] = json!(row.and_then(|r| r.description.as_deref()));
    body["favourite"] = json!(row.is_some_and(AboutRow::is_favourite));
    body["hasNote"] = json!(row.is_some_and(|r| r.note.is_some()));
}

/// Put `about` on `entry.get`'s answer (or one exported entry). The caller has checked `read` and that the node shows its names.
pub(super) fn add_about(
    body: &mut Value,
    memory: &Result<Memory, OpError>,
    entry: &str,
    owner: bool,
) {
    match memory {
        Ok(m) => body["about"] = about_json(m.about.get(entry), owner),
        Err(_) => {
            body["about"] = Value::Null;
            body["aboutUnreadable"] = json!(true);
        }
    }
}

// ---------------------------------------------------------------------------
// maintenance.doctor {setAsideMemory}
// ---------------------------------------------------------------------------

/// The project `maintenance.doctor {setAsideMemory}` names, once its caller may give up that project's texts: the owner's
/// login with `Admin` there, the project unlocked, and `apply` said out loud (the op's own default is to apply).
pub(super) fn set_aside_target<'a>(
    state: &BrokerState,
    scope: &BrokerScope,
    now: i64,
    params: &'a Value,
    rebuild: bool,
) -> Result<Option<&'a str>, OpError> {
    let node = match params.get("setAsideMemory") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(node)) => node.as_str(),
        Some(_) => {
            return Err(OpError::Malformed(
                "params.setAsideMemory must be a project id".into(),
            ))
        }
    };
    if rebuild || !params.get("apply").is_some_and(Value::is_boolean) {
        return Err(OpError::Malformed(
            "params.setAsideMemory needs `apply` true or false, and goes without rebuildRegistry"
                .into(),
        ));
    }
    owner_session(state, scope)?;
    let known = state
        .registry
        .read()
        .expect("registry poisoned")
        .nodes
        .contains_key(node);
    if !known || node == ORPHAN_ID {
        return Err(OpError::NotFound(format!("no project {node}")));
    }
    human_admin_on(state, scope, node, now)?;
    if node_is_locked(state, node) {
        return Err(locked_refusal(state, node));
    }
    Ok(Some(node))
}

/// Give up a memory that neither file holds any more (ADR-194, doc 25 §3): what is there is renamed, never deleted, the
/// digest is cleared, and the project starts with an empty one. Refused for a memory that can still be read, from this
/// process or from what is committed. With `apply` false it says what it would do. Answers the row for `fixes`.
///
/// The files move first. A crash after that leaves the digest and no file: still `about_unreadable`, and this runs again.
pub(super) fn set_aside(
    state: &BrokerState,
    root_key: &[u8; 32],
    node: &str,
    apply: bool,
    now: i64,
) -> Result<Value, OpError> {
    use credmgr_store::{atomic, manifest, verify};
    let failed = |e: credmgr_store::error::StoreError| {
        OpError::Internal(format!("setting the project memory aside: {e}"))
    };
    let node_lock = state.node_write_lock(node);
    let _guard = node_lock.lock().expect("node write lock poisoned");
    let one_writer = state.hold_persist_lock();

    let live = state
        .manifests
        .read()
        .expect("manifests poisoned")
        .get(node)
        .cloned();
    let committed = manifest::load(&state.paths, root_key, node)
        .map_err(failed)?
        .body;
    // A file that cannot be read just now is an error here, not a file to give up.
    let lost = |body: &credmgr_store::manifest::ManifestBody| -> Result<bool, OpError> {
        Ok(body.merge_sha256.is_some()
            && verify::find_merge_mismatch(&state.paths, node, body)
                .map_err(failed)?
                .is_some())
    };
    let live_lost = live.as_ref().map(&lost).transpose()?.unwrap_or(false);
    let committed_lost = lost(&committed)?;
    if !live_lost && !committed_lost {
        return Err(OpError::Malformed(format!(
            "{node}'s descriptions and notes can be read; there is nothing to set aside"
        )));
    }
    if live_lost && !committed_lost && committed.merge_sha256.is_some() {
        return Err(OpError::Internal(format!(
            "{node}'s last saved descriptions and notes are still on disk — lock and unlock the vault to read them; nothing was changed"
        )));
    }
    if !apply {
        return Ok(json!({ "node": node, "type": "would-set-aside-memory" }));
    }
    let mut files: Vec<String> = Vec::new();
    if live_lost {
        for path in [
            state.paths.merge_env(node),
            state.paths.merge_env_prev(node),
        ] {
            if !atomic::exists(&path) {
                continue;
            }
            let to = free_damaged_name(&path);
            atomic::move_file(&path, &to).map_err(failed)?;
            files.extend(to.file_name().map(|n| n.to_string_lossy().into_owned()));
        }
        state.set_manifest_merge(node, None);
    }
    // Not lost in memory: an earlier run got this far and only its save failed.
    drop(one_writer);
    state.persist(now).map_err(failed)?;
    Ok(json!({ "node": node, "type": "memory-set-aside", "files": files }))
}

/// `<file>.damaged`, or `<file>.damaged.2` and on: an earlier damaged file is never written over.
fn free_damaged_name(path: &std::path::Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut to = path.with_file_name(format!("{name}.damaged"));
    let mut n = 2u32;
    while to.symlink_metadata().is_ok() {
        to = path.with_file_name(format!("{name}.damaged.{n}"));
        n += 1;
    }
    to
}

// ---------------------------------------------------------------------------
// entry.about_set
// ---------------------------------------------------------------------------

/// The parameters `entry.about_set` knows; anything else is refused.
const ABOUT_KEYS: &[&str] = &[
    "node",
    "entry",
    "generation",
    "description",
    "url",
    "note",
    "favourite",
];

/// Refuse a parameter the op does not know: a misspelt field must not look like a change that was made. (`presence` is
/// the server's own: a login approving a new program attaches it to whatever it retries, doc 30 B-6.)
pub(super) fn known_about_keys(params: &Value) -> Result<(), OpError> {
    let unknown = params.as_object().and_then(|o| {
        o.keys()
            .find(|k| !ABOUT_KEYS.contains(&k.as_str()) && *k != "presence")
    });
    match unknown {
        // The key itself is not repeated: it is caller text, and this op's texts are not echoed.
        Some(_) => Err(OpError::Malformed(format!(
            "entry.about_set takes only: {}",
            ABOUT_KEYS.join(", ")
        ))),
        None => Ok(()),
    }
}

/// The fields `entry.about_set` may change, as they came: `None` is an absent key (unchanged); `null` and `""` clear.
pub(super) struct AboutChange<'a> {
    pub(super) description: Option<&'a Value>,
    pub(super) url: Option<&'a Value>,
    pub(super) note: Option<&'a Value>,
    pub(super) favourite: Option<&'a Value>,
}

/// A text parameter: `None` unchanged, `Some(None)` cleared, `Some(Some(_))` set.
fn text_of(
    given: Option<&Value>,
    what: &str,
    max: usize,
) -> Result<Option<Option<String>>, OpError> {
    let raw = match given {
        None => return Ok(None),
        Some(Value::Null) => return Ok(Some(None)),
        Some(Value::String(s)) => s,
        Some(_) => return Err(OpError::Malformed(format!("params.{what} must be text"))),
    };
    if raw.trim().is_empty() {
        return Ok(Some(None));
    }
    // A note keeps its own layout; a pasted line does not need the space around it.
    let text = if what == "note" { raw } else { raw.trim() };
    if text.chars().count() > max {
        return Err(OpError::Malformed(format!(
            "params.{what} is at most {max} characters"
        )));
    }
    Ok(Some(Some(text.to_string())))
}

/// One line: no control character, and none of Unicode's own line and paragraph separators.
fn one_line(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// A web address is text to show, never fetched: `http` or `https`, one line, a host, and no `user:password@` in it.
fn check_url(url: &str) -> Result<(), OpError> {
    let refuse = |why: &str| Err(OpError::Malformed(format!("params.url {why}")));
    if !one_line(url) {
        return refuse("must be one line with no control characters");
    }
    let rest = ["http://", "https://"].iter().find_map(|scheme| {
        url.get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
            .then(|| &url[scheme.len()..])
    });
    let Some(rest) = rest else {
        return refuse("must start with http:// or https://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return refuse("has no host");
    }
    if authority.contains('@') {
        return refuse("must not carry a user name or a password; store those as an entry");
    }
    Ok(())
}

/// `entry.about_set` (spec §3.1): the owner's login with `Admin` on the project, an unlocked project, the entry, and the
/// generation the caller last read. No second factor, as for tags. The sealed entry is neither read nor written.
pub(super) fn entry_about_set(
    state: &BrokerState,
    scope: &BrokerScope,
    now: i64,
    target_node: &str,
    entry_id: &str,
    expected_generation: u64,
    change: AboutChange<'_>,
) -> Result<Value, OpError> {
    let description = text_of(change.description, "description", DESCRIPTION_MAX)?;
    if let Some(Some(d)) = &description {
        if !one_line(d) {
            return Err(OpError::Malformed(
                "params.description must be one line; use the note for more".into(),
            ));
        }
    }
    let url = text_of(change.url, "url", URL_MAX)?;
    if let Some(Some(u)) = &url {
        check_url(u)?;
    }
    let note = text_of(change.note, "note", NOTE_MAX)?;
    let favourite = match change.favourite {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) if s.is_empty() => Some(None),
        Some(Value::Bool(b)) => Some(b.then_some(true)),
        Some(_) => {
            return Err(OpError::Malformed(
                "params.favourite must be true or false".into(),
            ))
        }
    };
    if description.is_none() && url.is_none() && note.is_none() && favourite.is_none() {
        return Err(OpError::Malformed(
            "give at least one of params.description, url, note, favourite".into(),
        ));
    }

    owner_session(state, scope)?;
    if target_node == ORPHAN_ID {
        return Err(OpError::Malformed(
            "the orphan node holds sealed entries; nothing is written about them".into(),
        ));
    }
    if !state
        .registry
        .read()
        .expect("registry poisoned")
        .nodes
        .contains_key(target_node)
    {
        return Err(OpError::NotFound(format!("no node {target_node}")));
    }
    human_admin_on(state, scope, target_node, now)?;
    if node_is_locked(state, target_node) {
        return Err(locked_refusal(state, target_node));
    }

    let node_lock = state.node_write_lock(target_node);
    let _guard = node_lock.lock().expect("node write lock poisoned");
    let current_generation = {
        let manifests = state.manifests.read().expect("manifests poisoned");
        let body = manifests.get(target_node);
        if !body.is_some_and(|b| b.entries.iter().any(|e| e.id == entry_id)) {
            return Err(OpError::NotFound(format!(
                "no entry {entry_id} on node {target_node}"
            )));
        }
        body.map_or(0, |b| b.generation)
    };
    if expected_generation != current_generation {
        return Err(OpError::Conflict {
            node_id: target_node.to_string(),
            expected_generation,
            current_generation,
        });
    }

    let mut memory = read_memory(state, target_node)?;
    let before = memory.about.get(entry_id).cloned().unwrap_or_default();
    let mut row = before.clone();
    if let Some(d) = description {
        row.description = d;
    }
    if let Some(u) = url {
        row.url = u;
    }
    if let Some(n) = note {
        row.note = n;
    }
    if let Some(f) = favourite {
        row.favourite = f;
    }
    let about = about_json(Some(&row), true);
    let generation = if row == before {
        current_generation
    } else {
        // An emptied row is dropped by the write.
        memory.about.insert(entry_id.to_string(), row);
        write_memory(state, target_node, memory)?
    };
    Ok(json!({
        "node": target_node, "entry": entry_id, "about": about, "generation": generation,
    }))
}

/// What the audit record of an allowed `entry.about_set` says: the fields it set or cleared, never their text.
pub(crate) fn about_audit_detail(params: &Value) -> Option<String> {
    let named: Vec<&str> = ["description", "url", "note", "favourite"]
        .into_iter()
        .filter(|k| params.get(*k).is_some())
        .collect();
    (!named.is_empty()).then(|| format!("about: {}", named.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ops/merge_ops.rs`'s structs as 2.11.0 shipped them. Never edit: this is what an older build does with the file.
    mod frozen_2_11_0 {
        use serde::{Deserialize, Serialize};

        #[derive(Debug, Default, Serialize, Deserialize)]
        pub struct Memory {
            pub v: u32,
            pub dismissed: Vec<Dismissed>,
        }

        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct Dismissed {
            pub key: String,
            pub at: i64,
        }
    }

    fn row(description: &str) -> AboutRow {
        let mut row = AboutRow::default();
        row.description = Some(description.into());
        row
    }

    #[test]
    fn a_memory_without_rows_keeps_shape_1_byte_for_byte() {
        let memory = Memory {
            dismissed: vec![Dismissed::new("e_1+e_2", 7), Dismissed::new("e_3+e_4", 8)],
            ..Memory::default()
        };
        let bytes = memory.encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            r#"{"v":1,"dismissed":[{"key":"e_1+e_2","at":7},{"key":"e_3+e_4","at":8}]}"#
        );
        let old: frozen_2_11_0::Memory = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&old).unwrap(),
            *bytes,
            "2.11.0 writes the same bytes"
        );
        assert_eq!(Memory::decode(&bytes).unwrap(), memory);
        assert!(Memory::default().encode().is_none(), "nothing, no file");
    }

    #[test]
    fn shape_2_round_trips_and_a_2_11_0_build_refuses_it() {
        let mut memory = Memory {
            dismissed: vec![Dismissed::new("e_1+e_2", 7)],
            ..Memory::default()
        };
        let mut full = row("the billing key");
        full.url = Some("https://example.test/".into());
        full.note = Some("two\nlines".into());
        full.favourite = Some(true);
        memory.about.insert("e_1".into(), full);
        let bytes = memory.encode().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            concat!(
                r#"{"v":2,"memory":{"dismissed":[{"key":"e_1+e_2","at":7}],"#,
                r#""about":{"e_1":{"description":"the billing key","url":"https://example.test/","#,
                r#""note":"two\nlines","favourite":true}}}}"#
            )
        );
        assert_eq!(Memory::decode(&bytes).unwrap(), memory);
        assert!(
            serde_json::from_slice::<frozen_2_11_0::Memory>(&bytes).is_err(),
            "an older build must refuse, or its next dismissal would erase the rows"
        );
    }

    #[test]
    fn keys_a_later_build_adds_survive_and_any_other_version_is_refused() {
        let later = br#"{"v":2,"memory":{"dismissed":[],"about":{"e_1":{"colour":"red"}},"order":["e_1"]},"beside":1}"#;
        let memory = Memory::decode(later).unwrap();
        assert!(
            !memory.about["e_1"].is_empty(),
            "a row of unknown keys is a row"
        );
        let again: Value = serde_json::from_slice(&memory.encode().unwrap()).unwrap();
        assert_eq!(again, serde_json::from_slice::<Value>(later).unwrap());

        for bad in [
            &br#"{"v":3,"memory":{"dismissed":[],"about":{}}}"#[..],
            br#"{"v":0,"dismissed":[]}"#,
            br#"{"dismissed":[]}"#,
            br#"{"v":2,"dismissed":[]}"#,
            b"not json",
        ] {
            assert!(Memory::decode(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_web_address_is_http_with_a_host_and_no_login_in_it() {
        for good in [
            "https://example.test",
            "HTTP://example.test:8080/a?b=c@d#e",
            "https://example.test/@name",
        ] {
            assert!(check_url(good).is_ok(), "{good}");
        }
        for bad in [
            "example.test",
            "ftp://example.test",
            "javascript:alert(1)",
            "https://",
            "https:///path",
            "https://user@example.test",
            "https://a\\@example.test",
            "https://example.test/\u{7}",
            "https://example.test/a\nb",
            "é",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        // Put together here, so that no address with a login in it stands in a tracked file.
        assert!(check_url(&format!("https://{}@example.test/", "name:word")).is_err());
    }

    #[test]
    fn a_merge_fills_blanks_only_and_the_audit_names_fields_not_text() {
        let mut kept = row("mine");
        let mut theirs = row("not taken");
        theirs.note = Some("theirs".into());
        theirs.favourite = Some(true);
        assert!(kept.fill_blanks_from(&theirs));
        assert_eq!(kept.description.as_deref(), Some("mine"));
        assert_eq!(kept.note.as_deref(), Some("theirs"));
        assert!(kept.is_favourite());
        assert!(
            !kept.fill_blanks_from(&theirs),
            "a second time changes nothing"
        );

        let detail =
            about_audit_detail(&json!({ "node": "a", "note": "hunter2", "url": null })).unwrap();
        assert_eq!(detail, "about: url, note");
    }
}
