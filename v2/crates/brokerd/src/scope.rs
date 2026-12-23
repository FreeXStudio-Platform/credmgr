//! Scope resolution — `06_ACCESS_GRAPH.md §4`. Turns "who just connected,
//! and what token (if any) did they present" into the [`BrokerScope`] every
//! operation checks a requested capability against before `resolve()` ever
//! runs.

use credmgr_core::access::Origin;
use credmgr_core::registry::{AgentAccess, Capability, Registry, GLOBAL_ID};

use crate::binding::Verdict;
use crate::token::{AgentLookup, Token, TokenStore};
use credmgr_ipc::PeerIdentity;

#[derive(Clone, PartialEq)]
pub struct BrokerScope {
    pub node_id: String,
    /// The ceiling — `resolve()` is checked in addition to this, never
    /// instead of it (`06 §4`: "cannot be raised at runtime").
    pub capabilities: Vec<Capability>,
    pub origin: Origin,
    /// The presented token's id — **the bearer secret** (ADR-077). Used to look
    /// the session up and for nothing else: it is never recorded, returned or
    /// printed. A session is named in the audit log by its
    /// [`crate::token::Token::public_id`] instead.
    pub token_id: Option<String>,
    pub bound_workdir: Option<String>,
}

/// ADR-164 review P2-5: the scope carries a copy of the presented bearer for the length of one request; it is wiped
/// when the scope goes, whichever kind of bearer it is.
impl Drop for BrokerScope {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(t) = self.token_id.as_mut() {
            t.zeroize();
        }
    }
}

/// `Debug` shows that a token is present, never what it is (ADR-077).
impl std::fmt::Debug for BrokerScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerScope")
            .field("node_id", &self.node_id)
            .field("capabilities", &self.capabilities)
            .field("origin", &self.origin)
            .field(
                "token_id",
                &self.token_id.as_ref().map(|_| "<bearer, redacted>"),
            )
            .field("bound_workdir", &self.bound_workdir)
            .finish()
    }
}

impl BrokerScope {
    pub fn holds(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// `06_ACCESS_GRAPH.md §3`'s capability table, applied to a node's
/// `agentAccess` policy — the read/write split a cwd-scoped caller (no
/// token) gets. Not itself spelled out as a table in the docs; this is the
/// reading consistent with `08 §3`'s capability semantics: read-write agents
/// get everything short of `admin`/`notes` (both require an explicit grant
/// regardless of `agentAccess` — `06 §3`: "`notes` ... must be granted
/// explicitly, never inherited by default"); read-only agents can see and
/// reveal but not write; `none` gets nothing, full stop.
pub fn capabilities_for_agent_access(access: AgentAccess) -> Vec<Capability> {
    match access {
        AgentAccess::ReadWrite => vec![
            Capability::List,
            Capability::Read,
            Capability::Reveal,
            Capability::Create,
            Capability::Update,
        ],
        AgentAccess::ReadOnly => vec![Capability::List, Capability::Read, Capability::Reveal],
        AgentAccess::None => vec![],
    }
}

/// A registered `workdirs[]` entry matches `cwd` if `cwd` equals it or is a
/// subdirectory of it ("launched inside", `02 §3`). Longest match wins so a
/// sub-node's own `workdirs` entry beats an ancestor's.
pub(crate) fn match_workdir<'a>(registry: &'a Registry, cwd: &str) -> Option<&'a str> {
    let mut best: Option<(&str, &str)> = None;
    for (node_id, node) in &registry.nodes {
        for wd in &node.workdirs {
            let matches = cwd == wd || cwd.starts_with(&format!("{wd}/"));
            if matches && best.is_none_or(|(b, _)| wd.len() > b.len()) {
                best = Some((wd.as_str(), node_id.as_str()));
            }
        }
    }
    best.map(|(_, id)| id)
}

/// Doc 30 A-15 (1): a node's **project** — the node itself at depth 1 (or Global at depth 0), its depth-1 ancestor
/// at depth 2. `None` for a node the registry does not hold.
pub(crate) fn project_of<'a>(registry: &'a Registry, node_id: &'a str) -> Option<&'a str> {
    let mut id = node_id;
    // The registry's depth is at most 2 (`02 §1`); the bound only keeps a malformed parent cycle finite.
    for _ in 0..8 {
        let node = registry.nodes.get(id)?;
        match node.parent_id.as_deref() {
            Some(parent) if node.depth > 1 => id = parent,
            _ => return Some(id),
        }
    }
    None
}

/// ADR-174 item 4: is `cwd` inside one of `node_id`'s own registered folders (equal to one, or beneath it)? Unlike
/// [`match_workdir`] this does not ask which node owns the folder most closely: a folder nested under another
/// node's still belongs to the project that registered the outer one.
pub(crate) fn cwd_within_node_workdirs(registry: &Registry, node_id: &str, cwd: &str) -> bool {
    registry.nodes.get(node_id).is_some_and(|n| {
        n.workdirs
            .iter()
            .any(|wd| cwd == wd || cwd.starts_with(&format!("{wd}/")))
    })
}

/// ADR-174 item 4: a login minted by an unlock made from inside a project's folder is a **project login**
/// (`Origin::Cli`, that project's node, the folder recorded). Every other session token is the owner's
/// (`Origin::HumanUi`, Global) or a fixture's without a folder, and is unaffected.
pub(crate) fn is_project_login(
    node_id: &str,
    origin: Origin,
    bound_workdir: &Option<String>,
) -> bool {
    origin == Origin::Cli && bound_workdir.is_some() && node_id != GLOBAL_ID
}

#[derive(Debug, Clone, PartialEq)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    pub detail: String,
    /// The audit record's `decision` when the anomaly itself decided something (doc 30 A-15: `deny` or `allow`);
    /// `None` for a signal that decides nothing.
    pub decision: Option<&'static str>,
    /// The node the record is filed under when it is not the request's scope (A-15 files it under the token's
    /// node, whose scope the refused request no longer has).
    pub file_under: Option<String>,
    /// What the server answers before dispatch instead of serving the request, if anything.
    pub refusal: Option<ScopeRefusal>,
}

impl Anomaly {
    fn signal(kind: AnomalyKind, detail: String) -> Anomaly {
        Anomaly {
            kind,
            detail,
            decision: None,
            file_under: None,
            refusal: None,
        }
    }
}

/// A presented token that is live but is not honoured for this peer, and how the server answers for it. The
/// `TOKENLESS_OK_OPS` are answered as for a caller with no token instead (doc 30 A-15 (2), B-8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeRefusal {
    /// Doc 30 A-15: an agent token presented from a folder registered to another project: `node_access_denied`.
    /// Names the token by its public id and its own node, never the other node or the folder.
    AgentTokenOtherProject { public_id: String, node_id: String },
    /// Doc 30 B-6: a login presented through a program other than a shell or `credmgr` that the owner has not
    /// approved: `presence_required` until a presence proof approves `program` for this login.
    ProgramNeedsPresence {
        public_id: String,
        program: crate::binding::Program,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    /// A token's `boundWorkdir` disagrees with the presenting process's
    /// live cwd (`06 §4`, `05 §7`).
    TokenWorkdirMismatch,
    /// An agent token presented from a folder registered to another node — a sign it was copied to where it does
    /// not belong. Doc 30 A-15 (superseding ADR-164 review P2-10): refused (`decision: deny`) when that folder is
    /// another **project's**; logged with `decision: allow` when it belongs to another node of the token's own
    /// project.
    AgentTokenWorkdirMismatch,
    /// ADR-174 item 4: a project login presented from outside its project's registered folders. The request is
    /// refused (the login is not honoured); the record names only the session, never the project or the folder.
    ProjectLoginWrongFolder,
    /// Doc 30 B-4: a login presented by a process that is not on its binding's path (not the minting process, not
    /// a descendant of its anchor, or below a `credmgr run`). Not honoured, not revoked.
    LoginOutsideItsProcess,
    /// Doc 30 B-6: a login presented through a program the owner has not approved.
    LoginThroughUnapprovedProgram,
}

/// `06_ACCESS_GRAPH.md §4`'s resolution order. Returns the scope plus any
/// anomaly the resolution itself surfaced (a mismatch never blocks the
/// request — "the request still proceeds under the token" — it only gets
/// logged).
pub fn resolve_scope(
    registry: &Registry,
    tokens: &TokenStore,
    peer: &PeerIdentity,
    presented_token: Option<&str>,
) -> (BrokerScope, Option<Anomaly>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    resolve_scope_at(registry, tokens, peer, presented_token, now)
}

/// ADR-164: what an agent token may hold on `node_id` right now — the token's
/// own capabilities, cut down to what the node's `agentAccess` gives an agent
/// today. The owner narrowing a node's agent access narrows every token on it
/// at the next request; a node that is gone gives nothing.
pub fn agent_token_ceiling(
    registry: &Registry,
    node_id: &str,
    capabilities: &[Capability],
) -> Vec<Capability> {
    let ceiling = registry.nodes.get(node_id).map_or_else(Vec::new, |n| {
        capabilities_for_agent_access(n.policy.agent_access)
    });
    capabilities
        .iter()
        .copied()
        .filter(|c| ceiling.contains(c))
        .collect()
}

/// [`resolve_scope`] at a given time — the clock an agent token's expiry is
/// read against (the server passes the request's own `now`).
pub fn resolve_scope_at(
    registry: &Registry,
    tokens: &TokenStore,
    peer: &PeerIdentity,
    presented_token: Option<&str>,
    now: i64,
) -> (BrokerScope, Option<Anomaly>) {
    // 1a. ADR-164: an agent token — exactly one node, its own capability subset
    // under the node's agent ceiling, `origin: agent`. A dead or unknown one
    // falls through like a dead login does, and the server refuses it
    // (`session_expired`, ADR-068).
    if let Some(bearer) = presented_token.filter(|b| crate::token::is_agent_bearer(b)) {
        if let AgentLookup::Live(t) = tokens.lookup_agent(bearer, now) {
            // Review P1-1: a token whose node is not in the registry (sealed, or gone some other way) is dead, not
            // dormant: it is revoked here, so a restore or a new node under the same id never revives it.
            if !registry.nodes.contains_key(&t.node_id) {
                tokens.kill_agent(&t.public_id, crate::token::AgentTokenDeath::NodeGone, now);
            } else {
                let capabilities = agent_token_ceiling(registry, &t.node_id, &t.capabilities);
                // Re-review N-4: the record is filed under the token's own node, whose readers may not see the other
                // node, so it names neither that node nor the folder.
                // Doc 30 A-15: a folder registered to another **project** refuses the token (an unreadable cwd, a
                // folder outside every registered one, or one of T's own project, does not).
                let mut other_project = false;
                let anomaly = peer.cwd().and_then(|cwd| {
                    let other = match_workdir(registry, cwd)?;
                    if other == t.node_id {
                        return None;
                    }
                    other_project = project_of(registry, other) != project_of(registry, &t.node_id);
                    let mut a = Anomaly::signal(
                        AnomalyKind::AgentTokenWorkdirMismatch,
                        if other_project {
                            format!(
                                "agent token {} for node {} presented from a folder registered to another project",
                                t.public_id, t.node_id
                            )
                        } else {
                            format!(
                                "agent token {} for node {} presented from a folder of another node of its project",
                                t.public_id, t.node_id
                            )
                        },
                    );
                    a.file_under = Some(t.node_id.clone());
                    a.decision = Some(if other_project { "deny" } else { "allow" });
                    if other_project {
                        a.refusal = Some(ScopeRefusal::AgentTokenOtherProject {
                            public_id: t.public_id.clone(),
                            node_id: t.node_id.clone(),
                        });
                    }
                    Some(a)
                });
                if other_project {
                    // Not honoured: the caller is answered as a token-less one would be (A-15 (2)).
                    return (tokenless_scope(registry, peer), anomaly);
                }
                return (
                    BrokerScope {
                        node_id: t.node_id,
                        capabilities,
                        origin: Origin::Agent,
                        token_id: Some(bearer.to_string()),
                        bound_workdir: None,
                    },
                    anomaly,
                );
            }
        }
    }
    // ADR-174 item 4: set when a project login is presented from outside its project's folders. It is not honoured,
    // so the caller falls through to the scope its folder gives it, and the server answers `session_expired`
    // (a presented token that names no scope, ADR-068) and files this record.
    let mut wrong_folder: Option<Anomaly> = None;
    // 1. Explicit token — its nodeId wins, always.
    if let Some(token_id) = presented_token.filter(|b| !crate::token::is_agent_bearer(b)) {
        if let Some(token) = tokens.get(token_id) {
            // Doc 30 B-3…B-6, before the ADR-174 folder check (B-7: a project login must pass both).
            match tokens.binding_verdict(&token, peer, now) {
                Verdict::Honoured => {}
                Verdict::Revoke => {
                    // B-3: the anchor is gone or runs something else; the login ends now, as if its idle clock had
                    // run out, and the request answers `session_expired`.
                    tokens.revoke(&token.id);
                    return (tokenless_scope(registry, peer), None);
                }
                Verdict::Outside => {
                    return (
                        tokenless_scope(registry, peer),
                        Some(Anomaly::signal(
                            AnomalyKind::LoginOutsideItsProcess,
                            outside_detail(&tokens.binding_env(), &token, peer),
                        )),
                    );
                }
                Verdict::NeedsPresence(program) => {
                    let mut a = Anomaly::signal(
                        AnomalyKind::LoginThroughUnapprovedProgram,
                        format!(
                            "login {} ({}) presented through {} (pid {}), which the owner has not approved",
                            token.public_id,
                            token.binding.as_ref().map_or("unbound", |b| b.kind.as_str()),
                            program.name,
                            program.proc.pid
                        ),
                    );
                    a.refusal = Some(ScopeRefusal::ProgramNeedsPresence {
                        public_id: token.public_id.clone(),
                        program,
                    });
                    return (tokenless_scope(registry, peer), Some(a));
                }
            }
            let Token {
                id,
                public_id,
                node_id,
                capabilities,
                origin,
                bound_workdir,
                binding: _,
            } = token;
            if is_project_login(&node_id, origin, &bound_workdir) {
                let inside = peer
                    .cwd()
                    .is_some_and(|cwd| cwd_within_node_workdirs(registry, &node_id, cwd));
                if !inside {
                    wrong_folder = Some(Anomaly::signal(
                        AnomalyKind::ProjectLoginWrongFolder,
                        format!(
                            "login {public_id} (a project login) presented from outside its project's folders"
                        ),
                    ));
                }
            }
            if wrong_folder.is_none() {
                // ADR-077: this detail is written to the plaintext audit log and
                // returned by `audit.tail`, so it names the session by its public
                // id. It used to interpolate `id` — the bearer — which handed any
                // process that could read the feed a login to replay.
                let anomaly = match (&bound_workdir, peer.cwd()) {
                    (Some(bound), Some(live)) if bound != live => Some(Anomaly::signal(
                        AnomalyKind::TokenWorkdirMismatch,
                        format!(
                            "session {public_id} bound to {bound:?}, presenting process cwd is {live:?}"
                        ),
                    )),
                    _ => None,
                };
                return (
                    BrokerScope {
                        node_id,
                        capabilities,
                        origin,
                        token_id: Some(id),
                        bound_workdir,
                    },
                    anomaly,
                );
            }
        }
    }

    (tokenless_scope(registry, peer), wrong_folder)
}

/// B-4's audit detail: the login's public id, its binding kind and anchor pid, and who asked (the peer's pid and
/// executable), never its folder.
fn outside_detail(env: &crate::binding::BindingEnv, token: &Token, peer: &PeerIdentity) -> String {
    let (kind, anchor) = token
        .binding
        .as_ref()
        .map_or(("unbound", 0), |b| (b.kind.as_str(), b.anchor.pid));
    format!(
        "login {} (bound {kind} to pid {anchor}) presented by {}, which is not on its process path",
        token.public_id,
        crate::binding::who_asked(env, peer)
    )
}

/// Steps 2 and 3 of `06 §4`: the scope of a caller that presents no token (or one that is not honoured).
fn tokenless_scope(registry: &Registry, peer: &PeerIdentity) -> BrokerScope {
    tokenless_scope_under(registry, peer, crate::format3_seams::folder_scope(registry))
}

/// [`tokenless_scope`] under a given `vault.folderScope` (doc 30 A-10). Under `recognise` a registered folder only
/// recognises its caller as an agent: Global with `list`, exactly what an unknown folder gets.
fn tokenless_scope_under(
    registry: &Registry,
    peer: &PeerIdentity,
    folder_scope: crate::format3_seams::FolderScope,
) -> BrokerScope {
    // 2. No token, cwd matches a registered workdirs[] entry (only while `vault.folderScope` is `scope`).
    if let Some(cwd) = peer.cwd() {
        if let Some(node_id) = match_workdir(registry, cwd)
            .filter(|_| folder_scope == crate::format3_seams::FolderScope::Scope)
        {
            let access = registry
                .nodes
                .get(node_id)
                .map(|n| n.policy.agent_access)
                .unwrap_or(AgentAccess::None);
            return BrokerScope {
                node_id: node_id.to_string(),
                capabilities: capabilities_for_agent_access(access),
                origin: Origin::Agent,
                token_id: None,
                bound_workdir: Some(cwd.to_owned()),
            };
        }
    }

    // 3. No token, cwd unknown (or no cwd at all) — global, list only.
    BrokerScope {
        node_id: GLOBAL_ID.to_string(),
        capabilities: vec![Capability::List],
        origin: Origin::Agent,
        token_id: None,
        bound_workdir: peer.cwd().map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use credmgr_core::registry::{Node, NodePolicy};

    fn peer(cwd: Option<&str>) -> PeerIdentity {
        PeerIdentity::for_test(credmgr_ipc::OwnerId::for_test(501), 1234, cwd)
    }

    fn registry_with_northwind() -> Registry {
        let mut reg = Registry::new();
        reg.nodes.insert(GLOBAL_ID.to_string(), Node::global());
        reg.nodes.insert(
            "northwind".to_string(),
            Node {
                id: "northwind".to_string(),
                label: "Northwind".to_string(),
                kind: credmgr_core::registry::NodeKind::Project,
                depth: 1,
                parent_id: Some(GLOBAL_ID.to_string()),
                workdirs: vec!["/Users/x/projects/Northwind".to_string()],
                policy: NodePolicy::default(),
            },
        );
        reg
    }

    #[test]
    fn folder_scope_scope_gives_the_folders_node_and_recognise_gives_global_list() {
        use crate::format3_seams::{folder_scope, FolderScope};
        let reg = registry_with_northwind();
        let p = peer(Some("/Users/x/projects/Northwind/src"));
        // A vault before format 3 reads as `scope` (A-10), today's behaviour.
        assert_eq!(folder_scope(&reg), FolderScope::Scope);
        let scoped = tokenless_scope(&reg, &p);
        assert_eq!(scoped.node_id, "northwind");
        // `recognise`: the same folder gives Global with `list` only, still as an agent.
        let recognised = tokenless_scope_under(&reg, &p, FolderScope::Recognise);
        assert_eq!(recognised.node_id, GLOBAL_ID);
        assert_eq!(recognised.capabilities, vec![Capability::List]);
        assert_eq!(recognised.origin, Origin::Agent);
        assert!(recognised.token_id.is_none());
        // Outside every folder both values give the same answer.
        let outside = peer(Some("/tmp/elsewhere"));
        assert_eq!(
            tokenless_scope_under(&reg, &outside, FolderScope::Recognise).node_id,
            tokenless_scope_under(&reg, &outside, FolderScope::Scope).node_id
        );
    }

    #[test]
    fn explicit_token_always_wins() {
        let reg = registry_with_northwind();
        let tokens = TokenStore::new();
        let t = tokens.issue("northwind", vec![Capability::List], Origin::Agent, None);
        let (scope, anomaly) =
            resolve_scope(&reg, &tokens, &peer(Some("/somewhere/else")), Some(&t.id));
        assert_eq!(scope.node_id, "northwind");
        assert!(anomaly.is_none(), "no bound_workdir means no mismatch");
    }

    #[test]
    fn cwd_under_a_registered_workdir_resolves_with_no_token() {
        let reg = registry_with_northwind();
        let tokens = TokenStore::new();
        let (scope, _) = resolve_scope(
            &reg,
            &tokens,
            &peer(Some("/Users/x/projects/Northwind/sub/dir")),
            None,
        );
        assert_eq!(scope.node_id, "northwind");
        assert!(scope.holds(Capability::Reveal));
    }

    #[test]
    fn unknown_cwd_resolves_to_global_list_only() {
        let reg = registry_with_northwind();
        let tokens = TokenStore::new();
        let (scope, _) = resolve_scope(&reg, &tokens, &peer(Some("/tmp/whatever")), None);
        assert_eq!(scope.node_id, GLOBAL_ID);
        assert_eq!(scope.capabilities, vec![Capability::List]);
    }

    #[test]
    fn token_cwd_mismatch_is_an_anomaly_but_the_request_still_proceeds() {
        let reg = registry_with_northwind();
        let tokens = TokenStore::new();
        let t = tokens.issue(
            "northwind",
            vec![Capability::List],
            Origin::Agent,
            Some("/Users/x/projects/Northwind".to_string()),
        );
        let (scope, anomaly) =
            resolve_scope(&reg, &tokens, &peer(Some("/somewhere/else")), Some(&t.id));
        assert_eq!(scope.node_id, "northwind", "token is still the authority");
        assert_eq!(anomaly.unwrap().kind, AnomalyKind::TokenWorkdirMismatch);
    }

    /// ADR-077: the anomaly detail is persisted and returned by `audit.tail`, so
    /// it must name the session, never carry the bearer.
    #[test]
    fn an_anomaly_names_the_session_not_the_bearer_and_debug_hides_it() {
        let reg = registry_with_northwind();
        let tokens = TokenStore::new();
        let t = tokens.issue(
            "northwind",
            vec![Capability::List],
            Origin::Agent,
            Some("/Users/x/projects/Northwind".to_string()),
        );
        let (scope, anomaly) =
            resolve_scope(&reg, &tokens, &peer(Some("/somewhere/else")), Some(&t.id));
        let detail = anomaly.expect("a mismatch").detail;
        assert!(!detail.contains(&t.id), "bearer leaked into: {detail}");
        assert!(detail.contains(&t.public_id), "{detail}");
        let shown = format!("{scope:?}");
        assert!(!shown.contains(&t.id), "bearer leaked into: {shown}");
    }
}
