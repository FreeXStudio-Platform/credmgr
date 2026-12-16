//! The seams vault format 3 (register item X17) plugs into. `30_TOKENS_AND_AGENT_SCOPE.md` is built before that
//! format exists, so the parts of it that are format-3 content (`31_FORMAT_VERSIONING_AND_UPGRADE.md` §3.3, the V3
//! row; F4) are fixed here, in one place, behind small functions X17 replaces:
//!
//! - **Durable agent tokens** (doc 30 A-2, A-5): today the records are memory-only and a broker restart revokes
//!   every agent token. X17 writes `agentTokens` and `agentTokenTombstones` into the signed registry
//!   (doc 31 §6.6 step 7: the upgrade writes both lists empty), loads them in [`agent_tokens_loaded`], persists
//!   them after each op in [`AGENT_TOKEN_PERSISTED_OPS`] (they join `ops::PERSISTED_OPS`), and makes
//!   [`agent_tokens_durable`] answer `true` (the `durable` field of every `agent.token_status` row, doc 30 §3.3).
//! - **`vault.folderScope`** (doc 30 A-10, A-11): [`folder_scope`] answers `scope` for every vault until X17 stores
//!   the setting.
//! - **`vault.loginBinding`** (doc 30 B-9): [`login_binding_mode`] answers `standard` until X17 stores the setting.
//!
//! Nothing in this module reads or writes the vault: it only answers what a pre-format-3 vault means.

/// Doc 31 §6.6 step 7 (X17): `false` until agent tokens are written to the registry. Every `agent.token_status` row
/// reports it as `durable`, so a client knows a restart means reconnecting.
pub fn agent_tokens_durable() -> bool {
    false
}

/// The ops X17 adds to `ops::PERSISTED_OPS` once the records are in the registry (doc 30 A-2).
pub const AGENT_TOKEN_PERSISTED_OPS: [&str; 3] = [
    "agent.token_issue",
    "agent.token_rotate",
    "agent.token_revoke",
];

/// Doc 31 §6.6 step 7 (X17): called by `state::durable::load_from_disk` once the signed registry has verified. X17
/// reads `agentTokens` and `agentTokenTombstones` from `_doc` into `_tokens` here. Memory-only today: nothing to load,
/// so a token minted before the restart answers `session_expired` after the first unlock (doc 30 A-4 covers the time
/// before it).
pub(crate) fn agent_tokens_loaded(
    _tokens: &crate::token::TokenStore,
    _doc: &credmgr_store::registry_file::RegistryDocument,
) {
}

/// `vault.folderScope` (doc 30 A-10): what a token-less caller in a registered folder is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderScope {
    /// Today's behaviour: the folder's node with its `agentAccess` capabilities (§2.1 step 2), answered with the
    /// `folder_scope_deprecated` warning (A-11).
    Scope,
    /// Global with `list` only; the caller is still recognised as an agent (A-0 (i)).
    Recognise,
}

/// Doc 30 A-10 (X17): the stored `vault.folderScope`. A vault before format 3 has no such setting, and A-10 reads it
/// as `scope` (the value the format-3 upgrade writes into every vault it upgrades, so behaviour is preserved). X17
/// reads the setting from Global's signed policy here, writes `recognise` at `vault.init_confirm`, and reads a
/// format-3 registry without the field as `recognise`.
pub fn folder_scope(_registry: &credmgr_core::registry::Registry) -> FolderScope {
    FolderScope::Scope
}

/// `vault.loginBinding` (doc 30 B-9): how strictly a login is bound to the process that asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginBindingMode {
    /// The design's default: `self`, `wrapper` and `terminal` logins are minted.
    Standard,
    /// No `terminal` login is minted (`credmgr unlock --export` is refused; `credmgr session` works).
    Strict,
}

/// Doc 30 B-9 (X17): the stored `vault.loginBinding`. Before format 3 there is no such setting and every vault reads
/// as `standard`, the design's default. X17 reads the setting from Global's signed policy here.
pub fn login_binding_mode(_registry: &credmgr_core::registry::Registry) -> LoginBindingMode {
    LoginBindingMode::Standard
}
