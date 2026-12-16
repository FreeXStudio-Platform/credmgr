//! `credmgr-brokerd` — the broker library. `main.rs` is a thin binary
//! wrapper; everything testable lives here so the isolation suite
//! (`tests/isolation.rs`) can drive it directly. See
//! `docs/02_ARCHITECTURE.md §1-3`, `docs/06_ACCESS_GRAPH.md §4`,
//! `docs/10_API_AND_MCP.md §1`.
//!
//! `unsafe_code = "deny"` (this crate's own `Cargo.toml`, not the workspace
//! default of `forbid` — see the `[lints.rust]` comment there):
//! `state/rotate/vault_lock.rs` (`flock`, ADR-076) and `locked_key.rs`
//! (`mlock` for hot key pages, ADR-156) carry a scoped
//! `#![allow(unsafe_code)]`, each justified in its own doc comment. The peer
//! credential syscalls moved to `credmgr-ipc` (X03 PR-1, ADR-182).

pub mod auth_backoff;
pub mod binding;
pub mod diag_log;
pub mod entry_doc;
pub mod format3_seams;
pub mod locked_key;
pub mod maintenance;
pub mod ops;
pub mod protocol;
pub mod rate_limit;
pub mod scope;
pub mod server;
pub mod session_watch;
pub mod stable;
pub mod state;
pub mod token;
