//! `credmgr-ipc` — the broker's local transport, in one place (`docs/36_IPC_CRATE.md`, ADR-182).
//!
//! The endpoint, the framing of a request line, the listener, the client's "is a broker serving?" probe and the
//! identity of a connected process. The API is platform-free: no uid, file descriptor, socket type, SID or handle
//! crosses it (R-C5), and only the listener can make a [`PeerIdentity`] outside tests.
//!
//! **X03 PR-1.** The broker's own code moved here with no change in behaviour: `peer.rs`'s credential
//! read and process lookups (now `sys/`), `describe`, `read_request_line` (now [`read_line_capped`]), the bind
//! sequence of `server::run` with `secure_socket_dir` (now [`Listener::bind`]) and `broker_is_serving`. The CLI, the
//! MCP server and the desktop shell move in PR-3 to PR-5; the named behaviour changes are PR-6 (§7.1).
//!
//! **X03 PR-2.** The process table: [`ProcStart`], [`ProcRef`], [`ProcessTable`] and [`SystemProcessTable`]; a
//! peer's start time, with I-3a (a process that started after the accept is not the peer); [`describe`] over the
//! table, naming the root by its real executable name (T-1).
//!
//! **X03 PR-3 to PR-5.** The client: [`round_trip`], [`ClientOptions`], [`next_request_id`] and [`check_echo`]
//! (F-3). The CLI (PR-3), the MCP server (PR-4) and the desktop shell (PR-5) talk to the broker through them, and no
//! other crate names socket or peer-credential code (`tests/policy.rs`).
//!
//! **X03 PR-6.** The named behaviour changes (§7.7): a socket path over the system's limit is refused before
//! `bind` and `connect` (E-2); the broker holds [`BrokerLock`] for its life and checks the vault and run folders
//! before it binds (P-1…P-3, L-3); the listener's limits, [`ListenerOptions::default`]: a 10-minute deadline per
//! request line (TO-2), 60 s per reply and 128 connections at once; transient `accept` errors are retried. The
//! client: a request line holding a newline is refused before connecting; after connecting, the listening process
//! must be this owner's trusted `credmgrd` before a byte is written (IPC-9a); the write has a 30 s deadline, and
//! a reply over [`RESPONSE_LINE_MAX`] is refused (F-4).
//!
//! Dependencies: `std`, `libc` (Unix only) and `zeroize`, nothing else (§3.2). Unsafe code lives only in `sys/`
//! (R-C2). On Windows the crate compiles and every call that would touch the OS returns
//! [`IpcError::Unsupported`]: the named-pipe transport is planned for 2.1 (§6).

#[cfg(not(any(unix, windows)))]
compile_error!("credmgr-ipc supports Unix and Windows targets only");

mod client;
mod describe;
mod endpoint;
mod error;
mod framing;
mod listener;
mod lock;
mod owner;
mod peer;
mod process;
mod signals;
mod sys;
mod testchild;
mod timed;
mod trust;

pub use client::{broker_is_serving, check_echo, next_request_id, round_trip, ClientOptions};
pub use describe::describe;
#[cfg(unix)]
pub use endpoint::SOCKET_PATH_MAX;
pub use endpoint::{Endpoint, RUN_DIR, SOCKET_NAME};
pub use error::IpcError;
pub use framing::{read_line_capped, LineRead, REQUEST_LINE_MAX, RESPONSE_LINE_MAX};
pub use listener::{Connection, Incoming, Listener, ListenerOptions, Refusal};
pub use lock::{BrokerLock, BROKER_LOCK_WAIT};
pub use owner::OwnerId;
pub use peer::{PeerIdentity, ProcRef, ProcStart};
pub use process::{ProcessTable, SystemProcessTable};
pub use signals::forward_signals;
