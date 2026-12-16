//! Talks to `credmgrd` over its local socket — `docs/10_API_AND_MCP.md §1`:
//! newline-delimited JSON, request/response with an `id`. This is the *only*
//! place `credmgr` touches the wire; nothing in this crate ever opens an
//! envelope or reads a key file directly (Phase 4 exit gate: "none decrypts
//! directly").
//!
//! X03 PR-3 (ADR-182): the socket itself is `credmgr-ipc`'s
//! ([`credmgr_ipc::round_trip`]); this module builds the request, checks that
//! the reply answers it (F-3) and parses it.

use std::fmt;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use credmgr_ipc::{ClientOptions, Endpoint, IpcError};
use credmgr_store::paths::VaultPaths;

#[derive(Debug)]
pub enum TransportError {
    /// Could not reach `credmgrd` at all — most often "it isn't running".
    Connect(std::io::Error),
    Io(std::io::Error),
    Malformed(String),
    /// X03 PR-6 (`docs/36_IPC_CRATE.md §4.6`, doc 28 §8.3): `credmgr-ipc` refused before anything reached the broker
    /// — a socket path over the system's limit (E-2), or a listener that is not a trusted `credmgrd` (IPC-9a). Its
    /// text is shown as it is, and names no path.
    Refused(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Connect(e) => {
                write!(f, "could not connect to credmgrd: {e} (is it running?)")
            }
            TransportError::Io(e) => write!(f, "i/o error talking to credmgrd: {e}"),
            TransportError::Refused(detail) => write!(f, "{detail}"),
            TransportError::Malformed(detail) => {
                write!(
                    f,
                    "credmgrd sent a response this client could not parse: {detail}"
                )
            }
        }
    }
}

/// The messages this client printed before X03, for each way the round trip can fail (doc 28 §8.3).
impl From<IpcError> for TransportError {
    fn from(e: IpcError) -> Self {
        match e {
            IpcError::NotRunning(e) | IpcError::Connect(e) => TransportError::Connect(e),
            IpcError::Io(e) => TransportError::Io(e),
            IpcError::Closed => {
                TransportError::Malformed("credmgrd closed the connection with no response".into())
            }
            IpcError::Unsupported(why) => {
                TransportError::Connect(std::io::Error::new(std::io::ErrorKind::Unsupported, why))
            }
            // X03 PR-6: refused before anything was sent (E-2, IPC-9a), each with its own text.
            e @ (IpcError::PathTooLong { .. } | IpcError::ForeignServer(_)) => {
                TransportError::Refused(e.to_string())
            }
            // F-4: "credmgrd sent a reply larger than 256 MiB"; a request line holding a newline is this
            // client's bug. Both are told as a response this client could not use, as doc 28 §8.3 maps them.
            e @ (IpcError::TooLarge { .. } | IpcError::NewlineInRequest) => {
                TransportError::Malformed(e.to_string())
            }
            other => TransportError::Io(other.into()),
        }
    }
}

/// The broker's endpoint for the default vault. `CREDMGR_VAULT_DIR` is the
/// same override `crates/store::paths` already honours — reusing it (rather
/// than inventing a second, socket-specific env var) is what lets a test point
/// an entire vault, socket included, at one temp directory.
pub fn endpoint() -> Result<Endpoint, IpcError> {
    Endpoint::for_vault_dir(VaultPaths::default_location().root())
}

/// Send one request, read exactly one response line back. `credmgrd` is a
/// one-request-then-response-per-line protocol (`server.rs`'s
/// `serve_connection` loop) — this function does not keep the connection
/// open past a single round trip, which keeps the CLI's transport as simple
/// as the protocol actually is.
pub fn call(op: &str, token: Option<&str>, params: Value) -> Result<Value, TransportError> {
    call_at(&endpoint()?, op, token, params)
}

pub fn call_at(
    endpoint: &Endpoint,
    op: &str,
    token: Option<&str>,
    params: Value,
) -> Result<Value, TransportError> {
    // F-3: a fresh id per request, and the reply must echo it (or answer "?", the broker's id for a request line it
    // could not read).
    let id = credmgr_ipc::next_request_id();
    let request = json!({ "id": id, "op": op, "token": token, "params": params });
    let mut line = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *line, &request)
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;
    drop(request);

    // No read timeout: the CLI waits for ever, as before (TO-1); Ctrl-C ends it.
    let reply = credmgr_ipc::round_trip(endpoint, &line, &ClientOptions::default())?;
    if reply.iter().all(u8::is_ascii_whitespace) {
        return Err(TransportError::Malformed(
            "credmgrd closed the connection with no response".into(),
        ));
    }
    let response: Value =
        serde_json::from_slice(&reply).map_err(|e| TransportError::Malformed(e.to_string()))?;
    let echoed = response
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !credmgr_ipc::check_echo(&id, echoed) {
        return Err(TransportError::Malformed(format!(
            "response id {echoed:?} does not match request id {id:?}"
        )));
    }
    Ok(response)
}
