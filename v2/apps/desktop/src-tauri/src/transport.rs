//! One request, one response, over the broker's local socket.
//!
//! X03 PR-5 (ADR-182, `docs/36_IPC_CRATE.md §7.6`): the socket itself is
//! `credmgr-ipc`'s ([`credmgr_ipc::round_trip`]), the same client the CLI and
//! the MCP server use, so no second client can disagree with the first about
//! the framing of `10_API_AND_MCP.md §1`: connect, write one newline-terminated
//! JSON object, read exactly one line back, close. This module builds the
//! request, checks that the reply answers it and adjudicates it.
//!
//! Two things a GUI needs that a one-shot CLI process does not:
//!
//! 1. **A read timeout.** A CLI that hangs is a terminal the user can Ctrl-C.
//!    A desktop app that hangs is a frozen window. If the deadline passes the
//!    call fails — note that the broker may still have *performed* the
//!    operation; a timeout is "I did not learn the answer", never "it did not
//!    happen".
//! 2. **The response `id` is checked against the request's** (F-3, now shared
//!    with the CLI and the MCP server through [`credmgr_ipc::check_echo`]).
//!    Reading a reply that belongs to a different request would be a serious
//!    bug, and it costs one comparison to make it impossible to miss.
//!
//! The broker runs only on Unix today; there is no Windows named pipe on the
//! other end to talk to yet (`16_CROSS_PLATFORM.md` plans one for 2.1). On
//! Windows `credmgr-ipc` answers `Unsupported`, which this module reports as
//! `platform_unsupported`, so the desktop shell still builds everywhere and
//! says why.

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use credmgr_ipc::{ClientOptions, Endpoint, IpcError};

use crate::error::BridgeError;

use credmgr_ipc::next_request_id;

/// Generous enough for `vault.unlock`, which does Argon2id key derivation
/// before it answers; short enough that a wedged broker does not leave the
/// window spinning indefinitely.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Send one op and return its `value` on success, or the typed denial.
///
/// `token` is attached here, Rust-side. Nothing above this function in the
/// call graph hands a token to the webview — see [`crate::session`].
pub fn call(
    socket: &Path,
    op: &str,
    token: Option<&str>,
    params: Value,
) -> Result<Value, BridgeError> {
    call_audited(socket, op, token, params).map(|(value, _audit)| value)
}

/// [`call`], also returning the `audit` id the broker's envelope carries beside
/// `value` (ADR-077: "every decision appends one audit record"). `None` when the
/// envelope has none (the record is best-effort on a locked vault). The shell
/// hands it to the page for the changing ops only (`commands::AUDIT_PASSTHROUGH`).
pub fn call_audited(
    socket: &Path,
    op: &str,
    token: Option<&str>,
    params: Value,
) -> Result<(Value, Option<String>), BridgeError> {
    // ADR-159: the diagnostic log sees the op's bridge label, the outcome's static code and the time.
    let started = std::time::Instant::now();
    let result = call_audited_inner(socket, op, token, params);
    crate::diag_log::call(op, result.as_ref().map(|_| ()), started.elapsed());
    result
}

/// The broker's endpoint for the vault whose socket the shell resolved
/// ([`crate::vault_paths::socket_in`]). The shell still resolves its own vault
/// folder until X04 (`docs/36_IPC_CRATE.md §7.6`); the endpoint is built by
/// `credmgr-ipc` from that folder, as the CLI and the MCP server build theirs.
fn endpoint_for(socket: &Path) -> Result<Endpoint, BridgeError> {
    let vault = socket
        .parent()
        .and_then(Path::parent)
        .filter(|vault| crate::vault_paths::socket_in(vault) == socket)
        .ok_or_else(|| {
            BridgeError::transport(format!(
                "could not connect to credmgrd at {}: not a vault's broker socket (<vault>/run/broker.sock)",
                socket.display()
            ))
        })?;
    Endpoint::for_vault_dir(vault).map_err(|e| from_ipc(socket, e))
}

/// The bridge error for each way `credmgr-ipc`'s round trip can fail, worded as the shell's own client worded them
/// before X03.
fn from_ipc(socket: &Path, e: IpcError) -> BridgeError {
    match e {
        IpcError::NotRunning(e) | IpcError::Connect(e) => BridgeError::transport(format!(
            "could not connect to credmgrd at {}: {e} (is it running?)",
            socket.display()
        )),
        IpcError::TimedOut(limit) => BridgeError::transport(format!(
            "no response from credmgrd within {limit:?}; it may still have done what was asked"
        )),
        IpcError::Closed => {
            BridgeError::transport("credmgrd closed the connection without answering")
        }
        // X03 PR-6: refused before anything was sent — a socket path over the system's limit (E-2), or a
        // listener that is not a trusted credmgrd (IPC-9a). Doc 28 §8.3: `broker_unreachable`, with the crate's text.
        e @ (IpcError::PathTooLong { .. } | IpcError::ForeignServer(_)) => {
            BridgeError::transport(e.to_string())
        }
        // F-4, and a request line holding a newline (a caller's bug): `malformed_response` (doc 28 §8.3, doc 36 §4.6).
        e @ (IpcError::TooLarge { .. } | IpcError::NewlineInRequest) => {
            BridgeError::protocol(e.to_string())
        }
        IpcError::Unsupported(_) => BridgeError::bridge(
            "platform_unsupported",
            "credmgrd speaks a Unix domain socket; this platform has no transport to it yet \
             (16_CROSS_PLATFORM.md plans a Windows named pipe)",
        ),
        other => BridgeError::transport(format!("i/o error talking to credmgrd: {other}")),
    }
}

fn call_audited_inner(
    socket: &Path,
    op: &str,
    token: Option<&str>,
    params: Value,
) -> Result<(Value, Option<String>), BridgeError> {
    let endpoint = endpoint_for(socket)?;

    let id = next_request_id();
    let request = json!({ "id": id, "op": op, "token": token, "params": params });
    let mut line = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *line, &request)
        .map_err(|e| BridgeError::transport(format!("could not send the request: {e}")))?;
    drop(request);

    // The reply line may be a revealed secret (`entry.reveal`, and `entry_copy`
    // above it), so `credmgr-ipc` reads it into a buffer that is wiped when it
    // is dropped (F-5), and it is parsed from there without a copy. The
    // kernel's socket buffer is not reachable from here: this narrows the
    // number of plaintext copies, it does not claim to remove them (see
    // `crate::clipboard`, "Memory").
    // X03 PR-6 (`docs/36_IPC_CRATE.md §4.5.1`, §9 Q-8): besides its own sibling and the app bundle's, the shell
    // trusts the `credmgrd` its launch agent starts, and no other `daemon_candidates` entry.
    let options = ClientOptions {
        read_timeout: Some(READ_TIMEOUT),
        also_trust: crate::login_agent::locate_daemon().into_iter().collect(),
        ..ClientOptions::default()
    };
    let reply =
        credmgr_ipc::round_trip(&endpoint, &line, &options).map_err(|e| from_ipc(socket, e))?;
    let reply = std::str::from_utf8(&reply)
        .map_err(|e| BridgeError::protocol(format!("response was not UTF-8: {e}")))?;

    interpret_audited(&id, reply)
}

/// The pure half — parse and adjudicate one response line. Split out so the
/// protocol rules are testable without a socket.
pub fn interpret(request_id: &str, line: &str) -> Result<Value, BridgeError> {
    interpret_audited(request_id, line).map(|(value, _audit)| value)
}

/// [`interpret`], keeping the envelope's `audit` id (a string, or `None`).
pub fn interpret_audited(
    request_id: &str,
    line: &str,
) -> Result<(Value, Option<String>), BridgeError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::transport(
            "credmgrd closed the connection without answering",
        ));
    }
    let mut body: Value = serde_json::from_str(trimmed)
        .map_err(|e| BridgeError::protocol(format!("response was not JSON: {e}")))?;

    // `server.rs` answers an unparseable frame with `id: "?"` — a real
    // response to a real failure, not a desynchronised stream, so it is
    // adjudicated below like any other denial rather than rejected here.
    let echoed = body.get("id").and_then(Value::as_str).unwrap_or_default();
    if !credmgr_ipc::check_echo(request_id, echoed) {
        return Err(BridgeError::protocol(format!(
            "response id {echoed:?} does not match request id {request_id:?}"
        )));
    }

    match body.get("ok").and_then(Value::as_bool) {
        // Moved out, not cloned: a clone would leave a second copy of a revealed
        // secret in `body` until it is dropped.
        Some(true) => {
            let audit = body
                .get("audit")
                .and_then(Value::as_str)
                .map(str::to_string);
            let value = body
                .get_mut("value")
                .map(Value::take)
                .unwrap_or(Value::Null);
            Ok((value, audit))
        }
        Some(false) => Err(BridgeError::from_wire(&body)),
        None => Err(BridgeError::protocol(
            "response carried no boolean 'ok' field".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matching_ok_frame_yields_its_value() {
        let out = interpret("4", r#"{"id":"4","ok":true,"value":{"locked":false}}"#).unwrap();
        assert_eq!(out["locked"], false);
    }

    #[test]
    fn the_envelopes_audit_id_is_kept_beside_the_value() {
        let (value, audit) = interpret_audited(
            "4",
            r#"{"id":"4","ok":true,"value":{"generation":3},"audit":"a_0123"}"#,
        )
        .unwrap();
        assert_eq!(value["generation"], 3);
        assert_eq!(audit.as_deref(), Some("a_0123"));
        // `interpret` still answers the value alone: nothing else changed shape.
        let plain = interpret(
            "4",
            r#"{"id":"4","ok":true,"value":{"generation":3},"audit":"a_0123"}"#,
        )
        .unwrap();
        assert!(plain.get("audit").is_none());
        let (_, none) = interpret_audited("5", r#"{"id":"5","ok":true,"value":{}}"#).unwrap();
        assert_eq!(none, None);
        // A non-string audit member is not an id.
        let (_, odd) =
            interpret_audited("6", r#"{"id":"6","ok":true,"value":{},"audit":7}"#).unwrap();
        assert_eq!(odd, None);
    }

    #[test]
    fn an_ok_frame_with_no_value_is_null_not_an_error() {
        // `to_wire` always emits `value`, but a null is the honest reading of
        // "succeeded, returned nothing" and must not masquerade as a failure.
        assert_eq!(
            interpret("1", r#"{"id":"1","ok":true}"#).unwrap(),
            Value::Null
        );
    }

    #[test]
    fn a_denial_becomes_a_broker_error_carrying_its_own_code() {
        let err = interpret("2", r#"{"id":"2","ok":false,"error":"vault_locked"}"#).unwrap_err();
        assert_eq!(err.code, "vault_locked");
        assert!(err.ends_session());
    }

    #[test]
    fn a_mismatched_id_is_refused_rather_than_believed() {
        let err = interpret("9", r#"{"id":"3","ok":true,"value":{"secretish":1}}"#).unwrap_err();
        assert_eq!(err.code, "malformed_response");
    }

    #[test]
    fn the_servers_unparseable_frame_marker_is_accepted_and_adjudicated() {
        // server.rs replies `to_wire("?", Malformed)` when it cannot parse a
        // request. That is a genuine answer to this caller, not a stray frame.
        let err = interpret(
            "5",
            r#"{"id":"?","ok":false,"error":"malformed_request","message":"expected value"}"#,
        )
        .unwrap_err();
        assert_eq!(err.code, "malformed_request");
    }

    #[test]
    fn a_truncated_line_is_a_transport_failure_not_a_denial() {
        let err = interpret("1", "   ").unwrap_err();
        assert_eq!(err.code, "broker_unreachable");
    }

    #[test]
    fn a_frame_without_ok_is_a_protocol_error() {
        let err = interpret("1", r#"{"id":"1","value":3}"#).unwrap_err();
        assert_eq!(err.code, "malformed_response");
    }

    #[test]
    fn the_endpoint_is_the_vaults_and_any_other_path_is_refused() {
        let socket = crate::vault_paths::socket_in(Path::new("/tmp/credmgr-vault"));
        let endpoint = endpoint_for(&socket);
        if cfg!(unix) {
            assert_eq!(endpoint.unwrap().to_string(), socket.display().to_string());
        } else {
            assert_eq!(endpoint.unwrap_err().code, "platform_unsupported");
        }
        let elsewhere = endpoint_for(Path::new("/tmp/credmgr-vault/b.sock")).unwrap_err();
        assert_eq!(elsewhere.code, "broker_unreachable");
    }

    #[test]
    fn request_ids_are_unique_and_monotonic_within_a_process() {
        let a: u64 = next_request_id().parse().unwrap();
        let b: u64 = next_request_id().parse().unwrap();
        assert!(b > a, "ids must advance so an echo check means something");
    }
}
