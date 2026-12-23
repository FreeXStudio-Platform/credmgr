//! Talks to `credmgrd` over its local socket — `docs/10_API_AND_MCP.md §1`:
//! newline-delimited JSON, request/response with an `id`. This is the *only*
//! place this crate touches the wire; no tool here ever opens an envelope
//! or reads a key file directly.
//!
//! X03 PR-4 (ADR-182): the socket itself is `credmgr-ipc`'s
//! ([`credmgr_ipc::round_trip`]), shared with the CLI and the broker; this
//! module builds the request, checks that the reply answers it (F-3) and
//! parses it. The request and reply handling is still restated from
//! `crates/cli/src/transport.rs` rather than shared — `credmgr-cli` already
//! depends on `credmgr-mcp` (it hosts the `credmgr mcp` subcommand), so the
//! reverse dependency would be circular. The agent-token check below concerns
//! the token, not the wire, and stays here.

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
    /// ADR-164 review P2-9: `CREDMGR_AGENT_TOKEN` is set to something that is not an agent token, so nothing is sent.
    Config(String),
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
            TransportError::Config(detail) => write!(f, "{detail}"),
        }
    }
}

/// The messages this server reported before X03, for each way the round trip can fail (doc 28 §8.3).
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

/// ADR-164: the environment variable an agent client sets to an agent token
/// (`credmgr agent token issue`). It is the only token this server ever presents.
pub const AGENT_TOKEN_ENV: &str = "CREDMGR_AGENT_TOKEN";

/// The prefix every agent token carries (`credmgr_brokerd::token::AGENT_BEARER_PREFIX`,
/// restated: this crate does not depend on the broker).
const AGENT_TOKEN_PREFIX: &str = "cma_";

/// ADR-164: what the server presents, read from [`AGENT_TOKEN_ENV`].
/// `Ok(None)` when unset or empty: the broker scopes the session from its cwd, as
/// before. `Err` when set to anything that is not an agent token — above all a
/// login (`cmt_…`, which `credmgr unlock` prints as `CREDMGR_TOKEN`): this server
/// must never carry the owner's reach into an agent's hands (K-6), so it refuses
/// to start rather than guess. `CREDMGR_TOKEN` itself is never read here.
pub fn agent_token_from_env() -> Result<Option<String>, String> {
    agent_token_from(std::env::var(AGENT_TOKEN_ENV).ok())
}

/// [`agent_token_from_env`] for a given value (the testable half).
pub fn agent_token_from(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(raw) = raw else { return Ok(None) };
    let token = raw.trim();
    if token.is_empty() {
        return Ok(None);
    }
    let shaped = token.len() == AGENT_TOKEN_PREFIX.len() + 64
        && token.starts_with(AGENT_TOKEN_PREFIX)
        && token[AGENT_TOKEN_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit());
    if !shaped {
        // Never echo the value: it may be a login.
        return Err(format!(
            "{AGENT_TOKEN_ENV} is set but does not hold an agent token (cma_ followed by 64 hex digits); \
             issue one with `credmgr agent token issue`. A login token is never accepted here."
        ));
    }
    Ok(Some(token.to_string()))
}

/// Send one request, read exactly one response line back. With no agent token
/// in [`AGENT_TOKEN_ENV`] it presents none, so the broker resolves scope from
/// this process's own cwd/peer credentials (`docs/13_TEST_PLAN.md` I-11:
/// "resolves to a node with no token") — the MCP transport's default scoping
/// model (`10_API_AND_MCP.md §3.4`: "the server inherits the agent session's
/// cwd"). With one (ADR-164) the token overrides, as `06 §4` step 1 says. A
/// malformed value refuses the call (review P2-9): `credmgr mcp` refuses to start
/// on it, but an embedder that skipped that check must not fall back to the cwd
/// scope silently either.
pub fn call(op: &str, params: Value) -> Result<Value, TransportError> {
    if let Some(token) = FILE_TOKEN.get() {
        return call_with(&endpoint()?, op, Some(token.as_str()), params);
    }
    let token = token_for_call(std::env::var(AGENT_TOKEN_ENV).ok())?;
    call_with(&endpoint()?, op, token.as_deref(), params)
}

/// A-7: the token `credmgr mcp --agent <public id>` read from its token file. Set once, before the server starts;
/// [`call`] presents it ahead of [`AGENT_TOKEN_ENV`] (which `credmgr mcp` refuses alongside `--agent`).
static FILE_TOKEN: std::sync::OnceLock<Zeroizing<String>> = std::sync::OnceLock::new();

/// A-7: present `token` (read by [`crate::token_file::read`]) on every call this process makes. Refuses anything that
/// is not an agent token, and a second call.
pub fn present_agent_token(token: Zeroizing<String>) -> Result<(), String> {
    if !matches!(agent_token_from(Some(token.to_string())), Ok(Some(_))) {
        return Err("only an agent token is ever presented".into());
    }
    FILE_TOKEN
        .set(token)
        .map_err(|_| "an agent token is already presented".to_string())
}

/// What [`call`] presents for a given value of [`AGENT_TOKEN_ENV`]: nothing when unset, the token when it is one,
/// and a refusal (nothing sent) when it is set to anything else.
fn token_for_call(raw: Option<String>) -> Result<Option<String>, TransportError> {
    agent_token_from(raw).map_err(TransportError::Config)
}

pub fn call_at(endpoint: &Endpoint, op: &str, params: Value) -> Result<Value, TransportError> {
    call_with(endpoint, op, None, params)
}

/// [`call_at`] presenting `token` (an agent token) when given.
pub fn call_with(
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

    // No read timeout: the server waits for the broker as before (TO-1).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_agent_token_is_ever_presented() {
        assert_eq!(agent_token_from(None), Ok(None));
        assert_eq!(agent_token_from(Some("  ".into())), Ok(None));
        let agent = format!("cma_{}", "0f".repeat(32));
        assert_eq!(
            agent_token_from(Some(format!(" {agent}\n"))),
            Ok(Some(agent.clone()))
        );
        // A login, a truncated token, a token with a non-hex character: refused, and the
        // refusal never repeats the value.
        let login = format!("cmt_{}", "0f".repeat(16));
        for bad in [
            login.clone(),
            agent[..20].to_string(),
            format!("{}z", &agent[..67]),
        ] {
            let err = agent_token_from(Some(bad.clone())).unwrap_err();
            assert!(!err.contains(&bad), "{err}");
            // Review P2-9: a call with such a value is refused, never sent without a token.
            let refused = token_for_call(Some(bad.clone())).unwrap_err();
            assert!(matches!(refused, TransportError::Config(_)));
            assert!(!refused.to_string().contains(&bad));
        }
        assert_eq!(token_for_call(None).unwrap(), None);
    }
}
