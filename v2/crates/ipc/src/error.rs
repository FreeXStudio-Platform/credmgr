//! The crate's one error type (`docs/36_IPC_CRATE.md §4.6`). PR-1 carries the variants the broker's listener and
//! probe need, PR-3 the client's (`NotRunning`, `Connect`, `TimedOut`, `Closed`), PR-6 the named behaviour
//! changes' (`PathTooLong`, `RunDirUnsafe`, `TooLarge`, `NewlineInRequest`, `ForeignServer`). No variant's text
//! carries a path (ADR-159).

use std::fmt;
use std::io;
use std::time::Duration;

#[derive(Debug)]
#[non_exhaustive]
pub enum IpcError {
    /// Connect: nothing listens at the endpoint (ENOENT, ECONNREFUSED).
    NotRunning(io::Error),
    /// Connect: any other failure (EACCES, …).
    Connect(io::Error),
    /// The reply did not come within the client's read timeout. The broker may still have done the operation.
    TimedOut(Duration),
    /// The broker closed the connection before any byte of a reply.
    Closed,
    /// E-2 (PR-6): the socket path is longer than `bind` and `connect` accept on this system.
    PathTooLong { len: usize, max: usize },
    /// Bind or lock: another broker already serves this vault (it holds `run/broker.lock`, or, for a broker older
    /// than PR-6 that takes no lock, it answers on the socket).
    AlreadyServing,
    /// P-1…P-3 (PR-6): the vault folder, the run folder, the lock file or the socket path is not safe to serve
    /// from. A static reason, never a path.
    RunDirUnsafe(&'static str),
    /// IPC-9a (PR-6, doc 36 §4.5.1): the process answering on the socket is not a `credmgrd` this client trusts,
    /// or its owner or executable could not be read. Nothing was written. A static reason, never a path; the
    /// message is the same for every reason.
    ForeignServer(&'static str),
    /// PR-6: the request line given to `round_trip` holds a newline, so it would frame as two requests. A
    /// caller's bug; refused before connecting.
    NewlineInRequest,
    /// F-4 (PR-6): the reply line is longer than `limit` bytes; the client stopped reading it.
    TooLarge { limit: usize },
    /// Any other I/O failure. Its text is never shown by [`fmt::Display`], because an `io::Error` can quote a
    /// path (ADR-159).
    Io(io::Error),
    /// Fail closed (FC-1): this target has no implementation of the call. A static reason.
    Unsupported(&'static str),
}

impl IpcError {
    /// A stable tag for the diagnostic log and, later, the shell's error code.
    pub fn code(&self) -> &'static str {
        match self {
            IpcError::NotRunning(_) => "not_running",
            IpcError::Connect(_) => "connect",
            IpcError::TimedOut(_) => "timed_out",
            IpcError::Closed => "closed",
            IpcError::PathTooLong { .. } => "path_too_long",
            IpcError::AlreadyServing => "already_serving",
            IpcError::RunDirUnsafe(_) => "run_dir_unsafe",
            IpcError::ForeignServer(_) => "foreign_server",
            IpcError::NewlineInRequest => "newline_in_request",
            IpcError::TooLarge { .. } => "too_large",
            IpcError::Io(_) => "io",
            IpcError::Unsupported(_) => "unsupported",
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::NotRunning(_) => {
                f.write_str("could not connect to credmgrd (is it running?)")
            }
            IpcError::Connect(e) => write!(f, "could not connect to credmgrd ({:?})", e.kind()),
            IpcError::TimedOut(limit) => write!(
                f,
                "no answer from credmgrd within {limit:?}; it may still have done what was asked"
            ),
            IpcError::Closed => f.write_str("credmgrd closed the connection with no response"),
            IpcError::PathTooLong { len, max } => write!(
                f,
                "the broker socket path would be {len} bytes, longer than the {max} this system allows; \
                 use a vault folder with a shorter path (CREDMGR_VAULT_DIR)"
            ),
            IpcError::AlreadyServing => {
                f.write_str("another credmgrd is already serving this vault — stop it first")
            }
            IpcError::RunDirUnsafe(why) => write!(
                f,
                "credmgrd will not serve this vault: {why}. Make the vault folder and its run folder belong to \
                 you and writable by you alone (chmod 700), then start it again"
            ),
            IpcError::ForeignServer(_) => f.write_str(
                "the program answering on the broker socket is not a credmgrd this credmgr trusts; nothing was \
                 sent. If you have just upgraded, restart the broker.",
            ),
            IpcError::NewlineInRequest => f.write_str(
                "the request line holds a newline, so it would reach credmgrd as two requests; nothing was sent",
            ),
            IpcError::TooLarge { limit } => write!(
                f,
                "credmgrd sent a reply larger than {} MiB",
                limit / (1024 * 1024)
            ),
            IpcError::Io(e) => write!(f, "an i/o error on the broker endpoint ({:?})", e.kind()),
            IpcError::Unsupported(why) => write!(f, "not supported on this platform: {why}"),
        }
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IpcError::Io(e) | IpcError::NotRunning(e) | IpcError::Connect(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(e: io::Error) -> Self {
        IpcError::Io(e)
    }
}

/// For callers that still speak `io::Error` (the broker's `run` and `main`). `AlreadyServing` is `AddrInUse`, the
/// kind `server::run` returned before the move and `main.rs` maps to `another_broker_serving`; an I/O error is
/// passed through unchanged, so its kind (and so the broker's exit reason) is what it was.
impl From<IpcError> for io::Error {
    fn from(e: IpcError) -> Self {
        match e {
            IpcError::Io(e) | IpcError::NotRunning(e) | IpcError::Connect(e) => e,
            IpcError::TimedOut(_) => io::Error::new(io::ErrorKind::TimedOut, e.to_string()),
            IpcError::Closed => io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()),
            IpcError::AlreadyServing => io::Error::new(io::ErrorKind::AddrInUse, e.to_string()),
            IpcError::PathTooLong { .. } => {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            }
            IpcError::RunDirUnsafe(_) | IpcError::ForeignServer(_) => {
                io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())
            }
            IpcError::NewlineInRequest => {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            }
            IpcError::TooLarge { .. } => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
            IpcError::Unsupported(why) => io::Error::new(io::ErrorKind::Unsupported, why),
        }
    }
}
