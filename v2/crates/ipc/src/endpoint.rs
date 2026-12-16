//! Where the broker for one vault listens (`docs/36_IPC_CRATE.md §4.1`, doc 28 §4.2 E-1, E-3).

use std::fmt;
use std::path::Path;

use crate::error::IpcError;
use crate::sys;

/// The run folder's name inside the vault folder.
pub const RUN_DIR: &str = "run";
/// The socket's name inside the run folder.
pub const SOCKET_NAME: &str = "broker.sock";

/// Longest socket path `bind` and `connect` accept: 103 on macOS, 107 on Linux (`sun_path` less its NUL).
/// [`Endpoint::for_vault_dir`] refuses a longer one (E-2).
#[cfg(unix)]
pub const SOCKET_PATH_MAX: usize = sys::SOCKET_PATH_MAX;

/// Where the broker for one vault listens. Opaque: on Unix a socket path, on Windows (2.1) a pipe name.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint(pub(crate) sys::EndpointRepr);

impl Endpoint {
    /// `<vault_dir>/run/broker.sock`, the path used as given, not canonicalised (E-1, E-3). This is exactly what
    /// `credmgr_store::paths::VaultPaths::run_socket` builds. [`IpcError::PathTooLong`] when it is longer than
    /// [`SOCKET_PATH_MAX`] bytes (E-2, X03 PR-6), so neither `bind` nor `connect` is ever tried with a path the
    /// system would cut or refuse. Windows 2.0.0: `Unsupported`.
    pub fn for_vault_dir(vault_dir: &Path) -> Result<Endpoint, IpcError> {
        sys::endpoint_for_vault_dir(vault_dir).map(Endpoint)
    }

    /// "unix socket" or "named pipe": what the diagnostic log may say about the endpoint (ADR-159 logs no paths).
    pub fn kind(&self) -> &'static str {
        sys::ENDPOINT_KIND
    }
}

/// For messages to the person: the socket path (or, in 2.1, the pipe name).
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        sys::fmt_endpoint(&self.0, f)
    }
}

/// The kind only: a `{:?}` in a log line never carries the path.
impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({})", self.kind())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn the_unix_endpoint_is_vault_run_broker_sock() {
        let e = Endpoint::for_vault_dir(Path::new("/vault")).unwrap();
        assert_eq!(e.to_string(), "/vault/run/broker.sock");
        assert_eq!(e.kind(), "unix socket");
        assert_eq!(
            format!("{e:?}"),
            "Endpoint(unix socket)",
            "Debug never prints the path"
        );
        // E-3: used as given, not canonicalised.
        let rel = Endpoint::for_vault_dir(Path::new("rel/../v")).unwrap();
        assert_eq!(rel.to_string(), "rel/../v/run/broker.sock");
    }
}
