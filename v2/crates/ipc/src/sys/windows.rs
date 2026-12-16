//! Windows 2.0.0: compile-only (`docs/36_IPC_CRATE.md §6`, ADR-176/177, ADR-182). Every call that would touch the
//! OS refuses with `IpcError::Unsupported`; no FFI. The named-pipe transport over our own declarations is 2.1's
//! (§6.4). Each function body is one of: the refusal; `match` on an uninhabited value (a stream, listener or lock
//! that cannot exist before 2.1); `None` from the process table (§6.2); or a fail-closed constant. No arm returns
//! `Ok`, an identity or an owner: `tests/policy.rs::ipc_has_no_permissive_windows_arm` scans this file (FC-3).

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::IpcError;

const UNSUPPORTED: &str = "named-pipe transport: planned for 2.1";

/// A pipe name in 2.1; never built in 2.0.0.
pub(crate) type EndpointRepr = String;
/// The user SID's bytes in 2.1.
pub(crate) type OwnerRepr = Vec<u8>;
pub(crate) type ListenerRepr = Infallible;
/// The creation `FILETIME` from `GetProcessTimes` in 2.1; never read in 2.0.0.
pub(crate) type StartRepr = u64;
/// The moment of an `accept`; there is none before 2.1.
pub(crate) type Moment = ();

/// A connection that cannot exist before 2.1.
pub(crate) enum Stream {}

impl io::Read for Stream {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        match *self {}
    }
}

impl io::Write for Stream {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        match *self {}
    }
    fn flush(&mut self) -> io::Result<()> {
        match *self {}
    }
}

pub(crate) const ENDPOINT_KIND: &str = "named pipe";

pub(crate) fn endpoint_for_vault_dir(_vault_dir: &Path) -> Result<EndpointRepr, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

pub(crate) fn fmt_endpoint(name: &EndpointRepr, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(name)
}

pub(crate) fn current_owner() -> Result<OwnerRepr, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn owner_for_test(n: u32) -> OwnerRepr {
    n.to_le_bytes().to_vec()
}

pub(crate) fn peer_credentials(stream: &Stream) -> io::Result<(OwnerRepr, u32)> {
    match *stream {}
}

pub(crate) fn now_moment() -> Moment {}

/// Fail closed: with no clock to compare, every start counts as later than the accept, so a peer's start and working
/// folder are `None` (I-3a). Unreachable before 2.1, which has no accept.
pub(crate) fn started_after(_start: &StartRepr, _moment: &Moment) -> bool {
    true
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn start_for_test(n: u64) -> StartRepr {
    n
}

// The process table: every read is `None` in 2.0.0 (doc 36 §6.2); 2.1 reads it with our own declarations (§6.4).

pub(crate) fn cwd_of(_pid: u32) -> Option<String> {
    None
}

pub(crate) fn start_of(_pid: u32) -> Option<StartRepr> {
    None
}

pub(crate) fn parent_of(_pid: u32, _start: StartRepr) -> Option<(u32, StartRepr)> {
    None
}

pub(crate) fn owner_of(_pid: u32, _start: StartRepr) -> Option<OwnerRepr> {
    None
}

pub(crate) fn exe_path(_pid: u32, _start: StartRepr) -> Option<PathBuf> {
    None
}

pub(crate) fn arg1(_pid: u32, _start: StartRepr) -> Option<String> {
    None
}

pub(crate) fn display_name(_pid: u32, _start: StartRepr) -> Option<String> {
    None
}

pub(crate) fn session_leader(_pid: u32, _start: StartRepr) -> Option<(u32, StartRepr)> {
    None
}

/// The broker lock in 2.1; there is none in 2.0.0 (doc 36 §6.2: the run-folder checks have no Windows form yet).
pub(crate) type LockRepr = Infallible;

pub(crate) fn open_broker_lock(
    _endpoint: &EndpointRepr,
    _owner: OwnerRepr,
) -> Result<LockRepr, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

pub(crate) fn try_lock(file: &LockRepr) -> Result<bool, IpcError> {
    match *file {}
}

pub(crate) fn bind_listener(_endpoint: &EndpointRepr) -> Result<ListenerRepr, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

pub(crate) fn accept(listener: &ListenerRepr) -> io::Result<Stream> {
    match *listener {}
}

pub(crate) fn connect(_endpoint: &EndpointRepr) -> Result<Stream, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

pub(crate) fn set_read_timeout(
    stream: &Stream,
    _timeout: Option<std::time::Duration>,
) -> Result<(), IpcError> {
    match *stream {}
}

pub(crate) fn set_write_timeout(
    stream: &Stream,
    _timeout: Option<std::time::Duration>,
) -> Result<(), IpcError> {
    match *stream {}
}

/// No listener exists on Windows 2.0.0, so no accept error reaches this; it sorts by kind alone, as the 2.1 pipe
/// module may.
pub(crate) fn accept_retry(e: &io::Error) -> crate::listener::AcceptRetry {
    use crate::listener::AcceptRetry;
    match e.kind() {
        io::ErrorKind::Interrupted => AcceptRetry::Now,
        io::ErrorKind::OutOfMemory => AcceptRetry::AfterPause,
        _ => AcceptRetry::Fail,
    }
}

pub(crate) fn broker_is_serving(_endpoint: &EndpointRepr) -> Result<bool, IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}

/// `credmgr session`'s signal forwarding: Windows has no such signals; its console control events are 2.1's.
pub(crate) fn forward_signals(_child: u32) -> Result<(), IpcError> {
    Err(IpcError::Unsupported(UNSUPPORTED))
}
