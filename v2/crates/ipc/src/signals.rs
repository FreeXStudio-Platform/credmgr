//! `credmgr session`'s one piece of process plumbing that std has no safe call for (`30_TOKENS_AND_AGENT_SCOPE.md`
//! §4.4): the wrapper passes SIGINT, SIGTERM and SIGHUP on to the command it runs and outlives it, because it is
//! the anchor of that command's login (B-3). Here because unsafe code lives only in this crate's `sys/` (R-C2).

use crate::error::IpcError;

/// From now on, SIGINT, SIGTERM and SIGHUP sent to this process are sent on to the process `child` and do not end
/// this one. Windows: [`IpcError::Unsupported`] (no such signals before 2.1).
pub fn forward_signals(child: &std::process::Child) -> Result<(), IpcError> {
    crate::sys::forward_signals(child.id())
}
