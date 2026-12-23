//! The account a process runs as (`docs/36_IPC_CRATE.md §4.2`).

use std::fmt;

use crate::error::IpcError;
use crate::sys;

/// The account a process runs as. Equality and hashing only: no getter, no `Display`; `Debug` prints `OwnerId(..)`.
/// Unix: the uid. Windows (2.1): the user SID's bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OwnerId(pub(crate) sys::OwnerRepr);

impl OwnerId {
    /// The calling process's owner. Unix: `getuid()`, never fails. Windows 2.0.0: `Unsupported`.
    pub fn current() -> Result<OwnerId, IpcError> {
        sys::current_owner().map(OwnerId)
    }

    /// Tests only: a distinct owner per `n` (Unix: uid `n`).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(n: u32) -> OwnerId {
        OwnerId(sys::owner_for_test(n))
    }
}

impl fmt::Debug for OwnerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnerId(..)")
    }
}
