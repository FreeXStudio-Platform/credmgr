//! The broker-lifetime lock, `run/broker.lock` (`docs/36_IPC_CRATE.md §4.4`, §8.1, §8.2; X03 PR-6). One broker per
//! vault, whatever order two of them start in: only the holder removes a stale socket and binds. The per-vault
//! rotation lock cannot do this, because the broker takes and drops it itself during a rotation (doc 36 §2.6 item 1
//! corrects doc 28's L-4).

use std::fmt;
use std::time::{Duration, Instant};

use crate::endpoint::Endpoint;
use crate::error::IpcError;
use crate::owner::OwnerId;
use crate::sys;

/// How long [`BrokerLock::acquire`] sleeps between attempts.
const RETRY_EVERY: Duration = Duration::from_millis(50);

/// How long the broker waits for the lock at start (doc 36 §4.7): long enough that the restore probe's instant
/// shared lock never refuses a starting broker.
pub const BROKER_LOCK_WAIT: Duration = Duration::from_secs(2);

/// `run/broker.lock`, open and exclusively locked, for as long as this value lives. Dropping it (or the process
/// ending) releases the lock. [`crate::Listener::bind`] takes it, so a listener cannot exist without it.
pub struct BrokerLock {
    _file: sys::LockRepr,
    endpoint: Endpoint,
}

impl BrokerLock {
    /// Checks the vault folder and the run folder (P-1…P-3), creates the run folder `0700` if it is missing, opens
    /// `run/broker.lock` (no-follow, `0600`), and takes `File::try_lock`, trying again every 50 ms for up to
    /// `wait`. Still held by another process at the deadline: [`IpcError::AlreadyServing`]. A folder that fails a
    /// check: [`IpcError::RunDirUnsafe`], with nothing created in it. Windows 2.0.0: `Unsupported`.
    pub fn acquire(endpoint: &Endpoint, wait: Duration) -> Result<BrokerLock, IpcError> {
        let owner = OwnerId::current()?;
        let file = sys::open_broker_lock(&endpoint.0, owner.0)?;
        let deadline = Instant::now() + wait;
        loop {
            if sys::try_lock(&file)? {
                return Ok(BrokerLock {
                    _file: file,
                    endpoint: endpoint.clone(),
                });
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(IpcError::AlreadyServing);
            }
            std::thread::sleep(left.min(RETRY_EVERY));
        }
    }

    /// The endpoint whose vault this lock holds.
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

impl fmt::Debug for BrokerLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerLock(..)")
    }
}
