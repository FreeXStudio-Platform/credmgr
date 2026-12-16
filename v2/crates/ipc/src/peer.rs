//! What the broker knows about a connected process before it reads a byte (`docs/36_IPC_CRATE.md §4.2`;
//! `02_ARCHITECTURE.md §3`: the owner first, as a hard gate, then pid and working folder — a convenience and audit
//! signal, never the authority, AR-5).

use std::fmt;

use crate::owner::OwnerId;
use crate::process::ProcessTable;
use crate::sys;

/// When a process started, as the OS reports it (X03 PR-2). Equality only: it defeats pid reuse. macOS:
/// `proc_bsdinfo.pbi_start_tvsec/_tvusec`; Linux: field 22 of `/proc/<pid>/stat`; Windows (2.1): the creation
/// `FILETIME`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcStart(pub(crate) sys::StartRepr);

impl ProcStart {
    /// Tests only: a start time the test chose, for a fake [`ProcessTable`]. Distinct `n` give distinct starts.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(n: u64) -> ProcStart {
        ProcStart(sys::start_for_test(n))
    }

    /// I-3a: whether this start is later than `moment` (the moment of an `accept`), in the platform's own clock.
    pub(crate) fn is_later_than(&self, moment: &sys::Moment) -> bool {
        sys::started_after(&self.0, moment)
    }
}

/// One process: its pid and when it started, so a later process that reuses the pid is not taken for it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcRef {
    pub pid: u32,
    pub start: ProcStart,
}

/// What the broker knows about a connected process before it reads a byte. The fields are private: outside tests,
/// only [`crate::Incoming::identify`] makes one, so no code in the broker can construct an identity it did not
/// observe.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    owner: OwnerId,
    pid: u32,
    start: Option<ProcStart>,
    cwd: Option<String>,
}

impl PeerIdentity {
    /// The identity of a connected process whose kernel credentials gave `owner` and `pid` (`pid` 0 when the OS
    /// gave none). `start` is read right after the credentials (I-3); a start later than `accepted`, the moment of
    /// the `accept`, means the peer exited and its pid was reused before the lookup, so `start` and `cwd` are then
    /// `None` (I-3a). The start is read again after the working folder; if it changed, the folder may be another
    /// process's and both are `None`. A start that cannot be read at all leaves the folder read as before PR-2.
    pub(crate) fn observe(
        table: &dyn ProcessTable,
        owner: OwnerId,
        pid: u32,
        accepted: &sys::Moment,
        read_cwd: &dyn Fn(u32) -> Option<String>,
    ) -> PeerIdentity {
        let unknown = |owner| PeerIdentity {
            owner,
            pid,
            start: None,
            cwd: None,
        };
        if pid == 0 {
            return unknown(owner);
        }
        let start = table.start_of(pid);
        if start.is_some_and(|s| s.is_later_than(accepted)) {
            return unknown(owner);
        }
        let cwd = read_cwd(pid);
        if start.is_some() && table.start_of(pid) != start {
            return unknown(owner);
        }
        PeerIdentity {
            owner,
            pid,
            start,
            cwd,
        }
    }

    pub fn owner(&self) -> &OwnerId {
        &self.owner
    }

    /// 0 when the OS gives no pid (a peer in another pid namespace on Linux).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// `None` when the lookup fails, or when the process started after the connection was accepted (I-3a).
    pub fn start(&self) -> Option<ProcStart> {
        self.start
    }

    /// The peer as one process, when its start time is known.
    pub fn proc_ref(&self) -> Option<ProcRef> {
        self.start.map(|start| ProcRef {
            pid: self.pid,
            start,
        })
    }

    /// `None` when the lookup itself fails — non-fatal ("advisory on an unsigned dev machine", `02 §3`), never
    /// treated as equivalent to "no match" for scope resolution — or when the pid was reused (I-3a). Best effort,
    /// never proof (AR-5): macOS strict UTF-8, Linux lossy (I-4).
    pub fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }

    /// Tests only: an identity the test chose, with no start time, as the broker's tests built `PeerInfo`
    /// literals before the move.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(owner: OwnerId, pid: u32, cwd: Option<&str>) -> PeerIdentity {
        PeerIdentity {
            owner,
            pid,
            start: None,
            cwd: cwd.map(str::to_owned),
        }
    }

    /// Tests only: an identity with the start time the test chose, for a fake [`crate::ProcessTable`]
    /// (`30_TOKENS_AND_AGENT_SCOPE.md`'s binding rules compare it).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test_started(
        owner: OwnerId,
        pid: u32,
        start: ProcStart,
        cwd: Option<&str>,
    ) -> PeerIdentity {
        PeerIdentity {
            owner,
            pid,
            start: Some(start),
            cwd: cwd.map(str::to_owned),
        }
    }

    /// Tests only: this very process, with its real start time (`None` where the table cannot read it), as a
    /// test that hosts the broker in-process and asks it something itself is seen by a real listener.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test_this_process(owner: OwnerId, cwd: Option<&str>) -> PeerIdentity {
        use crate::ProcessTable;
        let pid = std::process::id();
        PeerIdentity {
            owner,
            pid,
            start: crate::SystemProcessTable.start_of(pid),
            cwd: cwd.map(str::to_owned),
        }
    }
}

/// The owner redacted, the pid, and whether a working folder is known; never the folder itself (ADR-159).
impl fmt::Debug for PeerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerIdentity")
            .field("owner", &self.owner)
            .field("pid", &self.pid)
            .field("cwd_known", &self.cwd.is_some())
            .finish()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A process table with one process in it, at `pid` 100 with the given start.
    struct OneProcess {
        start: ProcStart,
    }

    impl ProcessTable for OneProcess {
        fn start_of(&self, pid: u32) -> Option<ProcStart> {
            (pid == 100).then_some(self.start)
        }
        fn parent_of(&self, _: ProcRef) -> Option<ProcRef> {
            None
        }
        fn owner_of(&self, _: ProcRef) -> Option<OwnerId> {
            None
        }
        fn exe_path(&self, _: ProcRef) -> Option<PathBuf> {
            None
        }
        fn exe_name(&self, _: ProcRef) -> Option<String> {
            None
        }
        fn arg1(&self, _: ProcRef) -> Option<String> {
            None
        }
        fn session_leader(&self, _: ProcRef) -> Option<ProcRef> {
            None
        }
    }

    fn cwd(pid: u32) -> Option<String> {
        (pid == 100).then(|| "/work/project".to_string())
    }

    /// I-3a: the process now at the peer's pid started after the connection was accepted, so it is not the peer:
    /// its working folder must not be read as the peer's (K-6 then treats the peer as outside any project folder).
    #[test]
    fn a_peer_that_started_after_accept_has_no_cwd() {
        let accepted = sys::moment_for_test(1_000);
        let me = OwnerId::for_test(501);

        let later = OneProcess {
            start: ProcStart::for_test(1_001),
        };
        let peer = PeerIdentity::observe(&later, me.clone(), 100, &accepted, &cwd);
        assert_eq!(peer.pid(), 100);
        assert_eq!(peer.start(), None);
        assert_eq!(peer.cwd(), None);
        assert_eq!(peer.proc_ref(), None);

        let earlier = OneProcess {
            start: ProcStart::for_test(999),
        };
        let peer = PeerIdentity::observe(&earlier, me.clone(), 100, &accepted, &cwd);
        assert_eq!(peer.start(), Some(ProcStart::for_test(999)));
        assert_eq!(peer.cwd(), Some("/work/project"));
        assert_eq!(
            peer.proc_ref(),
            Some(ProcRef {
                pid: 100,
                start: ProcStart::for_test(999)
            })
        );

        // A pid of 0 (no pid from the OS) has neither, whatever the table says.
        let peer = PeerIdentity::observe(&earlier, me, 0, &accepted, &cwd);
        assert_eq!((peer.pid(), peer.start(), peer.cwd()), (0, None, None));
    }

    /// The start is read again after the folder: a pid reused while the folder was read gives neither.
    #[test]
    fn a_pid_reused_during_the_folder_read_gives_no_cwd() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Reused(AtomicU64);
        impl ProcessTable for Reused {
            fn start_of(&self, _: u32) -> Option<ProcStart> {
                Some(ProcStart::for_test(self.0.fetch_add(1, Ordering::SeqCst)))
            }
            fn parent_of(&self, _: ProcRef) -> Option<ProcRef> {
                None
            }
            fn owner_of(&self, _: ProcRef) -> Option<OwnerId> {
                None
            }
            fn exe_path(&self, _: ProcRef) -> Option<PathBuf> {
                None
            }
            fn exe_name(&self, _: ProcRef) -> Option<String> {
                None
            }
            fn arg1(&self, _: ProcRef) -> Option<String> {
                None
            }
            fn session_leader(&self, _: ProcRef) -> Option<ProcRef> {
                None
            }
        }
        let table = Reused(AtomicU64::new(5));
        let peer = PeerIdentity::observe(
            &table,
            OwnerId::for_test(501),
            100,
            &sys::moment_for_test(1_000),
            &cwd,
        );
        assert_eq!((peer.start(), peer.cwd()), (None, None));
    }
}
