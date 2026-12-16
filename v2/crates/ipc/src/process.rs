//! Read-only access to the process table (`docs/36_IPC_CRATE.md §4.2`, doc 28 §6.1; X03 PR-2), for
//! `30_TOKENS_AND_AGENT_SCOPE.md`'s binding rules and for [`crate::describe`]. A trait so a test can supply a fake
//! table; the production one is [`SystemProcessTable`]. This crate owns the reads; every decision taken from them
//! belongs to doc 30.

use std::path::PathBuf;

use crate::owner::OwnerId;
use crate::peer::{ProcRef, ProcStart};
use crate::sys;

/// Read-only access to the process table. Every method that takes a [`ProcRef`] answers about *that* process: it
/// re-reads the start time of the pid it answers for and returns `None` when it differs from the one asked about,
/// so a later process that reused the pid is never taken for it. Resolution is per OS: microseconds on macOS, clock
/// ticks (usually 10 ms) on Linux (doc 28 §6.1).
pub trait ProcessTable: Send + Sync {
    /// When the process now at `pid` started; `None` when there is none or it cannot be read.
    fn start_of(&self, pid: u32) -> Option<ProcStart>;
    /// `None`: gone, unreadable, or no parent.
    fn parent_of(&self, p: ProcRef) -> Option<ProcRef>;
    /// The account it runs as (the effective uid on Unix, the one the peer credentials report).
    fn owner_of(&self, p: ProcRef) -> Option<OwnerId>;
    /// The executable's full path as the OS records it (`proc_pidpath`, `/proc/<pid>/exe`), never `p_comm` or
    /// argv[0]. Decisions use this (30 B-5).
    fn exe_path(&self, p: ProcRef) -> Option<PathBuf>;
    /// `exe_path`'s last component, for display only.
    fn exe_name(&self, p: ProcRef) -> Option<String>;
    /// argv[1] (`KERN_PROCARGS2`, `/proc/<pid>/cmdline`). Read **only** for a process whose `exe_path` is a
    /// trusted `credmgr` executable (30 B-5), to tell a `credmgr run` barrier; `None` when unreadable.
    fn arg1(&self, p: ProcRef) -> Option<String>;
    /// Unix `getsid` (Linux: field 6 of `/proc/<pid>/stat`); Windows: `None`.
    fn session_leader(&self, p: ProcRef) -> Option<ProcRef>;
    /// The short name the process table records (macOS `pbi_name`, else `pbi_comm`; Linux `/proc/<pid>/comm`),
    /// for display only: the name the who-asked line of the Touch ID dialog shows for each process in the chain.
    /// The requester controls it. Not in doc 28 §6.1's list: [`crate::describe`] keeps the names it showed before
    /// X03 (only the root's changes, T-1), so it needs this name and not `exe_name`. A table that does not know it
    /// answers `exe_name`.
    fn display_name(&self, p: ProcRef) -> Option<String> {
        self.exe_name(p)
    }
}

/// The operating system's process table. On Windows in 2.0.0 every read is `None` (doc 36 §6.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemProcessTable;

fn proc_ref((pid, start): (u32, sys::StartRepr)) -> ProcRef {
    ProcRef {
        pid,
        start: ProcStart(start),
    }
}

impl ProcessTable for SystemProcessTable {
    fn start_of(&self, pid: u32) -> Option<ProcStart> {
        sys::start_of(pid).map(ProcStart)
    }

    fn parent_of(&self, p: ProcRef) -> Option<ProcRef> {
        sys::parent_of(p.pid, p.start.0).map(proc_ref)
    }

    fn owner_of(&self, p: ProcRef) -> Option<OwnerId> {
        sys::owner_of(p.pid, p.start.0).map(OwnerId)
    }

    fn exe_path(&self, p: ProcRef) -> Option<PathBuf> {
        sys::exe_path(p.pid, p.start.0)
    }

    fn exe_name(&self, p: ProcRef) -> Option<String> {
        let path = self.exe_path(p)?;
        Some(path.file_name()?.to_string_lossy().into_owned())
    }

    fn arg1(&self, p: ProcRef) -> Option<String> {
        sys::arg1(p.pid, p.start.0)
    }

    fn session_leader(&self, p: ProcRef) -> Option<ProcRef> {
        sys::session_leader(p.pid, p.start.0).map(proc_ref)
    }

    fn display_name(&self, p: ProcRef) -> Option<String> {
        sys::display_name(p.pid, p.start.0)
    }
}
