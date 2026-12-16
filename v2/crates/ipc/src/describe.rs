//! Who is asking, in words a person reads in the Touch ID dialog (ADR-148 §P1-5). Moved from the broker's
//! `peer.rs` in X03 PR-1; PR-2 rewrites it over a process table and names the root by its real executable name
//! (`docs/36_IPC_CRATE.md §7.3`, doc 28 §6.4 T-1).

use crate::peer::{PeerIdentity, ProcRef};
use crate::process::ProcessTable;

/// How many ancestors [`describe`] walks looking for the system's root process before it gives up.
const MAX_ANCESTORS: usize = 32;
/// How many process names [`describe`] shows before it elides the middle of the chain.
const SHOWN_NAMES: usize = 4;
/// What the root of the process tree is called when its executable name cannot be read (T-1's fallback, and the
/// only name shown before X03 PR-2).
const ROOT_NAME: &str = if cfg!(target_os = "macos") {
    "launchd"
} else {
    "init"
};
/// The root of the process tree.
const ROOT_PID: u32 = 1;

/// A process name as the dialog shows it: no control characters, at most 40 characters.
fn shown(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(40).collect()
}

/// ADR-148 §P1-5 (and its addendum): who is asking, in words a person reads in the Touch ID dialog — the
/// requesting process, its ancestors up to the system's root process, and its working directory:
/// `credmgr (pid 4021) <- zsh <- Terminal <- launchd, in ~/projects/acme`. The chain is walked all the
/// way to pid 1 (at most [`MAX_ANCESTORS`] steps); the first [`SHOWN_NAMES`] names are shown, then
/// `<- … (N more)`, then the root. When a lookup fails before pid 1 is reached the chain ends in
/// `<- ? (chain cut short)`, and a requester whose own parent is pid 1 (a double-forked or detached process,
/// or an app the system launched) shows the root directly after it.
///
/// T-1 (X03 PR-2): the root is named by pid 1's real executable name (`exe_name`: `launchd`, `systemd`, a
/// container's entry point), falling back to `launchd` on macOS and `init` elsewhere only when it cannot be read.
/// Every step is a [`ProcRef`], so a parent whose pid was reused ends the walk instead of naming the newcomer.
///
/// **A hint, not proof.** Every name here comes from the process table, which the requester controls: a
/// program can copy itself to a file called `zsh`, `cd` to the person's home folder, or detach so its parent
/// is pid 1. Advisory, like the cwd (AR-5): it informs the person, it decides nothing.
pub fn describe(table: &dyn ProcessTable, peer: &PeerIdentity) -> String {
    let mut chain: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut reached_root = false;
    let mut current: Option<ProcRef> = if peer.pid() <= ROOT_PID {
        reached_root = true;
        None
    } else {
        peer.proc_ref()
    };
    for _ in 0..MAX_ANCESTORS {
        let Some(p) = current else {
            break;
        };
        if p.pid <= ROOT_PID {
            reached_root = true;
            break;
        }
        let Some(name) = table.display_name(p) else {
            break;
        };
        let name = shown(&name);
        names.push(if names.is_empty() {
            format!("{name} (pid {})", p.pid)
        } else {
            name
        });
        current = table.parent_of(p);
        if current.is_none() {
            break;
        }
    }
    if !names.is_empty() {
        let hidden = names.len().saturating_sub(SHOWN_NAMES);
        chain.extend(names.into_iter().take(SHOWN_NAMES));
        if hidden > 0 {
            chain.push(format!("… ({hidden} more)"));
        }
        chain.push(if reached_root {
            root_name(table)
        } else {
            "? (chain cut short)".to_string()
        });
    }
    if chain.is_empty() {
        chain.push(format!("pid {} (not found)", peer.pid()));
    }
    let mut out = chain.join(" <- ");
    if let Some(cwd) = peer.cwd() {
        let cwd: String = cwd.chars().filter(|c| !c.is_control()).collect();
        out.push_str(", in ");
        out.push_str(&cwd);
    }
    out
}

/// T-1: pid 1's real executable name, or today's constant when it cannot be read.
fn root_name(table: &dyn ProcessTable) -> String {
    table
        .start_of(ROOT_PID)
        .and_then(|start| {
            table.exe_name(ProcRef {
                pid: ROOT_PID,
                start,
            })
        })
        .map(|name| shown(&name))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| ROOT_NAME.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::OwnerId;
    use crate::peer::ProcStart;
    use std::collections::HashMap;
    use std::path::PathBuf;

    /// A fake table: pid → (start, short name, executable path, parent pid).
    #[derive(Default)]
    struct Fake {
        procs: HashMap<u32, (u64, &'static str, Option<&'static str>, u32)>,
    }

    impl Fake {
        fn with(
            mut self,
            pid: u32,
            start: u64,
            name: &'static str,
            exe: Option<&'static str>,
            ppid: u32,
        ) -> Self {
            self.procs.insert(pid, (start, name, exe, ppid));
            self
        }
        fn get(&self, p: ProcRef) -> Option<&(u64, &'static str, Option<&'static str>, u32)> {
            self.procs
                .get(&p.pid)
                .filter(|e| ProcStart::for_test(e.0) == p.start)
        }
    }

    impl ProcessTable for Fake {
        fn start_of(&self, pid: u32) -> Option<ProcStart> {
            self.procs.get(&pid).map(|e| ProcStart::for_test(e.0))
        }
        fn parent_of(&self, p: ProcRef) -> Option<ProcRef> {
            let ppid = self.get(p)?.3;
            Some(ProcRef {
                pid: ppid,
                start: self.start_of(ppid)?,
            })
        }
        fn owner_of(&self, _: ProcRef) -> Option<OwnerId> {
            None
        }
        fn exe_path(&self, p: ProcRef) -> Option<PathBuf> {
            self.get(p)?.2.map(PathBuf::from)
        }
        fn exe_name(&self, p: ProcRef) -> Option<String> {
            Some(
                self.exe_path(p)?
                    .file_name()?
                    .to_string_lossy()
                    .into_owned(),
            )
        }
        fn arg1(&self, _: ProcRef) -> Option<String> {
            None
        }
        fn session_leader(&self, _: ProcRef) -> Option<ProcRef> {
            None
        }
        fn display_name(&self, p: ProcRef) -> Option<String> {
            self.get(p).map(|e| e.1.to_string())
        }
    }

    fn peer_at(table: &Fake, pid: u32, cwd: Option<&str>) -> PeerIdentity {
        PeerIdentity::observe(
            table,
            OwnerId::for_test(501),
            pid,
            &crate::sys::now_moment(),
            &|_| cwd.map(str::to_owned),
        )
    }

    /// T-1: the root is named by pid 1's executable name, and by today's constant only when that cannot be read.
    /// The other names in the chain are the short names, as before.
    #[test]
    fn describe_names_the_real_root_or_falls_back() {
        let systemd = Fake::default()
            .with(1, 1, "systemd", Some("/usr/lib/systemd/systemd"), 0)
            .with(40, 2, "Terminal", Some("/x/Terminal"), 1)
            .with(41, 3, "zsh", Some("/bin/zsh"), 40)
            .with(42, 4, "credmgr", Some("/usr/local/bin/credmgr"), 41);
        assert_eq!(
            describe(&systemd, &peer_at(&systemd, 42, Some("/w"))),
            "credmgr (pid 42) <- zsh <- Terminal <- systemd, in /w"
        );

        let unreadable = Fake::default().with(1, 1, "systemd", None, 0).with(
            42,
            4,
            "credmgr",
            Some("/usr/local/bin/credmgr"),
            1,
        );
        assert_eq!(
            describe(&unreadable, &peer_at(&unreadable, 42, None)),
            format!("credmgr (pid 42) <- {ROOT_NAME}")
        );

        // T-2: a walk ends at a `None` from the table. A parent that is pid 1 but whose start time cannot be read
        // is not a step the table can name, so the chain says it was cut short.
        let no_pid_one = Fake::default().with(42, 4, "credmgr", None, 1);
        assert_eq!(
            describe(&no_pid_one, &peer_at(&no_pid_one, 42, None)),
            "credmgr (pid 42) <- ? (chain cut short)"
        );
    }

    /// The peer's own pid now belongs to a later process: nothing is named for it, not the newcomer's chain.
    #[test]
    fn a_reused_peer_pid_names_nothing() {
        let table = Fake::default()
            .with(1, 1, "launchd", Some("/sbin/launchd"), 0)
            .with(41, 3, "zsh", Some("/bin/zsh"), 1)
            .with(42, 4, "credmgr", None, 41);
        let peer = peer_at(&table, 42, None);
        assert_eq!(
            describe(&table, &peer),
            "credmgr (pid 42) <- zsh <- launchd"
        );
        let table = table.with(42, 10, "other", None, 1);
        assert_eq!(describe(&table, &peer), "pid 42 (not found)");
    }

    /// ADR-148 addendum: the chain is walked to the system's root process and says so, so a person sees where
    /// it ends; a pid that does not exist is said to be not found rather than shown as a bare number.
    #[cfg(unix)]
    #[test]
    fn the_requester_chain_is_walked_to_the_root_or_marked_cut_short() {
        use crate::process::SystemProcessTable;
        let table = SystemProcessTable;
        let me = PeerIdentity::observe(
            &table,
            OwnerId::for_test(0),
            std::process::id(),
            &crate::sys::now_moment(),
            &|_| Some("/tmp/x".to_string()),
        );
        let text = describe(&table, &me);
        assert!(
            text.contains(&format!("(pid {})", std::process::id())),
            "{text}"
        );
        assert!(text.ends_with(", in /tmp/x"), "{text}");
        let chain = text.trim_end_matches(", in /tmp/x");
        let root = root_name(&table);
        assert!(
            chain.ends_with(&format!(" <- {root}")) || chain.ends_with(" <- ? (chain cut short)"),
            "the chain ends at the root or says it was cut short: {text}"
        );
        assert!(
            chain.split(" <- ").count() <= SHOWN_NAMES + 2,
            "at most {SHOWN_NAMES} names, an elision and the end: {text}"
        );

        let gone = PeerIdentity::for_test(OwnerId::for_test(0), (i32::MAX - 7) as u32, None);
        assert_eq!(
            describe(&table, &gone),
            format!("pid {} (not found)", i32::MAX - 7)
        );
    }
}
