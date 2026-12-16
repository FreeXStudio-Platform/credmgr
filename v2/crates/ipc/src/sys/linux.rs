//! Linux (and every other Unix that is not macOS): `SO_PEERCRED` and `/proc`. Moved from the broker's `peer.rs`
//! (X03 PR-1); the process table's reads are PR-2's (`docs/36_IPC_CRATE.md §7.3`, doc 28 §6.1).

use std::mem;
use std::os::unix::io::RawFd;
use std::path::PathBuf;

/// The longest socket path `bind`/`connect` take: `sun_path` is 108 bytes on Linux, 104 on the BSDs, one of them
/// the NUL.
pub(crate) const SOCKET_PATH_MAX: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
    107
} else {
    103
};

/// When a process started: field 22 of `/proc/<pid>/stat`, clock ticks since boot.
pub(crate) type StartRepr = u64;
/// The moment of an `accept`, in the same clock as [`StartRepr`]: `CLOCK_BOOTTIME`, in clock ticks.
pub(crate) type Moment = u64;

/// Linux's analogue: `SO_PEERCRED` returns uid/gid/pid in one call
/// (`16_CROSS_PLATFORM.md §4.3`: "peer identity via `SO_PEERCRED`").
/// **Exercised for real 2026-08-29** — `cargo test --workspace` on a
/// self-hosted Linux runner ran `crates/cli/tests/broker_integration.rs`, which
/// drives a real `server::run` over a real Unix socket, not a
/// hand-built `PeerInfo`. All 397 tests passed. This was previously
/// believed untested on any Linux host; that was true until this run.
///
/// The uid and the pid; the working folder is read by [`cwd_of`] (X03 PR-2, after the start time).
pub(super) fn credentials(fd: RawFd) -> std::io::Result<(u32, libc::pid_t)> {
    let mut cred: libc::ucred = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: same contract as the macOS `getsockopt` call.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((cred.uid, cred.pid))
}

/// The working folder, from `/proc/<pid>/cwd`, lossy UTF-8 (I-4). Best effort.
pub(super) fn cwd_of(pid: libc::pid_t) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// The fields of `/proc/<pid>/stat` the process table reads.
struct Stat {
    ppid: libc::pid_t,
    session: libc::pid_t,
    start: StartRepr,
}

/// `pid (comm) state ppid pgrp session … starttime …`. The comm may hold spaces or parentheses, so the fields are
/// counted after the last ')': field 3 (`state`) is index 0 there, so field N is index N - 3.
fn stat(pid: libc::pid_t) -> Option<Stat> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<&str> = text.rsplit_once(')')?.1.split_whitespace().collect();
    Some(Stat {
        ppid: fields.get(1)?.parse().ok()?,
        session: fields.get(3)?.parse().ok()?,
        start: fields.get(19)?.parse().ok()?,
    })
}

pub(super) fn start_of(pid: libc::pid_t) -> Option<StartRepr> {
    stat(pid).map(|s| s.start)
}

/// The parent's pid, from the same read that shows `pid` is still the process that started at `start`.
pub(super) fn parent_pid(pid: libc::pid_t, start: StartRepr) -> Option<libc::pid_t> {
    stat(pid).filter(|s| s.start == start).map(|s| s.ppid)
}

/// The session leader's pid (field 6). The caller checks the start time afterwards.
pub(super) fn session_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    stat(pid).map(|s| s.session)
}

/// The effective uid (the second number on the `Uid:` line of `/proc/<pid>/status`), the uid `SO_PEERCRED`
/// reports.
pub(super) fn owner_of(pid: libc::pid_t) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// `/proc/<pid>/exe`: the executable as the kernel records it, never `comm` or argv[0].
pub(super) fn exe_path(pid: libc::pid_t) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// argv[1], from `/proc/<pid>/cmdline`, strict UTF-8.
pub(super) fn arg1(pid: libc::pid_t) -> Option<String> {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    // Every argument ends in a NUL, the last one included.
    let args = cmdline.strip_suffix(&[0]).unwrap_or(&cmdline);
    let arg = args.split(|&b| b == 0).nth(1)?;
    String::from_utf8(arg.to_vec()).ok()
}

/// ADR-148 §P1-5: the short name in `/proc/<pid>/comm`, the name the who-asked line has always shown.
pub(super) fn display_name(pid: libc::pid_t) -> Option<String> {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(name.trim().to_string())
}

/// Now, in clock ticks of `CLOCK_BOOTTIME`: the clock `/proc/<pid>/stat`'s start time counts in (Linux 3.17 and
/// later). If the clock cannot be read the moment is `u64::MAX`, which no start time is later than, so I-3a then
/// rejects nothing.
pub(crate) fn now_moment() -> Moment {
    // SAFETY: an all-zero `timespec` is a valid value.
    let mut ts: libc::timespec = unsafe { mem::zeroed() };
    // SAFETY: `ts` is a correctly sized out-parameter for `clock_gettime(2)`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    // SAFETY: `sysconf` takes a constant name and touches no memory of ours.
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if rc != 0 || ticks_per_second <= 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return u64::MAX;
    }
    let tps = ticks_per_second as u64;
    (ts.tv_sec as u64)
        .saturating_mul(tps)
        .saturating_add((ts.tv_nsec as u64).saturating_mul(tps) / 1_000_000_000)
}

/// I-3a: whether a process started after `moment`. Both count whole ticks, so a start in the same tick as the
/// moment is not later (the resolution residual of doc 28 §6.1).
pub(crate) fn started_after(start: &StartRepr, moment: &Moment) -> bool {
    start > moment
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn start_for_test(n: u64) -> StartRepr {
    n
}

#[cfg(test)]
pub(crate) fn moment_for_test(n: u64) -> Moment {
    n
}
