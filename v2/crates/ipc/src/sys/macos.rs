//! macOS: `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `proc_pidinfo`. Moved from the broker's `peer.rs` (X03 PR-1); the
//! process table's reads (`proc_pidinfo(PROC_PIDTBSDINFO)`, `proc_pidpath`, `KERN_PROCARGS2`, `getsid`) are PR-2's
//! (`docs/36_IPC_CRATE.md §7.3`, doc 28 §6.1).

use std::mem;
use std::os::unix::io::RawFd;
use std::path::PathBuf;

/// The longest socket path `bind`/`connect` take on macOS: `sun_path` is 104 bytes, one of them the NUL.
pub(crate) const SOCKET_PATH_MAX: usize = 103;

/// When a process started: `proc_bsdinfo.pbi_start_tvsec` and `pbi_start_tvusec`, wall clock.
pub(crate) type StartRepr = (u64, u64);
/// The moment of an `accept`, in the same clock as [`StartRepr`]: seconds and microseconds since the epoch.
pub(crate) type Moment = (u64, u64);

/// `getsockopt(LOCAL_PEERCRED)` → uid/gid, `getsockopt(LOCAL_PEERPID)` →
/// pid (`02 §3` point 1–2, verbatim). Both are Darwin-only `SOL_LOCAL`
/// options carried by `libc` on this target. Fails only when the credentials
/// cannot be read at all: the connection cannot be identified and must be
/// rejected. The working folder is read by [`cwd_of`] (X03 PR-2, after the start time).
pub(super) fn credentials(fd: RawFd) -> std::io::Result<(u32, libc::pid_t)> {
    let mut xucred: libc::xucred = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: `fd` is a valid, open socket fd for the lifetime of this
    // call (owned by the caller for the duration); `xucred`/`len` are
    // correctly sized out-parameters per `getsockopt(2)`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            &mut xucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let uid = xucred.cr_uid;

    let mut pid: libc::pid_t = 0;
    let mut pid_len = mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: same contract as above, for the sibling `LOCAL_PEERPID`
    // option.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut pid_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok((uid, pid))
}

/// `proc_pidpath` names the executable; the cwd itself comes from
/// `proc_pidinfo(PROC_PIDVNODEPATHINFO)` (`02 §3` point 2). Best-effort:
/// `None` on any failure, never an error — a process that has already
/// exited, or a sandboxed one that denies the lookup, still gets a scope
/// (falls through to global/list-only), it just loses the convenience.
pub(super) fn cwd_of(pid: libc::pid_t) -> Option<String> {
    let mut info: libc::proc_vnodepathinfo = unsafe { mem::zeroed() };
    let size = mem::size_of::<libc::proc_vnodepathinfo>() as i32;
    // SAFETY: `info` is a correctly-sized out-parameter for
    // `PROC_PIDVNODEPATHINFO`; `pid` came from a successful
    // `LOCAL_PEERPID` lookup.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    if written != size {
        return None;
    }
    // `vip_path` is a NUL-terminated `MAXPATHLEN`-byte buffer, exposed by
    // `libc` as `[[c_char; 32]; 32]` rather than `[c_char; 1024]` for old-
    // rustc compatibility — same flat memory layout either way, so
    // `size_of_val` (not `.len()`, which would report only the outer
    // dimension) gives the real byte count.
    let raw = &info.pvi_cdir.vip_path;
    let byte_len = mem::size_of_val(raw);
    // SAFETY: `raw` is a `libc`-defined fixed-size byte buffer with no
    // padding between elements; reinterpreting it as `[u8; byte_len]` is
    // exactly what the C struct it mirrors already is.
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(raw.as_ptr() as *const u8, byte_len) };
    let nul = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..nul]).ok().map(str::to_owned)
}

/// `proc_pidinfo(PROC_PIDTBSDINFO)`: the process's short name, parent, effective uid and start time, in one read.
/// `None` when the process is gone or the lookup is denied.
fn bsdinfo(pid: libc::pid_t) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let size = mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: `info` is a correctly-sized out-parameter for `PROC_PIDTBSDINFO`.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        )
    };
    (written == size).then_some(info)
}

fn start_in(info: &libc::proc_bsdinfo) -> StartRepr {
    (info.pbi_start_tvsec, info.pbi_start_tvusec)
}

/// `info` when it describes the process that started at `start`.
fn bsdinfo_of(pid: libc::pid_t, start: StartRepr) -> Option<libc::proc_bsdinfo> {
    bsdinfo(pid).filter(|info| start_in(info) == start)
}

pub(super) fn start_of(pid: libc::pid_t) -> Option<StartRepr> {
    bsdinfo(pid).map(|info| start_in(&info))
}

/// The parent's pid, from the same read that shows `pid` is still the process that started at `start`.
pub(super) fn parent_pid(pid: libc::pid_t, start: StartRepr) -> Option<libc::pid_t> {
    bsdinfo_of(pid, start).and_then(|info| libc::pid_t::try_from(info.pbi_ppid).ok())
}

/// The effective uid (`pbi_uid`), the uid `LOCAL_PEERCRED` reports. The caller checks the start time afterwards.
pub(super) fn owner_of(pid: libc::pid_t) -> Option<u32> {
    bsdinfo(pid).map(|info| info.pbi_uid)
}

/// ADR-148 §P1-5: `pbi_name` when set, else `pbi_comm` (both NUL-terminated byte buffers), the name the who-asked
/// line has always shown. The caller checks the start time afterwards.
pub(super) fn display_name(pid: libc::pid_t) -> Option<String> {
    let info = bsdinfo(pid)?;
    let pick = |raw: &[libc::c_char]| -> String {
        let bytes: Vec<u8> = raw
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let name = pick(&info.pbi_name);
    Some(if name.is_empty() {
        pick(&info.pbi_comm)
    } else {
        name
    })
}

/// `getsid(pid)`: the session leader's pid. The caller checks the start time afterwards.
pub(super) fn session_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    // SAFETY: `getsid` takes a pid by value and touches no memory of ours.
    let sid = unsafe { libc::getsid(pid) };
    (sid > 0).then_some(sid)
}

/// `proc_pidpath`: the executable as the kernel records it, never `p_comm` or argv[0].
pub(super) fn exe_path(pid: libc::pid_t) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is a writable buffer of exactly the length passed.
    let n =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| n > 0 && n <= buf.len())?;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n])))
}

/// argv[1] from `sysctl(KERN_PROCARGS2)`: an `int` argc, the executable path, NUL padding, then argc
/// NUL-terminated arguments. Strict UTF-8. The caller checks the start time afterwards.
pub(super) fn arg1(pid: libc::pid_t) -> Option<String> {
    let mut argmax: libc::c_int = 0;
    let mut size = mem::size_of::<libc::c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `mib` names two levels; `argmax`/`size` are a correctly sized out-parameter.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            &mut argmax as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || argmax <= 0 {
        return None;
    }
    let mut buf = vec![0u8; argmax as usize];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: `mib` names three levels; `buf`/`size` describe a writable buffer of that length.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size);
    let argc_bytes: [u8; 4] = buf.get(..4)?.try_into().ok()?;
    if i32::from_ne_bytes(argc_bytes) < 2 {
        return None;
    }
    let rest = &buf[4..];
    let exe_end = rest.iter().position(|&b| b == 0)?;
    let args_start = exe_end + rest[exe_end..].iter().position(|&b| b != 0)?;
    let arg = rest[args_start..].split(|&b| b == 0).nth(1)?;
    String::from_utf8(arg.to_vec()).ok()
}

/// Now, as seconds and microseconds since the epoch: the clock `pbi_start_tvsec/_tvusec` count in.
pub(crate) fn now_moment() -> Moment {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), u64::from(d.subsec_micros())),
        // A clock before the epoch: no start time is later than "never", so I-3a then rejects nothing.
        Err(_) => (u64::MAX, u64::MAX),
    }
}

/// I-3a: whether a process started after `moment` (microsecond resolution).
pub(crate) fn started_after(start: &StartRepr, moment: &Moment) -> bool {
    start > moment
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn start_for_test(n: u64) -> StartRepr {
    (n, 0)
}

#[cfg(test)]
pub(crate) fn moment_for_test(n: u64) -> Moment {
    (n, 0)
}
