//! The only module with unsafe code (`docs/36_IPC_CRATE.md §3.3`, R-C2): raw platform calls with no safe std API
//! covering them, one file per target. Everything outside `sys/` is platform-free (R-C5).
//!
//! The Unix code here is the broker's `peer.rs` and the socket half of `server.rs`, moved in X03 PR-1 with no
//! change in behaviour, and the process table's reads (PR-2).
#![allow(unsafe_code)]

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(all(unix, not(target_os = "macos")))]
use linux as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;
