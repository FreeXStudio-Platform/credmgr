//! `--copy` (rc.2): put a value on the macOS clipboard instead of printing it, and take it off again after the
//! time the owner set (ADR-195, 30 seconds by default) - but only if the clipboard still holds that value.
//!
//! The rules, the same ones the desktop shell keeps (`apps/desktop/src-tauri/src/clipboard.rs`):
//!
//! * the value never reaches stdout, stderr or argv. It goes to `pbcopy` on that program's stdin;
//! * a detached copy of this binary (`credmgr __clipboard-clear <seconds>`, a hidden command) is handed the
//!   SHA-256 digest of the value (hex, on ITS stdin - never argv or an environment variable, which `ps` can
//!   show), so it never holds the secret and the value's length cannot matter. It sleeps, reads the clipboard
//!   through `pbpaste`, and empties it only when the digest of what is there is that digest. Something the
//!   person copied in the meantime is never wiped;
//! * unlike the desktop shell, `pbcopy` cannot set the nspasteboard.org "concealed" markers or keep the value off
//!   Universal Clipboard. That is a limit of the tool, stated here rather than hidden.
//!
//! The per-OS seam (X14, `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` §6 order 4). [`select`] maps the operating system to
//! a clipboard. Only macOS has one: `pbcopy` and `pbpaste`, exactly as before. Every other OS gets
//! [`ClipError::PlatformUnsupported`] (`platform_unsupported`, as the desktop shell answers there): their
//! command-line clipboard tools (`clip.exe`, `wl-copy`, `xclip`, `xsel`) cannot mark a value concealed or
//! transient, so a secret would land in a Windows clipboard history and its cloud sync, or in an X11/Wayland
//! clipboard manager. The refusal comes before anything else: no child process is started and the value never
//! leaves this process. Where `pbcopy` itself is missing on a Mac, `--copy` fails with a plain message and nothing
//! is printed. A clipboard that keeps the value out of history on Windows and Linux is the shared `Clipboard` crate
//! of doc 32 §6, still planned.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use secrecy::zeroize::Zeroizing;
use sha2::{Digest, Sha256};

use credmgr_core::settings::clipboard_clear_secs;

/// The hidden command the detached clearer runs as. Not in the help text.
pub const CLEAR_COMMAND: &str = "__clipboard-clear";

/// The operating systems the clipboard seam tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipOs {
    MacOs,
    Windows,
    /// Linux and the BSDs.
    OtherUnix,
}

impl ClipOs {
    /// The OS this binary was built for.
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            ClipOs::MacOs
        } else if cfg!(windows) {
            ClipOs::Windows
        } else {
            ClipOs::OtherUnix
        }
    }

    fn name(self) -> &'static str {
        match self {
            ClipOs::MacOs => "macOS",
            ClipOs::Windows => "Windows",
            ClipOs::OtherUnix => "Linux and BSD",
        }
    }
}

/// Why `--copy` could not put the value on the clipboard. Carries no part of the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipError {
    /// Not macOS: there is no concealed clipboard here yet, so nothing is copied (`platform_unsupported`).
    PlatformUnsupported { os: ClipOs },
    /// `pbcopy` could not be started.
    Start { why: String },
    /// `pbcopy` started but its input could not be opened.
    NoInput,
    /// Waiting for `pbcopy` failed.
    Wait { why: String },
    /// `pbcopy` did not take the whole value, or exited with a failure.
    Refused,
}

impl ClipError {
    /// The stable code for this refusal, the one the desktop shell answers for the same case.
    pub fn code(&self) -> &'static str {
        match self {
            ClipError::PlatformUnsupported { .. } => "platform_unsupported",
            ClipError::Start { .. }
            | ClipError::NoInput
            | ClipError::Wait { .. }
            | ClipError::Refused => "clipboard_failed",
        }
    }
}

impl std::fmt::Display for ClipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipError::PlatformUnsupported { os } => write!(
                f,
                "--copy is not available on {} (platform_unsupported): there is no concealed clipboard here yet, \
                 and the system clipboard would keep the value in its history; the value was not copied",
                os.name()
            ),
            ClipError::Start { why } => {
                write!(f, "--copy needs the macOS `pbcopy` and could not start it: {why}")
            }
            ClipError::NoInput => write!(f, "could not open pbcopy's input"),
            ClipError::Wait { why } => write!(f, "pbcopy failed: {why}"),
            ClipError::Refused => write!(f, "pbcopy did not accept the value; nothing was copied"),
        }
    }
}

impl std::error::Error for ClipError {}

impl From<ClipError> for String {
    fn from(e: ClipError) -> Self {
        e.to_string()
    }
}

/// The clipboard `--copy` drives: macOS's `pbcopy` and `pbpaste`, looked up by the OS by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clipboard;

/// Maps the OS to its clipboard: macOS to `pbcopy`/`pbpaste`, every other OS to a refusal. Pure.
pub fn select(os: ClipOs) -> Result<Clipboard, ClipError> {
    match os {
        ClipOs::MacOs => Ok(Clipboard),
        ClipOs::Windows | ClipOs::OtherUnix => Err(ClipError::PlatformUnsupported { os }),
    }
}

impl Clipboard {
    /// The command that takes the value on stdin. It is built without the value: nothing secret is in its argv
    /// or its environment.
    fn copy_command(self) -> Command {
        Command::new("pbcopy")
    }

    fn paste_command(self) -> Command {
        Command::new("pbpaste")
    }

    /// Replaces the clipboard's contents with `text`, which travels only on `pbcopy`'s stdin.
    fn write(self, text: &str) -> Result<(), ClipError> {
        let mut child = self
            .copy_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| ClipError::Start { why: e.to_string() })?;
        let mut stdin = child.stdin.take().ok_or(ClipError::NoInput)?;
        let wrote = stdin.write_all(text.as_bytes());
        drop(stdin);
        let status = child
            .wait()
            .map_err(|e| ClipError::Wait { why: e.to_string() })?;
        if wrote.is_err() || !status.success() {
            return Err(ClipError::Refused);
        }
        Ok(())
    }

    /// What the clipboard holds as text now, or `None` when it cannot be read.
    fn read(self) -> Option<Zeroizing<String>> {
        let out = self
            .paste_command()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok().map(Zeroizing::new)
    }
}

/// Lower-case hex SHA-256 of `text`: what the clearer is told instead of the value.
pub fn digest(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(text.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The rule, apart from the platform: `clear` runs only when `current` hashes to `value_digest`, so only when the
/// clipboard still holds exactly the copied value (of any length). Returns whether it ran.
pub fn clear_if_still<E>(
    value_digest: &str,
    current: Option<&str>,
    clear: impl FnOnce() -> Result<(), E>,
) -> bool {
    match current {
        Some(now) if !now.is_empty() && digest(now) == value_digest => clear().is_ok(),
        _ => false,
    }
}

/// Copies `value` and schedules the clear. The value is not echoed anywhere. Off macOS it is refused before
/// anything runs. A clearer that cannot be started is reported (the value is already on the clipboard, so the
/// person must know it will not clear itself).
pub fn copy_secret(value: &str, secs: u64) -> Result<(), ClipError> {
    let clipboard = select(ClipOs::current())?;
    clipboard.write(value)?;
    if let Err(why) = spawn_clearer(&digest(value), secs) {
        eprintln!("warning: the clipboard will NOT clear itself ({why}); clear it by hand");
    }
    Ok(())
}

fn spawn_clearer(value_digest: &str, secs: u64) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg(CLEAR_COMMAND)
        .arg(secs.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Its own process group: closing the terminal or Ctrl-C at the prompt must not kill the clear. Gated, so the
    // CLI compiles for Windows, where `copy_secret` refuses before a clearer could be started.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().ok_or("no pipe to the clearer")?;
    stdin
        .write_all(value_digest.as_bytes())
        .map_err(|e| e.to_string())?;
    // Dropping the pipe ends the digest; the child is deliberately not waited for.
    Ok(())
}

/// The hidden `__clipboard-clear <seconds>` command: read the value's digest from stdin, wait, clear if still ours.
pub fn run_clear(args: &[String]) -> Result<(), String> {
    let asked: u64 = args.first().and_then(|s| s.parse().ok()).ok_or(
        "usage: credmgr __clipboard-clear <seconds>  (the value's SHA-256, hex, on stdin)",
    )?;
    // Clamped here too: the command can be run by hand, and "never" is not a choice.
    let secs = clipboard_clear_secs(Some(asked));
    let mut wanted = String::new();
    std::io::stdin()
        .take(128)
        .read_to_string(&mut wanted)
        .map_err(|e| e.to_string())?;
    let wanted = wanted.trim();
    if wanted.len() != 64 || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the clearer expects a SHA-256 digest (64 hex digits) on stdin".to_string());
    }
    std::thread::sleep(Duration::from_secs(secs));
    // Off macOS nothing was copied, so there is nothing to clear and nothing is run.
    let Ok(clipboard) = select(ClipOs::current()) else {
        return Ok(());
    };
    let now = clipboard.read();
    clear_if_still(wanted, now.as_ref().map(|s| s.as_str()), || {
        clipboard.write("")
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::ffi::OsStr;

    #[test]
    fn digest_is_lower_case_sha256_hex() {
        assert_eq!(
            digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn clears_only_when_the_clipboard_still_holds_exactly_the_value() {
        let want = digest("v-1");
        let ran = Cell::new(false);
        assert!(clear_if_still(&want, Some("v-1"), || {
            ran.set(true);
            Ok::<(), String>(())
        }));
        assert!(ran.get());
        for other in [Some("v-2"), Some("v-1 "), Some(""), None] {
            let ran = Cell::new(false);
            assert!(!clear_if_still(&want, other, || {
                ran.set(true);
                Ok::<(), String>(())
            }));
            assert!(!ran.get(), "must not clear {other:?}");
        }
    }

    #[test]
    fn a_value_longer_than_any_buffer_is_still_cleared() {
        let long = "x7".repeat(10_000);
        let want = digest(&long);
        assert!(clear_if_still(&want, Some(&long), || Ok::<(), String>(())));
        assert!(!clear_if_still(&want, Some(&long[1..]), || {
            Ok::<(), String>(())
        }));
    }

    #[test]
    fn an_empty_clipboard_is_never_a_match() {
        assert!(!clear_if_still(&digest(""), Some(""), || {
            Ok::<(), String>(())
        }));
    }

    #[test]
    fn a_failed_clear_is_not_reported_as_done() {
        assert!(!clear_if_still(&digest("v"), Some("v"), || Err("no")));
    }

    // ---- X14: the per-OS seam ------------------------------------------------------------------------------

    #[test]
    fn macos_maps_to_pbcopy_and_pbpaste_by_name_with_no_arguments() {
        let c = select(ClipOs::MacOs).unwrap();
        for (cmd, name) in [(c.copy_command(), "pbcopy"), (c.paste_command(), "pbpaste")] {
            assert_eq!(cmd.get_program(), OsStr::new(name));
            assert_eq!(cmd.get_args().count(), 0, "{name} runs with no arguments");
            assert_eq!(
                cmd.get_envs().count(),
                0,
                "{name} gets no added environment"
            );
        }
    }

    /// Off macOS the clipboard is refused, typed, before anything could run: `select` returns no clipboard, so no
    /// command exists to start.
    #[test]
    fn windows_and_linux_are_refused_with_platform_unsupported() {
        for os in [ClipOs::Windows, ClipOs::OtherUnix] {
            let e = select(os).unwrap_err();
            assert_eq!(e, ClipError::PlatformUnsupported { os });
            assert_eq!(e.code(), "platform_unsupported");
            let msg = e.to_string();
            assert!(
                msg.contains("platform_unsupported") && msg.contains("the value was not copied"),
                "{msg}"
            );
            assert!(msg.contains(os.name()), "{msg}");
        }
    }

    #[test]
    fn this_build_refuses_exactly_off_macos() {
        assert_eq!(select(ClipOs::current()).is_ok(), cfg!(target_os = "macos"));
    }

    /// The macOS messages are the ones `--copy` always printed, byte for byte.
    #[test]
    fn the_pbcopy_messages_are_unchanged() {
        assert_eq!(
            ClipError::Start { why: "boom".into() }.to_string(),
            "--copy needs the macOS `pbcopy` and could not start it: boom"
        );
        assert_eq!(
            ClipError::NoInput.to_string(),
            "could not open pbcopy's input"
        );
        assert_eq!(
            ClipError::Wait { why: "boom".into() }.to_string(),
            "pbcopy failed: boom"
        );
        assert_eq!(
            ClipError::Refused.to_string(),
            "pbcopy did not accept the value; nothing was copied"
        );
        assert_eq!(ClipError::Refused.code(), "clipboard_failed");
    }
}
