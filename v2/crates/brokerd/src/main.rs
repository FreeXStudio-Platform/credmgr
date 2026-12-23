//! `credmgrd` — the broker daemon. The single enforcement point (ADR-001):
//! every client (CLI, MCP, the Tauri app) is a socket peer, none holds a
//! node key directly.
//!
//! **ADR-061: this binary now actually runs.** Until 2026-08-31 `main`
//! printed a status line and exited — there was no code path, anywhere,
//! that ran the broker as a real process outside a test harness. It now
//! resolves the vault path (`CREDMGR_VAULT_DIR` or the OS default), loads
//! whatever already exists on disk (nothing, for a not-yet-initialized
//! vault — `scope::resolve_scope` already degrades to a harmless
//! `List`-only scope against an empty registry, so this is not a special
//! "unbootstrapped mode", just the normal empty case), and serves the
//! socket.
//!
//! **No keystore is built at start** (design 29, register X06 step 2).
//! Nothing here knows the passphrase at start, and nothing needs to:
//! `vault.unlock {passphrase}` opens `keys/root.wrap.pass` with the plain
//! passphrase-wrap functions per request, loads and verifies the vault from
//! disk, and keeps only the unwrapped root key, resident until `vault.lock`
//! (ADR-063 as amended). Until 2026-11-30 an inert keystore built from an
//! empty passphrase stood here as a placeholder; it never opened anything.
//! `packaging/com.credmgr.brokerd.plist` is the launchd unit.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use credmgr_brokerd::diag_log::{self, Value as Diag};
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_ipc::{BrokerLock, Endpoint, IpcError, Listener, ListenerOptions};
use credmgr_store::paths::VaultPaths;

/// The build stamp `build.rs` writes from the release script's environment
/// (`credmgr-build-stamp:v1:commit=<hex>:dirty=<0|1>`). It is a constant of the
/// binary on purpose: `scripts/release.sh --verify` finds it in the bytes (issue
/// #38) without running the program, and `--version` is read from the same string.
const BUILD_STAMP: &str = env!("CREDMGR_BUILD_STAMP");

/// `(commit, dirty)` out of a stamp; `None` for a build with no commit.
fn parse_build_stamp(stamp: &str) -> Option<(&str, bool)> {
    let rest = stamp.strip_prefix("credmgr-build-stamp:v1:commit=")?;
    let (commit, dirty) = rest.split_once(":dirty=")?;
    if commit == "none" || commit.is_empty() {
        return None;
    }
    Some((commit, dirty == "1"))
}

/// Same stamp as `credmgr --version` (see that function): version, commit,
/// dirty flag — inert data an honest build uses to identify itself.
fn version_line() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let platform = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    // `black_box`: the optimiser must keep the stamp whole in the binary (the
    // release verifier greps for it), not fold it into the pieces parsed below.
    match parse_build_stamp(std::hint::black_box(BUILD_STAMP)) {
        Some((commit, dirty)) => {
            let short = &commit[..commit.len().min(12)];
            let dirty = if dirty { ", dirty" } else { "" };
            format!("credmgrd {version} (commit {short}{dirty}, {platform})")
        }
        None => format!("credmgrd {version} (development build, no commit stamp, {platform})"),
    }
}

/// A name-free description of an I/O failure for the start-up messages: the error's kind, never
/// its text, because an `io::Error` built by this crate or by `std` can quote a path (ADR-159
/// amendment: the daemon's own output carries no home directory and so no user name).
fn kind_label(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => "another broker is already serving this vault",
        std::io::ErrorKind::PermissionDenied => "permission denied",
        std::io::ErrorKind::NotFound => "not found",
        _ => "i/o error",
    }
}

/// The `exit` line and the message for a server error, by the error's kind only (ADR-159).
fn server_error_exit(e: &std::io::Error) -> ExitCode {
    let reason = match e.kind() {
        std::io::ErrorKind::AddrInUse => "another_broker_serving",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::NotFound => "not_found",
        _ => "io_error",
    };
    diag_log::event("exit", &[("reason", Diag::Str(reason))]);
    eprintln!("credmgrd: server error ({reason})");
    ExitCode::FAILURE
}

/// X03 PR-6: the `exit` line for a failure of the endpoint, the broker lock or the bind. The reason is
/// `another_broker_serving`, `run_dir_unsafe`, or the I/O kind's as [`server_error_exit`] names it; the message is
/// the error's own text, which carries no path (ADR-159).
fn ipc_start_exit(e: IpcError) -> ExitCode {
    let reason = match &e {
        IpcError::AlreadyServing => "another_broker_serving",
        IpcError::RunDirUnsafe(_) => "run_dir_unsafe",
        IpcError::Io(io) => match io.kind() {
            std::io::ErrorKind::PermissionDenied => "permission_denied",
            std::io::ErrorKind::NotFound => "not_found",
            _ => "io_error",
        },
        _ => "io_error",
    };
    diag_log::event("exit", &[("reason", Diag::Str(reason))]);
    match e {
        IpcError::Io(_) => eprintln!("credmgrd: server error ({reason})"),
        other => eprintln!("credmgrd: {other}"),
    }
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    #[cfg(windows)]
    refuse_to_start_on_windows();
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("{}", version_line());
        return ExitCode::SUCCESS;
    }
    let paths = VaultPaths::default_location();

    // ADR-159: the diagnostic log, off unless `CREDMGR_DIAG_LOG=1`. Nothing below writes a path, a
    // name or a value to it — only static labels and numbers (`diag_log`'s module doc).
    if diag_log::enabled_by_env() {
        let dir = credmgr_store::paths::default_log_dir();
        if let Err(e) = diag_log::install(&dir) {
            eprintln!(
                "credmgrd: could not open the diagnostic log in the log folder ({}) — running without it",
                kind_label(&e)
            );
        }
    }
    let (commit, dirty) = parse_build_stamp(BUILD_STAMP).unwrap_or(("none", false));
    diag_log::event(
        "start",
        &[
            ("version", Diag::Str(env!("CARGO_PKG_VERSION"))),
            ("commit", Diag::Str(&commit[..commit.len().min(12)])),
            ("dirty", Diag::Str(if dirty { "yes" } else { "no" })),
            ("os", Diag::Str(std::env::consts::OS)),
            ("arch", Diag::Str(std::env::consts::ARCH)),
            (
                "vault_dir",
                Diag::Str(if std::env::var_os("CREDMGR_VAULT_DIR").is_some() {
                    "override"
                } else {
                    "default"
                }),
            ),
            (
                "vault",
                Diag::Str(if paths.registry().exists() {
                    "present"
                } else {
                    "absent"
                }),
            ),
        ],
    );

    // `<vault>/run/broker.sock`, the path `paths.run_socket()` names (E-1). Refused when the path is longer than
    // the system's socket paths (E-2, X03 PR-6); on Windows the transport is not built before 2.1 and the broker
    // stops here (X03, ADR-182).
    let endpoint = match Endpoint::for_vault_dir(paths.root()) {
        Ok(endpoint) => endpoint,
        Err(e) => return ipc_start_exit(e),
    };

    // Directory layout only — `run/` (`0700`) must exist before the socket
    // can bind; every other subdirectory is created lazily by whichever
    // write first needs it (`atomic::write`'s own behavior, unchanged here).
    if let Err(e) = credmgr_store::atomic::ensure_dir(&paths.run_dir()) {
        diag_log::event("exit", &[("reason", Diag::Str("run_dir"))]);
        let _ = e; // not printed: its text can quote the run folder's path
        eprintln!("credmgrd: could not create the vault's run folder");
        return ExitCode::FAILURE;
    }

    // ADR-076: a root-key rotation a crash interrupted is finished — or, if it
    // never reached its commit record, dropped — before anything reads a root
    // wrap. Key-free (it only renames files), so it needs no passphrase; every
    // unlock runs it again, so a failure here is reported but does not stop the
    // daemon from serving `vault.status` and the rest.
    //
    // Two guards keep this from hurting a rotation that is still running. X03 PR-6 (doc 36 §4.4, §5): the broker
    // holds `run/broker.lock` for its life, taken here, before recovery, after the vault and run folders are
    // checked (P-1…P-3); a second broker of this vault waits up to 2 s for it and then exits
    // `another_broker_serving` without touching the vault. (Before PR-6 a connect test stood here, and two brokers
    // starting together could both pass it.) And the recovery itself runs under the per-vault rotation lock, so it
    // waits for a rotation in progress instead of deleting its half-written stage as a crash leftover (the ADR-076
    // review's P2) — which still covers a broker older than PR-6, which takes no broker lock.
    let state_dir = credmgr_store::paths::default_state_dir();
    let lock = match BrokerLock::acquire(&endpoint, credmgr_ipc::BROKER_LOCK_WAIT) {
        Ok(lock) => lock,
        Err(e) => return ipc_start_exit(e),
    };
    {
        let recovery = BrokerState::recover_interrupted_rotation_at(&paths, &state_dir);
        let label = match &recovery {
            Ok(credmgr_store::rotation::Recovery::Nothing) => "nothing",
            Ok(credmgr_store::rotation::Recovery::DiscardedStage) => "discarded_stage",
            Ok(credmgr_store::rotation::Recovery::RolledForward { .. }) => "rolled_forward",
            Err(_) => "error",
        };
        diag_log::event("recovery", &[("result", Diag::Str(label))]);
        match recovery {
            Ok(credmgr_store::rotation::Recovery::Nothing) => {}
            // What was left behind cannot say whether the rotation had finished,
            // so neither can this line (see `Recovery::DiscardedStage`).
            Ok(credmgr_store::rotation::Recovery::DiscardedStage) => eprintln!(
                "credmgrd: removed leftover staging files of a root-key rotation that was cut off. \
                 This changes nothing in the vault: it opens with whichever root key your passphrase \
                 yields. If you were rotating the root key and never saw the new recovery code, \
                 rotate again to get one you hold."
            ),
            Ok(credmgr_store::rotation::Recovery::RolledForward { files }) => eprintln!(
                "credmgrd: finished an interrupted root-key rotation ({files} files) — the new root key is in force. \
                 If the new recovery code was never shown to you, rotate again to get one you hold: \
                 the old recovery code no longer opens anything."
            ),
            // The error is not printed: some of its texts quote a file path, and so the user name.
            // `vault.unlock` reports the same failure to the person, in the app or the CLI.
            Err(_) => eprintln!(
                "credmgrd: could not recover an interrupted root-key rotation — unlock will report the same until it is resolved."
            ),
        }
    }

    let state = Arc::new(BrokerState::daemon(paths.clone()));
    // X09 (`32 §4`, ADR-188): the session-lock observer, started and supervised beside the listener; it never
    // blocks start-up, and a missing or failed one only means the idle timer and SL-3 lock alone.
    let watch = credmgr_brokerd::session_watch::start_for_daemon(&state);
    diag_log::event("session_watch", &[("state", Diag::Str(watch.word()))]);

    // Design 29 R18: what this machine can do now, found once before listening, never prompting. Backend names
    // and outcome words only (ADR-159); a backend that fails its self-test is reported and not used.
    let report = state.run_startup_probe();
    diag_log::event(
        "keystore_probe",
        &[
            ("device", Diag::Str(report.device_summary().as_str())),
            (
                "device_backend",
                Diag::Str(report.device.first().map_or("none", |d| d.backend)),
            ),
            ("seal", Diag::Str(report.seal_summary().as_str())),
            ("anchor", Diag::Str(report.anchor_summary().as_str())),
        ],
    );

    // No start-up load of an existing vault: `verify_and_load_vault` needs
    // the root key to check the registry's HMAC, and the first
    // `vault.unlock {passphrase}` is where that key first exists (ADR-063).
    // An unverified registry is never loaded, so until that unlock the
    // graph is empty and every op but `vault.status`/`vault.unlock`/
    // `vault.gate_recover`/`vault.init_*` has nothing to act on.
    if !paths.registry().exists() {
        eprintln!(
            "credmgrd: no vault in the vault folder yet — run `credmgr init` from another terminal to create one; this process keeps serving vault.init_begin/vault.init_confirm in the meantime."
        );
    }

    let listener = match Listener::bind(&endpoint, lock, ListenerOptions::default()) {
        Ok(listener) => listener,
        Err(e) => return ipc_start_exit(e),
    };
    println!("credmgrd: listening on the broker socket");
    diag_log::event("listening", &[]);
    match server::run(state, listener) {
        Ok(()) => {
            diag_log::event("exit", &[("reason", Diag::Str("listener_closed"))]);
            ExitCode::SUCCESS
        }
        Err(e) => server_error_exit(&e),
    }
}

/// FC-2 (`docs/36_IPC_CRATE.md §6.2`, `docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`): credmgrd does not run on
/// Windows before 2.1. Called as the first statement of `main`, before any file, socket, environment variable or
/// argument is read; it never returns. The library refusals behind it are a second wall, not the first. Removed in
/// the 2.1 port, once the Windows arms are implemented. Its return type is `()`, not `!`, so the rest of `main`
/// stays reachable code to the compiler on every target.
#[cfg(windows)]
fn refuse_to_start_on_windows() {
    eprintln!(
        "credmgrd does not run on Windows before CredMgr 2.1 (docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1)"
    );
    std::process::exit(78);
}
