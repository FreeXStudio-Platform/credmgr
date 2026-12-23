//! The client's check of the server (IPC-9a; S28 step 1; `docs/36_IPC_CRATE.md §4.5.1`, §8.4; X03 PR-6). After
//! `connect` and before a byte is written, [`check_server`] reads the listening process's owner and pid from the
//! client's own end of the socket (S-1) and accepts it only if it runs as this client's owner and from a `credmgrd`
//! this client trusts. Any credential or path that cannot be read refuses.
//!
//! The rules are split from the reads so a test can inject what a real socket cannot show (another owner, a
//! release build): [`judge`] decides from [`Server`] and [`Trust`], and [`trusted_paths`] builds the list.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::IpcError;
use crate::sys;

/// The broker's file name beside the client (`credmgrd`; `credmgrd.exe` on Windows, which has no listener yet).
const BROKER_FILE: &str = if cfg!(windows) {
    "credmgrd.exe"
} else {
    "credmgrd"
};

/// The app bundle's broker (§4.5.1), trusted on macOS whatever the client's own location.
#[cfg(target_os = "macos")]
const APP_BROKER: &str = "/Applications/CredMgr.app/Contents/MacOS/credmgrd";

/// The debug-only override, read the way `crates/keystore/src/secure_enclave.rs` reads `CREDMGR_PRESENCE_HELPER`.
const BROKER_PATH_ENV: &str = "CREDMGR_BROKER_PATH";

/// What the client's end of the socket says about the listening process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Server {
    pub(crate) owner: sys::OwnerRepr,
    pub(crate) pid: u32,
    /// Its canonical executable path; `None` if it could not be read.
    pub(crate) exe: Option<PathBuf>,
}

/// What this client trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Trust {
    pub(crate) owner: sys::OwnerRepr,
    pub(crate) own_pid: u32,
    /// `cfg!(debug_assertions)` outside tests: a debug build also accepts a server in its own process.
    pub(crate) debug: bool,
    /// Canonical paths, from [`trusted_paths`].
    pub(crate) paths: Vec<PathBuf>,
}

/// The rules of §4.5.1, in order: the owner, then the executable (or, in a debug build, the client's own process).
pub(crate) fn judge(server: &Server, trust: &Trust) -> Result<(), &'static str> {
    if server.owner != trust.owner {
        return Err("the server runs as another account");
    }
    if trust.debug && server.pid == trust.own_pid {
        return Ok(()); // an in-process test fake
    }
    let Some(exe) = &server.exe else {
        return Err("the server's executable could not be read");
    };
    if trust.paths.iter().any(|trusted| trusted == exe) {
        Ok(())
    } else {
        Err("the server's executable is not a trusted credmgrd")
    }
}

/// The trusted executables, each canonicalised now and dropped if that fails: `credmgrd` beside the client's own
/// executable, the app bundle's on macOS, each of `also_trust`, and, in a debug build only, `broker_path_env`.
pub(crate) fn trusted_paths(
    own_exe: Option<&Path>,
    also_trust: &[PathBuf],
    broker_path_env: Option<OsString>,
    debug: bool,
) -> Vec<PathBuf> {
    let mut wanted: Vec<PathBuf> = Vec::new();
    if let Some(dir) = own_exe
        .and_then(|exe| exe.canonicalize().ok())
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        wanted.push(dir.join(BROKER_FILE));
    }
    #[cfg(target_os = "macos")]
    wanted.push(PathBuf::from(APP_BROKER));
    wanted.extend(also_trust.iter().cloned());
    if debug {
        if let Some(path) = broker_path_env.filter(|p| !p.is_empty()) {
            wanted.push(PathBuf::from(path));
        }
    }
    wanted
        .into_iter()
        .filter_map(|p| p.canonicalize().ok())
        .collect()
}

/// Reads the listening process's owner, pid and executable from `stream` and judges it against this process's
/// owner and trusted list. A refusal is [`IpcError::ForeignServer`].
pub(crate) fn check_server(stream: &sys::Stream, also_trust: &[PathBuf]) -> Result<(), IpcError> {
    let debug = cfg!(debug_assertions);
    let (owner, pid) = sys::peer_credentials(stream)
        .map_err(|_| IpcError::ForeignServer("the server's credentials could not be read"))?;
    let exe = sys::start_of(pid)
        .and_then(|start| sys::exe_path(pid, start))
        .and_then(|exe| exe.canonicalize().ok());
    let own_exe = std::env::current_exe().ok();
    let trust = Trust {
        owner: sys::current_owner()?,
        own_pid: std::process::id(),
        debug,
        paths: trusted_paths(
            own_exe.as_deref(),
            also_trust,
            std::env::var_os(BROKER_PATH_ENV),
            debug,
        ),
    };
    judge(&Server { owner, pid, exe }, &trust).map_err(IpcError::ForeignServer)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testchild::ChildServer;
    use crate::{round_trip, ClientOptions, Endpoint};

    fn trust(owner: u32, paths: Vec<PathBuf>) -> Trust {
        Trust {
            owner: sys::owner_for_test(owner),
            own_pid: 10,
            debug: true,
            paths,
        }
    }

    fn server(owner: u32, pid: u32, exe: &str) -> Server {
        Server {
            owner: sys::owner_for_test(owner),
            pid,
            exe: Some(PathBuf::from(exe)),
        }
    }

    /// IPC-9a against a real listener in a child process: the unit-test binary is not `credmgrd`, not beside this
    /// client, and not in the client's process, so it is refused before any byte is written (the child reads end
    /// of stream). The positive control: the same server named in `also_trust` is answered.
    #[test]
    fn the_client_refuses_a_server_that_is_not_the_sibling_credmgrd() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = ChildServer::spawn(dir.path());
        let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();

        let err = round_trip(&endpoint, b"{\"id\":\"1\"}", &ClientOptions::default()).unwrap_err();
        assert!(matches!(err, IpcError::ForeignServer(_)), "{err:?}");
        assert_eq!(err.code(), "foreign_server");
        assert!(err.to_string().contains("nothing was sent"), "{err}");
        // `eof`: the server read the end of the stream. `refused`: the client was gone before the server could ask
        // the kernel who it was (macOS answers only for a live peer). A byte that arrived would be `line` or `error`.
        let event = child.next_event();
        assert!(
            event == "eof" || (cfg!(target_os = "macos") && event == "refused"),
            "not one byte reached the server: {event}"
        );

        let opts = ClientOptions {
            also_trust: vec![std::env::current_exe().unwrap()],
            ..ClientOptions::default()
        };
        let reply =
            round_trip(&endpoint, b"{\"id\":\"1\"}", &opts).expect("a trusted server answers");
        assert_eq!(&reply[..], b"{\"id\":\"1\",\"ok\":true}\n");
        assert_eq!(child.next_event(), "line");
    }

    /// Rule 1, with the owner injected (one account cannot run a real server as another): a server of another
    /// owner is refused even when its executable is trusted, or it is the client's own process.
    #[test]
    fn the_client_refuses_a_server_of_another_owner() {
        let trusted = trust(501, vec![PathBuf::from("/opt/x/credmgrd")]);
        assert_eq!(judge(&server(501, 77, "/opt/x/credmgrd"), &trusted), Ok(()));
        for other in [0, 500, 502, u32::MAX] {
            assert_eq!(
                judge(&server(other, 77, "/opt/x/credmgrd"), &trusted),
                Err("the server runs as another account"),
                "owner {other}"
            );
            assert!(judge(&server(other, 10, "/elsewhere"), &trusted).is_err());
        }
    }

    /// A release build ignores `CREDMGR_BROKER_PATH` and the own-process rule; a debug build takes both.
    #[test]
    fn a_release_build_ignores_credmgr_broker_path() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("not-credmgrd");
        std::fs::write(&fake, b"").unwrap();
        let fake = fake.canonicalize().unwrap();

        let release = trusted_paths(None, &[], Some(fake.clone().into_os_string()), false);
        assert!(!release.contains(&fake), "{release:?}");
        let debug = trusted_paths(None, &[], Some(fake.clone().into_os_string()), true);
        assert!(debug.contains(&fake), "{debug:?}");

        let as_fake = Server {
            owner: sys::owner_for_test(501),
            pid: 77,
            exe: Some(fake.clone()),
        };
        let mut t = trust(501, release);
        t.debug = false;
        assert!(
            judge(&as_fake, &t).is_err(),
            "release: the override is not trusted"
        );
        let in_process = Server {
            pid: 10,
            ..server(501, 0, "/elsewhere")
        };
        assert!(
            judge(&in_process, &t).is_err(),
            "release: no own-process rule"
        );
        t.debug = true;
        assert_eq!(judge(&in_process, &t), Ok(()), "debug: an in-process fake");
    }

    /// The list: the sibling `credmgrd` only if it exists, `also_trust` canonicalised, missing paths dropped,
    /// and an executable that cannot be read refuses.
    #[test]
    fn the_trusted_list_is_canonical_and_holds_only_what_exists() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let client = bin.join("credmgr");
        std::fs::write(&client, b"").unwrap();
        assert!(
            trusted_paths(Some(&client), &[], None, true)
                .iter()
                .all(|p| !p.starts_with(dir.path().canonicalize().unwrap())),
            "no sibling credmgrd yet"
        );
        std::fs::write(bin.join(BROKER_FILE), b"").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        let paths = trusted_paths(
            Some(&link.join("credmgr")),
            &[dir.path().join("missing"), link.join(BROKER_FILE)],
            None,
            true,
        );
        let sibling = bin.join(BROKER_FILE).canonicalize().unwrap();
        assert_eq!(
            paths.iter().filter(|p| **p == sibling).count(),
            2,
            "the sibling, and also_trust through a link, both canonical: {paths:?}"
        );
        assert!(!paths.iter().any(|p| p.ends_with("missing")));

        let unreadable = Server {
            exe: None,
            ..server(501, 77, "/")
        };
        assert_eq!(
            judge(&unreadable, &trust(501, paths)),
            Err("the server's executable could not be read")
        );
    }
}
