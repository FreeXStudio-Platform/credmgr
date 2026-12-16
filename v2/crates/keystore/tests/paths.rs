//! X04 (`docs/28_IPC_AND_PEER_IDENTITY.md §4.4`, P-1): the software keystore has no copy of the state-folder
//! rule any more; it asks `credmgr-paths`. This test holds that: the keystore's directory is exactly
//! `credmgr_paths::default_state_dir()` plus a `keystore` leaf, for the override and for every default the
//! platform has, in **both** flavours. Run it also with `--features mas`: the Mac App Store flavour is the one
//! case where the old copy differed (it pointed outside the app-group container).
//!
//! One `#[test]` mutates the process environment through several cases in turn, so nothing else in this
//! binary may run beside it.

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;

use credmgr_keystore::software::SoftwareKeystore;
use credmgr_paths::{default_state_dir, mas_app_group, Flavour, StatePaths, FLAVOUR};

/// Restores environment variables when dropped, so a failed assertion cannot leak a changed value.
struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn new(names: &[&'static str]) -> Self {
        Self {
            saved: names.iter().map(|n| (*n, env::var_os(n))).collect(),
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, value) in &self.saved {
            match value {
                Some(v) => env::set_var(name, v),
                None => env::remove_var(name),
            }
        }
    }
}

fn assert_agree(case: &str) {
    let state: PathBuf = default_state_dir();
    let keystore: PathBuf = SoftwareKeystore::default_state_dir();
    assert_eq!(
        keystore,
        state.join("keystore"),
        "{case}: the keystore's state directory is not the shared state directory plus `keystore` \
         (state {state:?}, keystore {keystore:?})"
    );
    assert_eq!(
        keystore,
        StatePaths::new(state).keystore_dir(),
        "{case}: StatePaths::keystore_dir() disagrees"
    );
}

#[test]
fn the_keystore_state_dir_is_the_store_state_dir_in_both_flavours() {
    let _restore = EnvGuard::new(&[
        "CREDMGR_STATE_DIR",
        "CREDMGR_VAULT_DIR",
        "HOME",
        "XDG_STATE_HOME",
        "LOCALAPPDATA",
        "USERPROFILE",
    ]);
    let home = env::temp_dir().join(format!("credmgr-keystore-paths-{}", std::process::id()));

    // 1. The explicit override wins in either flavour.
    env::set_var("CREDMGR_STATE_DIR", home.join("override"));
    assert_agree("CREDMGR_STATE_DIR override");
    assert_eq!(
        SoftwareKeystore::default_state_dir(),
        home.join("override").join("keystore")
    );

    // 2. The platform default under a throw-away home.
    env::remove_var("CREDMGR_STATE_DIR");
    env::remove_var("CREDMGR_VAULT_DIR");
    env::set_var("HOME", &home);
    env::set_var("USERPROFILE", &home);
    env::remove_var("XDG_STATE_HOME");
    env::remove_var("LOCALAPPDATA");
    assert_agree("platform default, no XDG_STATE_HOME");

    // 3. Where the platform honours a state-home variable, both follow it.
    env::set_var("XDG_STATE_HOME", home.join("xdg-state"));
    assert_agree("platform default with XDG_STATE_HOME");

    // 4. The flavour is real: in the Mac App Store build the keystore lives in the app-group container, the
    //    case the old copy got wrong.
    env::remove_var("CREDMGR_STATE_DIR");
    let keystore = SoftwareKeystore::default_state_dir();
    match FLAVOUR {
        Flavour::Mas => {
            let group = PathBuf::from(mas_app_group());
            assert!(
                keystore.ends_with(group.join("state").join("keystore")),
                "the Mac App Store keystore is not in the group container: {keystore:?}"
            );
            assert!(keystore.to_string_lossy().contains("Group Containers"));
        }
        Flavour::Direct => {
            assert!(
                !keystore.to_string_lossy().contains("Group Containers"),
                "the direct flavour must not use the group container: {keystore:?}"
            );
        }
    }
}
