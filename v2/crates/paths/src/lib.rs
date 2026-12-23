//! `credmgr-paths` — the one implementation of the folder rules (X04, `docs/28_IPC_AND_PEER_IDENTITY.md §4.4`).
//!
//! Where the vault, the state folder and the log folder live on each OS (`docs/16_CROSS_PLATFORM.md §5`), the
//! Mac App Store group-container flavour (ADR-162), and — in [`state`] — the name of every file and folder
//! inside the state folder (`StatePaths`, P-0). Path resolution is hand-rolled from environment variables
//! rather than pulling in a `dirs`-family crate (ADR-039); this crate depends on nothing outside `std`.
//!
//! `VaultPaths` (the layout *inside* a vault folder) is vault knowledge and stays in `credmgr-store`, which
//! re-exports this crate under `credmgr_store::paths`.
#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};

pub mod agent_token_file;
pub mod install;
pub mod state;

/// The folder inside a vault folder that holds runtime state: the broker socket and the rotation lock.
pub const RUN_DIR_NAME: &str = "run";

/// The broker's socket file inside [`RUN_DIR_NAME`]: `<vault>/run/broker.sock`. The socket is in the vault
/// folder, never the state folder.
pub const BROKER_SOCKET_NAME: &str = "broker.sock";

pub use state::*;

/// `16 §5` "Vault" row. In the Mac App Store flavour (ADR-162) the default is
/// the app-group container instead: [`mas_vault_dir`].
pub fn default_vault_dir() -> PathBuf {
    if let Some(over) = env::var_os("CREDMGR_VAULT_DIR") {
        return PathBuf::from(over);
    }
    if FLAVOUR == Flavour::Mas {
        return mas_vault_dir(&home_dir(), &mas_app_group());
    }
    #[cfg(target_os = "macos")]
    {
        home_dir()
            .join("Library")
            .join("Application Support")
            .join("credmgr")
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(home_dir)
            .join("credmgr")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local").join("share"))
            .join("credmgr")
    }
}

/// A per-user location for state that must live **outside** the vault
/// directory — currently only the generation counter file, per
/// `04_CRYPTO_AND_KEYS.md §6a` ("outside the vault directory") and
/// `16_CROSS_PLATFORM.md §4.3`'s own Linux fallback path, generalised to
/// every platform per ADR-039.
pub fn default_state_dir() -> PathBuf {
    if let Some(over) = env::var_os("CREDMGR_STATE_DIR") {
        return PathBuf::from(over);
    }
    if FLAVOUR == Flavour::Mas {
        return mas_state_dir(&home_dir(), &mas_app_group());
    }
    #[cfg(target_os = "macos")]
    {
        home_dir()
            .join("Library")
            .join("Application Support")
            .join("credmgr-state")
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(home_dir)
            .join("credmgr")
            .join("state")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local").join("state"))
            .join("credmgr")
    }
}

/// ADR-159: the diagnostic log's directory (`16_CROSS_PLATFORM.md §6.1`, "Logs" row). Outside the
/// vault on purpose: nothing in it is vault data, a backup never carries it, and deleting it loses
/// nothing but history. `CREDMGR_LOG_DIR` overrides, the same way `CREDMGR_VAULT_DIR` moves a vault;
/// else `~/Library/Logs/credmgr` on macOS, `%LOCALAPPDATA%\credmgr\logs` on Windows, and
/// `$XDG_STATE_HOME/credmgr/logs` or `~/.local/state/credmgr/logs` elsewhere. The desktop shell
/// mirrors this table in `apps/desktop/src-tauri/src/vault_paths.rs::log_dir_from`, held to it by
/// `tests/drift_guards.rs`.
pub fn default_log_dir() -> PathBuf {
    if let Some(over) = env::var_os("CREDMGR_LOG_DIR") {
        return PathBuf::from(over);
    }
    #[cfg(target_os = "macos")]
    {
        home_dir().join("Library").join("Logs").join("credmgr")
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(home_dir)
            .join("credmgr")
            .join("logs")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local").join("state"))
            .join("credmgr")
            .join("logs")
    }
}

// ---------------------------------------------------------------------------------------------
// ADR-162: the Mac App Store flavour.
//
// A sandboxed process sees only its own container and the app-group containers its signature names, so
// the MAS edition keeps the vault, the socket and the state directory in the group container
// `~/Library/Group Containers/<TEAMID>.<name>/`, shared by the app, `credmgrd` (an SMAppService agent),
// the bundled CLI and the Touch ID helper. Selected at compile time by the `mas` cargo feature, so a
// default build cannot reach any of it. The group id is read from `packaging/mas/identity.conf`, the one
// file the operator edits when the final ids are chosen (26_PRODUCT_PLAN_2X.md §9 decision 4).

/// Which edition this binary is (ADR-162).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    /// The Developer ID edition: LaunchAgent broker, CLI on PATH, Application Support paths.
    Direct,
    /// The Mac App Store edition: sandboxed, everything in the app-group container.
    Mas,
}

/// The flavour this binary was compiled as: [`Flavour::Mas`] only with the `mas` feature.
pub const FLAVOUR: Flavour = if cfg!(feature = "mas") {
    Flavour::Mas
} else {
    Flavour::Direct
};

/// `packaging/mas/identity.conf`, compiled in. The desktop shell includes the same file
/// (`vault_paths.rs`), so the two workspaces cannot disagree on the group id.
pub const MAS_IDENTITY: &str = include_str!("../../../packaging/mas/identity.conf");

/// The vault's folder inside the group container. Short on purpose: see `SOCKET_PATH_MAX` in `credmgr-store`.
pub const MAS_VAULT_SUBDIR: &str = "vault";

/// The state directory's folder inside the group container: a sibling of the vault, never inside it
/// (ADR-039 holds in both flavours).
pub const MAS_STATE_SUBDIR: &str = "state";

/// The value of `key` in an `identity.conf`-format text (`KEY=VALUE` lines, `#` comments).
pub fn mas_identity_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

/// `<MAS_TEAM_ID>.<MAS_APP_GROUP_NAME>` from `text`. A group id that starts with the Team ID is what
/// macOS 15 accepts without asking the user for access (memo 04 §1.1).
pub fn mas_app_group_from(text: &str) -> Option<String> {
    let team = mas_identity_value(text, "MAS_TEAM_ID")?;
    let name = mas_identity_value(text, "MAS_APP_GROUP_NAME")?;
    Some(format!("{team}.{name}"))
}

/// The compiled-in app-group id.
pub fn mas_app_group() -> String {
    mas_app_group_from(MAS_IDENTITY)
        .expect("packaging/mas/identity.conf names MAS_TEAM_ID and MAS_APP_GROUP_NAME")
}

/// The user's real home folder, given `$HOME`. Inside the sandbox `$HOME` may be the app's own container,
/// `<home>/Library/Containers/<bundle id>/Data`; the group container hangs off the real home, so that
/// suffix is removed. Lexical only: no file-system access, no `getpwuid` (this crate forbids `unsafe`).
pub fn real_home(home: &Path) -> PathBuf {
    let parts: Vec<_> = home.components().collect();
    let n = parts.len();
    if n >= 4
        && parts[n - 1].as_os_str() == "Data"
        && parts[n - 3].as_os_str() == "Containers"
        && parts[n - 4].as_os_str() == "Library"
    {
        return parts[..n - 4].iter().collect();
    }
    home.to_path_buf()
}

/// `<real home>/Library/Group Containers/<group>`.
pub fn group_container(home: &Path, group: &str) -> PathBuf {
    real_home(home)
        .join("Library")
        .join("Group Containers")
        .join(group)
}

/// The MAS flavour's vault directory: `<group container>/vault`.
pub fn mas_vault_dir(home: &Path, group: &str) -> PathBuf {
    group_container(home, group).join(MAS_VAULT_SUBDIR)
}

/// The MAS flavour's state directory: `<group container>/state`.
pub fn mas_state_dir(home: &Path, group: &str) -> PathBuf {
    group_container(home, group).join(MAS_STATE_SUBDIR)
}

/// The user's home folder: `$HOME` (`%USERPROFILE%` on Windows). Panics, rather than guessing, when it is unset.
pub fn home_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .expect("USERPROFILE must be set on Windows")
    }
    #[cfg(not(target_os = "windows"))]
    {
        env::var_os("HOME")
            .map(PathBuf::from)
            .expect("HOME must be set")
    }
}

/// ADR-061 (moved here from `credmgr-store`, which re-exports it, so the agent token file shares it): V1 parity (`v1/CHANGELOG.md` 1.9.0 — "`credmgr init` refuses to
/// create a vault inside a git repository, and every command warns if an
/// existing vault is in one"). `default_vault_dir` above never reads cwd, so
/// the *default* path is structurally safe already; a `CREDMGR_VAULT_DIR`
/// override pointed at a checkout is not, which is what this exists to
/// catch. Shared by `credmgr-cli` (a courtesy, fast, no-broker-round-trip
/// check before even calling `vault.init_begin`) and `credmgr-brokerd` (the
/// authoritative check, inside `BrokerState::begin_init`) — one
/// implementation rather than two that could quietly disagree.
///
/// Walks up from `path` looking for a `.git` entry. Works whether or not
/// `path` itself exists yet, since `Path::join`/`Path::exists` need no part
/// of the tree to be real.
pub fn is_inside_git_working_tree(path: &Path) -> bool {
    let mut current = Some(path);
    while let Some(dir) = current {
        if dir.join(".git").exists() {
            return true;
        }
        current = dir.parent();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests that change `CREDMGR_VAULT_DIR`/`CREDMGR_STATE_DIR` hold this, so they cannot see each
    /// other's half-restored environment (`cargo test` runs them on parallel threads in one process).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn env_override_wins_on_every_platform() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY-of-intent note (not unsafe code): this mutates process-wide
        // env state, which is inherently test-order-sensitive; scoped to this
        // single assertion and restored immediately.
        let prev = env::var_os("CREDMGR_VAULT_DIR");
        env::set_var("CREDMGR_VAULT_DIR", "/tmp/credmgr-test-vault");
        assert_eq!(
            default_vault_dir(),
            PathBuf::from("/tmp/credmgr-test-vault")
        );
        match prev {
            Some(v) => env::set_var("CREDMGR_VAULT_DIR", v),
            None => env::remove_var("CREDMGR_VAULT_DIR"),
        }
    }

    // ---- ADR-162: the Mac App Store flavour -------------------------------------------------

    const IDENTITY: &str = "# comment\nMAS_TEAM_ID=ABCDE12345\nMAS_BUNDLE_ID=com.example.app\n\
                            MAS_APP_GROUP_NAME=credmgr\nMAS_IDS_FINAL=no\n";

    #[test]
    fn the_default_build_is_the_direct_flavour_and_the_mas_feature_selects_mas() {
        assert_eq!(
            FLAVOUR,
            if cfg!(feature = "mas") {
                Flavour::Mas
            } else {
                Flavour::Direct
            }
        );
    }

    #[test]
    fn the_identity_file_is_parsed_key_by_key_and_comments_are_skipped() {
        assert_eq!(
            mas_identity_value(IDENTITY, "MAS_TEAM_ID"),
            Some("ABCDE12345")
        );
        assert_eq!(mas_identity_value(IDENTITY, "MAS_IDS_FINAL"), Some("no"));
        assert_eq!(mas_identity_value(IDENTITY, "MISSING"), None);
        assert_eq!(
            mas_identity_value("# MAS_TEAM_ID=commented\n", "MAS_TEAM_ID"),
            None
        );
        assert_eq!(
            mas_identity_value("MAS_TEAM_ID=\n", "MAS_TEAM_ID"),
            None,
            "empty is absent"
        );
        assert_eq!(
            mas_app_group_from(IDENTITY).as_deref(),
            Some("ABCDE12345.credmgr")
        );
    }

    #[test]
    fn the_compiled_in_identity_is_the_marked_placeholder_until_the_operator_chooses() {
        // The real file: a group prefixed by a ten-character team id, and the final flag present.
        let group = mas_app_group();
        let team = mas_identity_value(MAS_IDENTITY, "MAS_TEAM_ID").unwrap();
        assert_eq!(
            team.len(),
            10,
            "a Team ID is ten characters (the placeholder too)"
        );
        assert!(group.starts_with(&format!("{team}.")), "{group}");
        let final_flag = mas_identity_value(MAS_IDENTITY, "MAS_IDS_FINAL").unwrap();
        assert!(final_flag == "yes" || final_flag == "no");
        if final_flag == "no" {
            assert_eq!(
                team, "XXXXXXXXXX",
                "until chosen, the placeholder is the marked one"
            );
        } else {
            assert_ne!(
                team, "XXXXXXXXXX",
                "MAS_IDS_FINAL=yes with the placeholder team id"
            );
        }
        assert!(mas_identity_value(MAS_IDENTITY, "MAS_BUNDLE_ID").is_some());
    }

    #[test]
    fn the_real_home_is_recovered_from_a_sandbox_container_home() {
        assert_eq!(
            real_home(Path::new(
                "/Users/alice/Library/Containers/com.example.app/Data"
            )),
            PathBuf::from("/Users/alice")
        );
        assert_eq!(
            real_home(Path::new("/Users/alice")),
            PathBuf::from("/Users/alice")
        );
        // Only the exact container shape is stripped.
        assert_eq!(
            real_home(Path::new("/Users/alice/Library/Data")),
            PathBuf::from("/Users/alice/Library/Data")
        );
    }

    #[test]
    fn the_mas_layout_puts_vault_and_state_side_by_side_in_the_group_container() {
        let home = Path::new("/Users/alice/Library/Containers/com.example.app/Data");
        let vault = mas_vault_dir(home, "ABCDE12345.credmgr");
        let state = mas_state_dir(home, "ABCDE12345.credmgr");
        assert_eq!(
            vault,
            PathBuf::from("/Users/alice/Library/Group Containers/ABCDE12345.credmgr/vault")
        );
        assert_eq!(
            state,
            PathBuf::from("/Users/alice/Library/Group Containers/ABCDE12345.credmgr/state")
        );
        assert_ne!(vault, state);
        assert!(
            !state.starts_with(&vault) && !vault.starts_with(&state),
            "ADR-039"
        );
    }

    #[test]
    #[cfg(feature = "mas")]
    fn the_mas_flavour_defaults_to_the_group_container_and_the_override_still_wins() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_vault = env::var_os("CREDMGR_VAULT_DIR");
        let prev_state = env::var_os("CREDMGR_STATE_DIR");
        env::remove_var("CREDMGR_VAULT_DIR");
        env::remove_var("CREDMGR_STATE_DIR");
        let vault = default_vault_dir();
        let state = default_state_dir();
        assert!(
            vault.ends_with(PathBuf::from(mas_app_group()).join("vault")),
            "{}",
            vault.display()
        );
        assert!(
            state.ends_with(PathBuf::from(mas_app_group()).join("state")),
            "{}",
            state.display()
        );
        assert!(vault
            .to_string_lossy()
            .contains("/Library/Group Containers/"));
        env::set_var("CREDMGR_VAULT_DIR", "/tmp/credmgr-mas-override");
        assert_eq!(
            default_vault_dir(),
            PathBuf::from("/tmp/credmgr-mas-override")
        );
        match prev_vault {
            Some(v) => env::set_var("CREDMGR_VAULT_DIR", v),
            None => env::remove_var("CREDMGR_VAULT_DIR"),
        }
        if let Some(v) = prev_state {
            env::set_var("CREDMGR_STATE_DIR", v);
        }
    }

    #[test]
    fn the_log_dir_is_never_the_vault_and_its_override_wins() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // ADR-159: the diagnostic log lives outside the vault, so a backup never carries it.
        let prev_vault = env::var_os("CREDMGR_VAULT_DIR");
        let prev_log = env::var_os("CREDMGR_LOG_DIR");
        env::remove_var("CREDMGR_VAULT_DIR");
        env::remove_var("CREDMGR_LOG_DIR");
        let log = default_log_dir();
        assert!(!log.starts_with(default_vault_dir()));
        assert!(log.ends_with("credmgr") || log.ends_with("logs"));
        env::set_var("CREDMGR_LOG_DIR", "/tmp/credmgr-test-logs");
        assert_eq!(default_log_dir(), PathBuf::from("/tmp/credmgr-test-logs"));
        match prev_log {
            Some(v) => env::set_var("CREDMGR_LOG_DIR", v),
            None => env::remove_var("CREDMGR_LOG_DIR"),
        }
        if let Some(v) = prev_vault {
            env::set_var("CREDMGR_VAULT_DIR", v);
        }
    }

    #[test]
    fn vault_and_state_dirs_never_coincide() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // ADR-039: the generation counter must live outside the vault
        // directory, or a rollback of the vault directory rolls it back too.
        let prev_vault = env::var_os("CREDMGR_VAULT_DIR");
        let prev_state = env::var_os("CREDMGR_STATE_DIR");
        env::remove_var("CREDMGR_VAULT_DIR");
        env::remove_var("CREDMGR_STATE_DIR");
        assert_ne!(default_vault_dir(), default_state_dir());
        if let Some(v) = prev_vault {
            env::set_var("CREDMGR_VAULT_DIR", v);
        }
        if let Some(v) = prev_state {
            env::set_var("CREDMGR_STATE_DIR", v);
        }
    }
}
