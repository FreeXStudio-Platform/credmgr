//! On-disk layout (`docs/02_ARCHITECTURE.md §7`) and per-OS default
//! locations (`docs/16_CROSS_PLATFORM.md §5`).
//!
//! Path resolution is hand-rolled from environment variables rather than
//! pulling in a `dirs`-family crate — see ADR-039. `VaultPaths` itself is a
//! plain struct over a base directory so every test constructs one over a
//! throwaway `tempdir()` instead of touching a real home directory.
//!
//! X04 (`28_IPC_AND_PEER_IDENTITY.md §4.4`): the folder rules — default vault, state and log
//! directories, the Mac App Store flavour, and the layout of the state folder (`StatePaths`) — live in
//! `credmgr-paths` and are re-exported here, so `credmgr_store::paths::default_state_dir` and the rest
//! keep their names. What stays in this file is vault knowledge: [`VaultPaths`], the layout *inside* the
//! vault folder and the socket-length limit (the git-tree check moved to `credmgr-paths`, which the agent token
//! file of `30_TOKENS_AND_AGENT_SCOPE.md` A-6 shares, and is re-exported here under its old name).

use std::path::{Path, PathBuf};

pub use credmgr_paths::*;

/// The vault root and every path inside it. Construct with an explicit
/// `base` (tests, `--vault-dir`) or [`VaultPaths::default_location`].
#[derive(Debug, Clone)]
pub struct VaultPaths {
    base: PathBuf,
}

impl VaultPaths {
    pub fn new(base: PathBuf) -> Self {
        VaultPaths { base }
    }

    /// `16_CROSS_PLATFORM.md §5`, "Vault" row. Never inside a repository —
    /// the same rule V1's `lib/paths.js` enforces (`16 §5`'s own note).
    pub fn default_location() -> Self {
        VaultPaths::new(default_vault_dir())
    }

    pub fn root(&self) -> &Path {
        &self.base
    }

    pub fn config(&self) -> PathBuf {
        self.base.join("config.json")
    }

    /// ADR-165 (review N4): `vault.id`, the vault's random identity, written by the first machine-lock bind.
    /// It travels with every copy and backup of the folder; a machine's bind record is keyed by it, never by
    /// the folder's path. Not secret.
    pub fn vault_id(&self) -> PathBuf {
        self.base.join("vault.id")
    }

    pub fn registry(&self) -> PathBuf {
        self.base.join("registry.json")
    }

    pub fn registry_sig(&self) -> PathBuf {
        self.base.join("registry.sig")
    }

    /// The previous signed registry pair, kept by `registry_file::save` so an
    /// interrupted two-file write can be recovered (ADR-063). The external
    /// generation counter decides whether it may ever be used: once a newer
    /// write completed, this pair is one generation behind and is refused.
    pub fn registry_prev(&self) -> PathBuf {
        self.base.join("registry.json.prev")
    }

    pub fn registry_sig_prev(&self) -> PathBuf {
        self.base.join("registry.sig.prev")
    }

    /// ADR-196: which manifests the write-through under way may leave more than one generation ahead of the registry
    /// on disk (`write_intent.rs`). There only while such a write is unfinished; in no backup.
    pub fn write_intent(&self) -> PathBuf {
        self.base.join("registry.intent")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.base.join("keys")
    }

    pub fn root_wrap_se(&self) -> PathBuf {
        self.keys_dir().join("root.wrap.se")
    }

    /// ADR-098: the enrolled presence public keys, HMAC'd under the root key.
    pub fn presence_enroll(&self) -> PathBuf {
        self.keys_dir().join("presence.enroll")
    }

    pub fn root_wrap_pass(&self) -> PathBuf {
        self.keys_dir().join("root.wrap.pass")
    }

    pub fn root_wrap_recovery(&self) -> PathBuf {
        self.keys_dir().join("root.wrap.recovery")
    }

    pub fn node_key(&self, node_id: &str) -> PathBuf {
        self.keys_dir().join("nodes").join(format!("{node_id}.key"))
    }

    /// ADR-079: `keys/cold/` — the one directory that holds a key the broker
    /// never loads into its hot set. Today exactly one file lives in it,
    /// [`VaultPaths::orphan_key`].
    pub fn keys_cold_dir(&self) -> PathBuf {
        self.keys_dir().join("cold")
    }

    /// The orphan node's private half, sealed under a key derived from the root
    /// key (`credmgr_core::cold`, format `CMCK` v1). Not a node key: it is never
    /// under `keys/nodes/`, never wrapped by `node-wrap/<id>`, never resident.
    pub fn orphan_key(&self) -> PathBuf {
        self.keys_cold_dir().join("orphan.key")
    }

    pub fn node_dir(&self, node_id: &str) -> PathBuf {
        self.base.join("nodes").join(node_id)
    }

    pub fn entry_env(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.node_dir(node_id)
            .join("entries")
            .join(format!("{entry_id}.env"))
    }

    pub fn pending_env(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.node_dir(node_id)
            .join("pending")
            .join(format!("{entry_id}.env"))
    }

    /// ADR-069: the locked-write tray's metadata for one pending envelope —
    /// untrusted, like the envelope beside it; a human reviews both at
    /// `vault.pending_accept`.
    pub fn pending_meta(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.node_dir(node_id)
            .join("pending")
            .join(format!("{entry_id}.meta.json"))
    }

    pub fn notes_env(&self, node_id: &str) -> PathBuf {
        self.node_dir(node_id).join("notes.env")
    }

    /// ADR-168: the node's merge decision memory (dismissed suggestions), sealed to the node's key like
    /// the note, its digest recorded in the signed manifest (`mergeSha256`).
    pub fn merge_env(&self, node_id: &str) -> PathBuf {
        self.node_dir(node_id).join("merge.env")
    }

    /// ADR-193: the memory file the last committed manifest names, kept while a newer one is being committed.
    /// Read only when its digest is the recorded one.
    pub fn merge_env_prev(&self, node_id: &str) -> PathBuf {
        self.node_dir(node_id).join("merge.env.prev")
    }

    pub fn manifest(&self, node_id: &str) -> PathBuf {
        self.node_dir(node_id).join("manifest.json")
    }

    pub fn totp_item(&self, node_id: &str, item_id: &str) -> PathBuf {
        self.base
            .join("totp")
            .join(node_id)
            .join(format!("{item_id}.env"))
    }

    /// `year_month` is `"YYYY-MM"`.
    pub fn audit_log(&self, year_month: &str) -> PathBuf {
        self.base.join("audit").join(format!("{year_month}.log"))
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.base.join("audit")
    }

    /// `maintenance.backup`'s output directory (ADR-054). Files are named
    /// `credmgr-backup-<unix-seconds>.enc` — never touched by anything but
    /// that op's own create/list/prune logic.
    pub fn backups_dir(&self) -> PathBuf {
        self.base.join("backups")
    }

    pub fn archive_dir(&self, sealed_id: &str) -> PathBuf {
        self.base.join("archive").join(sealed_id)
    }

    /// `archive/` itself — holds one directory per sealed node, plus the two
    /// reserved siblings `removed-entries/` and `entry-history/`.
    pub fn archive_root(&self) -> PathBuf {
        self.base.join("archive")
    }

    /// ADR-076: where a root-key rotation stages its replacement files until
    /// the commit marker inside makes them binding. Inside the vault
    /// directory so it is the same filesystem as the files it replaces, and
    /// outside every directory a backup, `verify` or `doctor` walks.
    pub fn rotation_stage(&self) -> PathBuf {
        self.base.join("rotation-pending")
    }

    /// ADR-130: where `node.rekey` stages everything it is about to replace for one node
    /// (`rekey-pending/<node>/`): the new wrapped key, copies of the old key file and manifest, and
    /// every re-sealed file. Nothing reads it except the rekey recovery; like the rotation stage it
    /// sits on the same filesystem as the files it replaces and outside every directory a backup,
    /// `verify` or `doctor` walks.
    pub fn rekey_stage_root(&self) -> PathBuf {
        self.base.join("rekey-pending")
    }

    pub fn rekey_stage(&self, node_id: &str) -> PathBuf {
        self.rekey_stage_root().join(node_id)
    }

    /// ADR-158: where `entry.move` stages one move (`move-pending/<entry>/`): copies of both nodes'
    /// manifests as they were before the move, and a plan sealed under the root key. Nothing reads it
    /// except the move recovery; like the rekey stage it sits outside every directory a backup,
    /// `verify` or `doctor` walks.
    pub fn move_stage_root(&self) -> PathBuf {
        self.base.join("move-pending")
    }

    pub fn move_stage(&self, entry_id: &str) -> PathBuf {
        self.move_stage_root().join(entry_id)
    }

    /// ADR-131: the journal `orphan.destroy` writes before its commit so a crash after the commit
    /// still ends with the files gone (`<vault>/orphan-destroy.pending`, sealed under the root key).
    pub fn orphan_destroy_journal(&self) -> PathBuf {
        self.base.join("orphan-destroy.pending")
    }

    /// `entry.remove`'s 7-day soft-delete archive (ADR-048) — distinct from
    /// `archive_dir`'s whole-node seal: this holds one entry's envelope plus
    /// its signed manifest snapshot, never a node key.
    fn removed_entry_dir(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.base
            .join("archive")
            .join("removed-entries")
            .join(node_id)
            .join(entry_id)
    }

    pub fn removed_entry_env(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.removed_entry_dir(node_id, entry_id).join("entry.env")
    }

    pub fn removed_entry_meta(&self, node_id: &str, entry_id: &str) -> PathBuf {
        self.removed_entry_dir(node_id, entry_id)
            .join("removed.json")
    }

    /// `entry.rotate`'s retained previous ciphertext (ADR-048) — a plain
    /// file copy of the envelope being replaced, keyed by the manifest
    /// generation it was current as of. Not integrity-signed on its own:
    /// nothing restores from it yet (that's `entry.history`'s future job),
    /// so there is no freshness claim to forge — the envelope's own AEAD tag
    /// already makes silent tampering with its *contents* detectable.
    pub fn entry_history_env(&self, node_id: &str, entry_id: &str, generation: u64) -> PathBuf {
        self.base
            .join("archive")
            .join("entry-history")
            .join(node_id)
            .join(entry_id)
            .join(format!("{generation}.env"))
    }

    /// `rotation_history`'s signed snapshot of a manifest entry's fields as
    /// of `generation` (ADR-055) — sibling to `entry_history_env`'s raw
    /// ciphertext at the same generation, the identical split
    /// `removed_entry_env`/`removed_entry_meta` already use for a removed
    /// entry. Added once `entry.undo` needed to restore *correctly*, not
    /// merely prove a prior value existed.
    pub fn entry_history_meta(&self, node_id: &str, entry_id: &str, generation: u64) -> PathBuf {
        self.base
            .join("archive")
            .join("entry-history")
            .join(node_id)
            .join(entry_id)
            .join(format!("{generation}.json"))
    }

    pub fn run_dir(&self) -> PathBuf {
        self.base.join("run")
    }

    pub fn run_socket(&self) -> PathBuf {
        self.run_dir().join("broker.sock")
    }

    /// ADR-076: the advisory lock file every process holds exclusively while it
    /// recovers an interrupted root-key rotation or runs one. It lives under
    /// `run/` — runtime state, never walked by a backup, a verify or the
    /// root-key rotation itself — and carries no data: the lock is the open
    /// file description, released by the OS the instant its holder dies.
    pub fn rotation_lock(&self) -> PathBuf {
        self.run_dir().join("rotation.lock")
    }
}

/// The longest socket path `bind`/`connect` take on macOS: `sun_path` is 104 bytes, one of them the NUL. A copy of
/// `credmgr_ipc::SOCKET_PATH_MAX` on macOS, which refuses a longer endpoint (E-2, X03 PR-6); kept until X04, and
/// held equal by `the_socket_path_limit_is_credmgr_ipcs_on_macos`.
pub const SOCKET_PATH_MAX: usize = 103;

/// Whether `socket` is short enough for a Unix socket on macOS ([`SOCKET_PATH_MAX`]).
pub fn socket_path_fits(socket: &Path) -> bool {
    socket.as_os_str().len() <= SOCKET_PATH_MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_02_architecture_7() {
        let p = VaultPaths::new(PathBuf::from("/vault"));
        assert_eq!(p.registry(), PathBuf::from("/vault/registry.json"));
        assert_eq!(p.registry_sig(), PathBuf::from("/vault/registry.sig"));
        assert_eq!(
            p.node_key("n_aaaaaaaa"),
            PathBuf::from("/vault/keys/nodes/n_aaaaaaaa.key")
        );
        assert_eq!(p.orphan_key(), PathBuf::from("/vault/keys/cold/orphan.key"));
        assert_eq!(
            p.entry_env("n_aaaaaaaa", "e_bbbbbbbbbbbb"),
            PathBuf::from("/vault/nodes/n_aaaaaaaa/entries/e_bbbbbbbbbbbb.env")
        );
        assert_eq!(
            p.pending_env("n_aaaaaaaa", "e_bbbbbbbbbbbb"),
            PathBuf::from("/vault/nodes/n_aaaaaaaa/pending/e_bbbbbbbbbbbb.env")
        );
        assert_eq!(
            p.pending_meta("n_aaaaaaaa", "e_bbbbbbbbbbbb"),
            PathBuf::from("/vault/nodes/n_aaaaaaaa/pending/e_bbbbbbbbbbbb.meta.json")
        );
        assert_eq!(
            p.manifest("n_aaaaaaaa"),
            PathBuf::from("/vault/nodes/n_aaaaaaaa/manifest.json")
        );
        assert_eq!(
            p.audit_log("2026-08"),
            PathBuf::from("/vault/audit/2026-08.log")
        );
        assert_eq!(
            p.archive_dir("n_aaaaaaaa"),
            PathBuf::from("/vault/archive/n_aaaaaaaa")
        );
        assert_eq!(p.run_socket(), PathBuf::from("/vault/run/broker.sock"));
    }

    #[test]
    fn entry_archive_paths_stay_under_archive_and_never_collide_with_node_seal() {
        let p = VaultPaths::new(PathBuf::from("/vault"));
        assert_eq!(
            p.removed_entry_env("n_aaaaaaaa", "e_bbbbbbbbbbbb"),
            PathBuf::from("/vault/archive/removed-entries/n_aaaaaaaa/e_bbbbbbbbbbbb/entry.env")
        );
        assert_eq!(
            p.removed_entry_meta("n_aaaaaaaa", "e_bbbbbbbbbbbb"),
            PathBuf::from("/vault/archive/removed-entries/n_aaaaaaaa/e_bbbbbbbbbbbb/removed.json")
        );
        assert_eq!(
            p.entry_history_env("n_aaaaaaaa", "e_bbbbbbbbbbbb", 5),
            PathBuf::from("/vault/archive/entry-history/n_aaaaaaaa/e_bbbbbbbbbbbb/5.env")
        );
        // A node-sealed archive (`archive/<nodeId>/...`) and a removed-entry
        // archive (`archive/removed-entries/<nodeId>/...`) must never share a
        // path even when `node_id` and `entry_id` collide as strings — the
        // `removed-entries`/`entry-history` path segments are what keep
        // `archive_dir`'s flat namespace from ever aliasing with either.
        assert_ne!(
            p.archive_dir("n_aaaaaaaa"),
            p.removed_entry_env("n_aaaaaaaa", "e_bbbbbbbbbbbb")
                .parent()
                .unwrap()
        );
    }

    #[test]
    fn the_socket_is_where_the_shared_constants_say_and_the_kb_says_so_too() {
        let p = VaultPaths::new(PathBuf::from("/vault"));
        assert_eq!(
            p.run_socket(),
            Path::new("/vault")
                .join(RUN_DIR_NAME)
                .join(BROKER_SOCKET_NAME)
        );
        assert_eq!(p.run_dir(), Path::new("/vault").join(RUN_DIR_NAME));
        // The language-model knowledge base is generated text in `credmgr-core`, which cannot see this
        // crate; this is the one place that holds its socket row to the constants.
        let kb = credmgr_core::settings::kb_markdown();
        let socket = format!("<vault>/{RUN_DIR_NAME}/{BROKER_SOCKET_NAME}");
        assert!(
            kb.contains(&format!("| Broker socket | `{socket}` |")),
            "the knowledge base does not name the broker socket as {socket}"
        );
        let state_row = kb
            .lines()
            .find(|l| l.starts_with("| State ("))
            .expect("the knowledge base has a State row");
        assert!(
            !state_row.contains("socket"),
            "the broker socket is in the vault folder, not the state folder: {state_row}"
        );
    }

    #[test]
    fn the_mas_vault_socket_is_vault_run_broker_sock_in_the_group_container() {
        let home = Path::new("/Users/alice/Library/Containers/com.example.app/Data");
        let vault = mas_vault_dir(home, "ABCDE12345.credmgr");
        assert_eq!(
            VaultPaths::new(vault).run_socket(),
            PathBuf::from(
                "/Users/alice/Library/Group Containers/ABCDE12345.credmgr/vault/run/broker.sock"
            )
        );
    }

    /// X03 PR-6 (`docs/36_IPC_CRATE.md §4.1`): the store's copy of the limit is `credmgr-ipc`'s on macOS, the
    /// platform both name (Linux's `sun_path` is longer, and only `credmgr-ipc` knows it).
    #[cfg(target_os = "macos")]
    #[test]
    fn the_socket_path_limit_is_credmgr_ipcs_on_macos() {
        assert_eq!(SOCKET_PATH_MAX, credmgr_ipc::SOCKET_PATH_MAX);
    }

    #[test]
    fn the_mas_socket_fits_the_104_byte_limit_for_a_thirty_character_user_name() {
        let group = mas_app_group();
        let user = "a".repeat(30);
        let socket = VaultPaths::new(mas_vault_dir(&PathBuf::from("/Users").join(user), &group))
            .run_socket();
        assert!(
            socket_path_fits(&socket),
            "{} bytes: {}",
            socket.as_os_str().len(),
            socket.display()
        );
        // The limit is real: a path one byte over is refused.
        let long = PathBuf::from(format!("/{}", "a".repeat(SOCKET_PATH_MAX)));
        assert!(!socket_path_fits(&long));
        assert!(socket_path_fits(&PathBuf::from(format!(
            "/{}",
            "a".repeat(SOCKET_PATH_MAX - 1)
        ))));
    }
}
