//! The layout of the state folder (P-0, `docs/28_IPC_AND_PEER_IDENTITY.md §4.4`).
//!
//! The state folder (`default_state_dir()`) holds what must live outside the vault folder: the generation
//! counter, the machine lock's device key and bind records, the presence key, the restore marker and, in
//! later designs, per-vault state, agent token files and the machine seal key. Each file or folder is named
//! here once, by one method of [`StatePaths`]. The names of the files that exist today are part of the vault
//! format (`31_FORMAT_VERSIONING_AND_UPGRADE.md §3.2`): they must not change.
//!
//! `StatePaths` is a plain struct over a root, like `credmgr_store::paths::VaultPaths`, so a test builds one
//! over a throwaway directory and never touches a real state folder.
//!
//! A name that arrives from outside (a vault id read from `vault.id`, an agent's public id, a key id) is
//! checked before it is joined, so a damaged file cannot name a path outside its folder.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::default_state_dir;

/// The generation counter's name (`credmgr_store::generation::VAULT_GENERATION`).
pub const VAULT_GENERATION_NAME: &str = "vaultGeneration";

/// The legacy generation counter's file name in the state folder (`<name>.counter`, S1).
pub const LEGACY_GENERATION_COUNTER_FILE: &str = "vaultGeneration.counter";

/// The restore marker's file name in the state folder (S2).
pub const RESTORE_MARKER_FILE: &str = "restore-accept.marker";

/// The restore ticket's file name in the state folder (written beside the counter by `credmgr restore`).
pub const RESTORE_TICKET_FILE: &str = "restore.ticket";

/// The folder of the machine lock's files (S4-S7).
pub const MACHINE_DIR: &str = "machine";

/// The suffix of a device key's provenance file: `lock.key` + this.
pub const PROVENANCE_SUFFIX: &str = ".provenance.json";

/// The device key's file name inside [`MACHINE_DIR`].
pub const MACHINE_KEY_FILE: &str = "lock.key";

/// Why a name was refused before it was joined into a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Not 32 lower-case hex digits.
    BadVaultId,
    /// Not an agent public id (`a_` and 16 lower-case hex digits).
    BadAgentId,
    /// Not 1 to 64 lower-case hex digits.
    BadKeyId,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathError::BadVaultId => "a vault id is 32 lower-case hex digits",
            PathError::BadAgentId => "an agent id is `a_` and 16 lower-case hex digits",
            PathError::BadKeyId => "a key id is 1 to 64 lower-case hex digits",
        })
    }
}

impl std::error::Error for PathError {}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` is a vault id: exactly 32 lower-case hex digits (`[0-9a-f]{32}`).
pub fn is_vault_id(s: &str) -> bool {
    s.len() == 32 && is_lower_hex(s)
}

fn vault_id(s: &str) -> Result<&str, PathError> {
    is_vault_id(s).then_some(s).ok_or(PathError::BadVaultId)
}

/// `<dir>/lock.key.provenance.json` for a device key at `key_path`: the file name plus [`PROVENANCE_SUFFIX`].
pub fn provenance_path_for(key_path: &Path) -> PathBuf {
    let mut name = key_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(PROVENANCE_SUFFIX);
    key_path.with_file_name(name)
}

/// The state folder and every path inside it. Construct with an explicit `root` (tests, `--state-dir`) or
/// [`StatePaths::default_location`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePaths {
    root: PathBuf,
}

impl StatePaths {
    pub fn new(root: PathBuf) -> Self {
        StatePaths { root }
    }

    /// Over [`default_state_dir`].
    pub fn default_location() -> Self {
        StatePaths::new(default_state_dir())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<state>/se/presence.key.json` — the presence key's record (S3, ADR-098).
    pub fn presence_key(&self) -> PathBuf {
        self.root.join("se").join("presence.key.json")
    }

    /// `<state>/machine/` — the machine lock's folder.
    pub fn machine_dir(&self) -> PathBuf {
        self.root.join(MACHINE_DIR)
    }

    /// `<state>/machine/lock.key` — this machine's device key (S4, ADR-165).
    pub fn machine_key(&self) -> PathBuf {
        self.machine_dir().join(MACHINE_KEY_FILE)
    }

    /// `<state>/machine/lock.key.provenance.json` (S5, ADR-174 O-2).
    pub fn machine_provenance(&self) -> PathBuf {
        provenance_path_for(&self.machine_key())
    }

    /// `<state>/machine/vaults/` — one bind record per bound vault.
    pub fn bind_records_dir(&self) -> PathBuf {
        self.machine_dir().join("vaults")
    }

    /// `<state>/machine/vaults/<vault id>.json` (S6): this machine bound the vault with that identity.
    pub fn bind_record(&self, vault_id_hex: &str) -> Result<PathBuf, PathError> {
        let id = vault_id(vault_id_hex)?;
        Ok(self.bind_records_dir().join(format!("{id}.json")))
    }

    /// `<state>/machine/retired/` — device keys put aside.
    pub fn retired_dir(&self) -> PathBuf {
        Self::retired_dir_under(&self.machine_dir())
    }

    /// `<machine dir>/retired/` for a machine folder that is not under a `StatePaths` root.
    pub fn retired_dir_under(machine_dir: &Path) -> PathBuf {
        machine_dir.join("retired")
    }

    /// `<state>/machine/retired/<key id>.key` (S7).
    pub fn retired_key(&self, key_id: &str) -> Result<PathBuf, PathError> {
        Self::retired_key_under(&self.machine_dir(), key_id)
    }

    /// `<machine dir>/retired/<key id>.key` for a machine folder that is not under a `StatePaths` root (the
    /// keystore crate's functions take the key's own path).
    pub fn retired_key_under(machine_dir: &Path, key_id: &str) -> Result<PathBuf, PathError> {
        if key_id.is_empty() || key_id.len() > 64 || !is_lower_hex(key_id) {
            return Err(PathError::BadKeyId);
        }
        Ok(Self::retired_dir_under(machine_dir).join(format!("{key_id}.key")))
    }

    /// `<state>/backups/` — the state-side archives of every bound vault.
    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    /// `<state>/backups/<vault id>/` (S8, ADR-165).
    pub fn vault_backups(&self, vault_id_hex: &str) -> Result<PathBuf, PathError> {
        Ok(self.backups_dir().join(vault_id(vault_id_hex)?))
    }

    /// `<state>/restore-accept.marker` (S2, ADR-148).
    pub fn restore_marker(&self) -> PathBuf {
        self.root.join(RESTORE_MARKER_FILE)
    }

    /// `<state>/restore.ticket` — the restore's ticket, beside the counter.
    pub fn restore_ticket(&self) -> PathBuf {
        self.root.join(RESTORE_TICKET_FILE)
    }

    /// `<state>/<name>.counter` — a generation counter by name.
    pub fn counter(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.counter"))
    }

    /// `<state>/vaultGeneration.counter` (S1). Read for format 2 and older only.
    pub fn legacy_generation_counter(&self) -> PathBuf {
        self.counter(VAULT_GENERATION_NAME)
    }

    /// `<state>/vaults/` — per-vault state (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` R16).
    pub fn vaults_dir(&self) -> PathBuf {
        self.root.join("vaults")
    }

    /// `<state>/vaults/<vault id>/`.
    pub fn vault(&self, vault_id_hex: &str) -> Result<VaultStatePaths, PathError> {
        Ok(VaultStatePaths {
            dir: self.vaults_dir().join(vault_id(vault_id_hex)?),
        })
    }

    /// `<state>/agents/<public id>.token` (`30_TOKENS_AND_AGENT_SCOPE.md` A-6).
    pub fn agent_token(&self, public_id: &str) -> Result<PathBuf, PathError> {
        let valid = public_id
            .strip_prefix("a_")
            .is_some_and(|hex| hex.len() == 16 && is_lower_hex(hex));
        if !valid {
            return Err(PathError::BadAgentId);
        }
        Ok(self.root.join("agents").join(format!("{public_id}.token")))
    }

    /// `<state>/machine/seal.key.json` (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` R10).
    pub fn machine_seal_key(&self) -> PathBuf {
        self.machine_dir().join("seal.key.json")
    }

    /// `<state>/keystore/` — the software keystore's counters. Empty once 29 R17 lands.
    pub fn keystore_dir(&self) -> PathBuf {
        self.root.join("keystore")
    }
}

/// `<state>/vaults/<vault id>/`: what one vault keeps in the state folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultStatePaths {
    dir: PathBuf,
}

impl VaultStatePaths {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `<state>/vaults/<vault id>/vaultGeneration.counter` (S10, 29 R16).
    pub fn generation_counter(&self) -> PathBuf {
        self.dir.join(LEGACY_GENERATION_COUNTER_FILE)
    }

    /// `<state>/vaults/<vault id>/upgrade/<from>-to-<to>-<unix>/` (S11, `31_FORMAT_VERSIONING_AND_UPGRADE.md §6.3`).
    pub fn upgrade_dir(&self, from: u32, to: u32, unix: u64) -> PathBuf {
        self.dir
            .join("upgrade")
            .join(format!("{from}-to-{to}-{unix}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn sp() -> StatePaths {
        StatePaths::new(PathBuf::from("/state"))
    }

    #[test]
    fn every_existing_path_is_byte_identical_to_the_hand_built_one() {
        let s = sp();
        let root = Path::new("/state");
        assert_eq!(s.presence_key(), root.join("se").join("presence.key.json"));
        assert_eq!(s.machine_key(), root.join("machine").join("lock.key"));
        assert_eq!(
            s.machine_provenance(),
            root.join("machine").join("lock.key.provenance.json")
        );
        assert_eq!(
            s.bind_record(ID).unwrap(),
            root.join("machine")
                .join("vaults")
                .join(format!("{ID}.json"))
        );
        assert_eq!(
            s.retired_key("00ff00ff00ff00ff").unwrap(),
            root.join("machine")
                .join("retired")
                .join("00ff00ff00ff00ff.key")
        );
        assert_eq!(s.vault_backups(ID).unwrap(), root.join("backups").join(ID));
        assert_eq!(s.restore_marker(), root.join("restore-accept.marker"));
        assert_eq!(s.restore_ticket(), root.join("restore.ticket"));
        assert_eq!(
            s.legacy_generation_counter(),
            root.join("vaultGeneration.counter")
        );
        assert_eq!(s.counter("other"), root.join("other.counter"));
        assert_eq!(s.keystore_dir(), root.join("keystore"));
        assert_eq!(s.bind_records_dir(), root.join("machine").join("vaults"));
        assert_eq!(s.retired_dir(), root.join("machine").join("retired"));
        assert_eq!(s.backups_dir(), root.join("backups"));
    }

    #[test]
    fn the_new_paths_are_where_the_designs_put_them() {
        let s = sp();
        let root = Path::new("/state");
        let v = s.vault(ID).unwrap();
        assert_eq!(v.dir(), root.join("vaults").join(ID));
        assert_eq!(
            v.generation_counter(),
            root.join("vaults").join(ID).join("vaultGeneration.counter")
        );
        assert_eq!(
            v.upgrade_dir(2, 3, 1_700_000_000),
            root.join("vaults")
                .join(ID)
                .join("upgrade")
                .join("2-to-3-1700000000")
        );
        assert_eq!(
            s.agent_token("a_0123456789abcdef").unwrap(),
            root.join("agents").join("a_0123456789abcdef.token")
        );
        assert_eq!(
            s.machine_seal_key(),
            root.join("machine").join("seal.key.json")
        );
    }

    #[test]
    fn a_vault_id_is_32_lower_case_hex_digits_and_nothing_else_is_joined() {
        let s = sp();
        for bad in [
            "",
            "0123",
            "../etc/passwd",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcde/",
            "..\\..\\0123456789abcdef0123456789ab",
            "unidentified",
        ] {
            assert_eq!(s.bind_record(bad), Err(PathError::BadVaultId), "{bad:?}");
            assert_eq!(s.vault_backups(bad), Err(PathError::BadVaultId), "{bad:?}");
            assert_eq!(s.vault(bad).err(), Some(PathError::BadVaultId), "{bad:?}");
            assert!(!is_vault_id(bad), "{bad:?}");
        }
        assert!(is_vault_id(ID));
    }

    #[test]
    fn an_agent_id_and_a_key_id_cannot_climb_out_of_their_folder() {
        let s = sp();
        for bad in [
            "",
            "a_",
            "a_0123456789abcde",
            "a_0123456789abcdef0",
            "b_0123456789abcdef",
            "a_0123456789ABCDEF",
            "../a_0123456789abcdef",
            "a_0123456789abcdef/../x",
        ] {
            assert_eq!(s.agent_token(bad), Err(PathError::BadAgentId), "{bad:?}");
        }
        for bad in ["", "../x", "AB", "00/11", &"a".repeat(65)] {
            assert_eq!(s.retired_key(bad), Err(PathError::BadKeyId), "{bad:?}");
        }
    }

    #[test]
    fn a_path_built_from_a_valid_name_stays_under_its_folder() {
        let s = sp();
        assert!(s.bind_record(ID).unwrap().starts_with(s.bind_records_dir()));
        assert!(s.vault_backups(ID).unwrap().starts_with(s.backups_dir()));
        assert!(s.vault(ID).unwrap().dir().starts_with(s.vaults_dir()));
        assert!(s
            .retired_key("abcdef")
            .unwrap()
            .starts_with(s.retired_dir()));
    }

    #[test]
    fn the_provenance_file_sits_beside_any_key_path() {
        assert_eq!(
            provenance_path_for(Path::new("/x/y/lock.key")),
            PathBuf::from("/x/y/lock.key.provenance.json")
        );
        assert_eq!(
            StatePaths::retired_key_under(Path::new("/m"), "01").unwrap(),
            PathBuf::from("/m/retired/01.key")
        );
    }

    #[test]
    fn the_named_constants_agree_with_the_methods() {
        let s = sp();
        assert_eq!(
            s.legacy_generation_counter(),
            s.root().join(LEGACY_GENERATION_COUNTER_FILE)
        );
        assert_eq!(s.restore_marker(), s.root().join(RESTORE_MARKER_FILE));
        assert_eq!(
            s.machine_key(),
            s.root().join(MACHINE_DIR).join(MACHINE_KEY_FILE)
        );
        assert_eq!(
            LEGACY_GENERATION_COUNTER_FILE,
            format!("{VAULT_GENERATION_NAME}.counter")
        );
    }
}
