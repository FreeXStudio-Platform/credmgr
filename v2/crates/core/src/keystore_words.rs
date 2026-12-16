//! The words the person is shown about what protects the vault on this machine
//! (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §3.8 R27, register row X06).
//!
//! One table, so the broker's `keystore.status`, the CLI, the app and the LLM knowledge base say the same thing.
//! Pure: the keys are the wire names `keystore.status` carries (`tier`, the probe outcome words), the values are
//! sentences. A key this build does not know answers `None`, never a guess.

/// A tier wire name (`"hardware"`, `"os-protected"`, `"file"`, and `"off"` for no machine lock) and its words.
pub const TIER_WORDS: [(&str, &str); 4] = [
    ("hardware", "a key in this Mac's Secure Enclave"),
    (
        "os-protected",
        "a key the operating system keeps for your login on this Mac",
    ),
    ("file", "a key file in CredMgr's state folder on this Mac"),
    (
        "off",
        "nothing on this Mac: the passphrase alone opens a copy of the vault folder anywhere",
    ),
];

/// A start-up probe outcome (`keystore.status` `probe.*`) and its words.
pub const PROBE_WORDS: [(&str, &str); 3] = [
    ("ok", "found and working"),
    (
        "failed",
        "found, but it failed its self-test and is not used",
    ),
    ("unavailable", "not on this machine"),
];

/// The words for a tier wire name.
pub fn tier(name: &str) -> Option<&'static str> {
    TIER_WORDS.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
}

/// The words for a probe outcome.
pub fn probe_outcome(word: &str) -> Option<&'static str> {
    PROBE_WORDS
        .iter()
        .find(|(k, _)| *k == word)
        .map(|(_, v)| *v)
}

/// The rollback row, from which rollbacks the vault's counters survive (`Resists` in the keystore crate).
pub fn rollback(
    folder_copy: bool,
    state_folder_restore: bool,
    disk_snapshot: bool,
) -> &'static str {
    match (folder_copy, state_folder_restore, disk_snapshot) {
        (true, false, false) => {
            "an older copy of the vault folder is refused; a restored backup of the whole disk is not"
        }
        (true, true, false) => {
            "an older copy of the vault folder is refused, even with CredMgr's state folder put back too; a \
             restored backup of the whole disk is not"
        }
        (true, true, true) => {
            "an older copy of the vault folder is refused, and so is a restored backup of the whole disk"
        }
        _ => "an older copy of the vault folder is not told apart from the current one",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_design_sentences_are_the_table() {
        // R27's own words.
        assert_eq!(tier("hardware"), Some("a key in this Mac's Secure Enclave"));
        assert_eq!(
            tier("file"),
            Some("a key file in CredMgr's state folder on this Mac")
        );
        assert_eq!(
            rollback(true, false, false),
            "an older copy of the vault folder is refused; a restored backup of the whole disk is not"
        );
    }

    #[test]
    fn unknown_names_answer_nothing() {
        assert_eq!(tier("software"), None);
        assert_eq!(tier("HARDWARE"), None);
        assert_eq!(probe_outcome("degraded"), None);
    }

    #[test]
    fn every_probe_outcome_has_words() {
        for w in ["ok", "failed", "unavailable"] {
            assert!(probe_outcome(w).is_some(), "{w}");
        }
    }
}
