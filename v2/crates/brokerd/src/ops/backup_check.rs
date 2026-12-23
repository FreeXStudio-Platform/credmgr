//! ADR-194 item 3 — `maintenance.backup_check`: can this backup be restored? It runs the restore's own validation in memory and writes
//! nothing (`docs/37_BATCH2_BUILD_SPEC.md` §3.2).
//!
//! It proves that the archive opens with this passphrase, that every file it lists is there, and that every
//! credential, note and memory file still has the digest its manifest recorded. It cannot prove that the owner still
//! knows the **vault** passphrase, which a restored vault asks for: `needsVaultPassphrase` says so.

use std::collections::HashMap;

use secrecy::SecretBox;
use zeroize::Zeroizing;

use credmgr_keystore::backup_passphrase::decrypt_with_passphrase;
use credmgr_store::backup::{validate_bundle, BundleReport};
use credmgr_store::manifest::ManifestDoc;
use credmgr_store::registry_file::{ManifestBinding, RegistryDocument};

use super::*;
use crate::maintenance::{backup_time_of, list_backup_files_in, RebuildCandidateError};

/// How long a second check that met a running one is told to wait.
const BUSY_RETRY_SECONDS: u64 = 5;
/// The most lines each of the answer's two lists holds; the last line then says how many more there are.
const LINES_CAP: usize = 100;

/// `file` is a bare name in the broker's own backup folders, never a path; `None` is the newest backup.
pub(super) fn backup_check(
    state: &BrokerState,
    scope: &BrokerScope,
    now: i64,
    passphrase: &str,
    file: Option<&str>,
) -> Result<Value, OpError> {
    owner_session(state, scope)?;
    human_admin_on(state, scope, GLOBAL_ID, now)?;
    if passphrase.is_empty() {
        return Err(OpError::Malformed(
            "params.passphrase must not be empty".into(),
        ));
    }
    let Ok(_running) = state.stable.backup_check_running.try_lock() else {
        return Err(OpError::RateLimited {
            retry_after_seconds: BUSY_RETRY_SECONDS,
        });
    };

    let (path, name, created_at) = locate(state, file)?;
    let blob = std::fs::read(&path)
        .map_err(|e| OpError::Malformed(RebuildCandidateError::Io(e).to_string()))?;
    let plaintext = Zeroizing::new(
        decrypt_with_passphrase(&SecretBox::new(Box::new(passphrase.to_string())), &blob)
            .map_err(|_| OpError::Malformed(RebuildCandidateError::DecryptFailed.to_string()))?,
    );
    drop(blob);

    let mut found = Findings::default();
    let mut complete = false;
    match validate_bundle(&plaintext) {
        Ok(bundle) => {
            complete = bundle.complete;
            found.read(&bundle);
        }
        Err(credmgr_store::error::StoreError::ArchiveRefused { reason }) => found.problem(reason),
        Err(_) => found.problem("the archive cannot be read".into()),
    }
    let restorable = found.problems.total == 0;
    Ok(json!({
        "file": name,
        "createdAt": created_at,
        "restorable": restorable,
        "problems": found.problems.listed("problems"),
        "warnings": found.warnings.listed("warnings"),
        "complete": complete,
        "projects": found.projects,
        "entries": found.entries,
        "needsVaultPassphrase": true,
    }))
}

/// How many backups there are and when the newest was made, for `maintenance.doctor`. Read from file names alone.
pub(super) fn backup_summary(state: &BrokerState) -> Value {
    let times: Vec<i64> = list_backup_files_in(&state.backup_dirs())
        .iter()
        .filter_map(|p| backup_time_of(p.file_name()?.to_str()?))
        .collect();
    json!({ "newestAt": times.iter().max(), "count": times.len() })
}

/// The archive to check, its bare name, and the time that name carries.
fn locate(
    state: &BrokerState,
    file: Option<&str>,
) -> Result<(std::path::PathBuf, String, i64), OpError> {
    // A link in the backup folder could lead anywhere, so it is not one of the broker's backups.
    let regular = |p: &std::path::PathBuf| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    let dirs = state.backup_dirs();
    let path = match file {
        Some(name) => {
            if backup_time_of(name).is_none() {
                return Err(OpError::Malformed(
                    "params.file is the bare name of a backup: credmgr-backup-<digits>.enc".into(),
                ));
            }
            dirs.iter()
                .map(|d| d.join(name))
                .find(regular)
                .ok_or_else(|| OpError::Malformed(format!("there is no backup named {name}")))?
        }
        None => list_backup_files_in(&dirs)
            .into_iter()
            .rev()
            .find(regular)
            .ok_or_else(|| OpError::Malformed(RebuildCandidateError::NoBackupFound.to_string()))?,
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let created_at = backup_time_of(&name).unwrap_or_default();
    Ok((path, name, created_at))
}

/// The archive's vault files by path.
type Files<'a> = HashMap<&'a str, &'a [u8]>;

#[derive(Default)]
struct Lines {
    shown: Vec<String>,
    total: usize,
}

impl Lines {
    fn add(&mut self, text: String) {
        self.total += 1;
        if self.shown.len() < LINES_CAP {
            self.shown.push(text);
        }
    }

    fn listed(mut self, what: &str) -> Vec<String> {
        let more = self.total - self.shown.len();
        if more > 0 {
            self.shown.push(format!("and {more} more {what}"));
        }
        self.shown
    }
}

#[derive(Default)]
struct Findings {
    /// What stops a restore or loses a credential or a note file.
    problems: Lines,
    /// What a restore gets past: a project's descriptions that will not be readable.
    warnings: Lines,
    projects: usize,
    entries: usize,
}

impl Findings {
    fn problem(&mut self, text: String) {
        self.problems.add(text);
    }

    /// Everything past the restore's own validation: what the first unlock of the restored vault would refuse, and
    /// every sealed file against the digest its manifest recorded. The signatures are not checked: they need the
    /// root key of the day the backup was made, and a rotation since then replaced it.
    fn read(&mut self, bundle: &BundleReport<'_>) {
        let files: Files<'_> = bundle
            .files
            .iter()
            .map(|f| (f.relative_path.as_str(), f.contents))
            .collect();
        let registry = files
            .get("registry.json")
            .and_then(|b| serde_json::from_slice::<RegistryDocument>(b).ok());
        let Some(registry) = registry else {
            self.problem("registry.json does not parse".into());
            return;
        };
        if bundle.ticket_is_for_another_registry() {
            self.problem("the restore ticket was made for another registry.json".into());
        }
        let mut ids: Vec<&String> = registry.nodes.keys().collect();
        ids.sort();
        for id in ids {
            let dir = format!("nodes/{id}");
            let rows = self.project(&files, id, &dir, registry.manifests.get(id));
            // The orphan's rows are the copies a seal made, and its key is `keys/cold/orphan.key`.
            if id == ORPHAN_ID {
                continue;
            }
            self.entries += rows;
            if id != GLOBAL_ID {
                self.projects += 1;
            }
            let key = format!("keys/nodes/{id}.key");
            if !files.contains_key(key.as_str()) {
                self.problem(format!(
                    "{key} is missing: that project could not be opened"
                ));
            }
        }
        let mut sealed: Vec<_> = registry.sealed.iter().collect();
        sealed.sort_by_key(|(id, _)| id.as_str());
        for (id, record) in sealed {
            self.project(
                &files,
                id,
                &format!("archive/{id}/node"),
                Some(&record.manifest),
            );
            self.digest(
                &files,
                &format!("archive/{id}/node.key"),
                &record.node_key_sha256,
            );
        }
    }

    /// One project's manifest and every file it names. Returns how many entries the manifest lists.
    fn project(
        &mut self,
        files: &Files<'_>,
        id: &str,
        dir: &str,
        binding: Option<&ManifestBinding>,
    ) -> usize {
        let path = format!("{dir}/manifest.json");
        let Some(bytes) = files.get(path.as_str()) else {
            self.problem(format!("{path} is missing"));
            return 0;
        };
        let Ok(manifest) = serde_json::from_slice::<ManifestDoc>(bytes) else {
            self.problem(format!("{path} does not parse"));
            return 0;
        };
        let body = &manifest.body;
        // One generation ahead of the registry is a write the backup caught halfway, and an unlock accepts it.
        let bound = binding.is_some_and(|b| {
            (b.generation == body.generation && b.manifest_hmac == manifest.hmac)
                || Some(b.generation) == body.generation.checked_sub(1)
        });
        if body.node_id != id || !bound {
            self.problem(format!("{path} is not the one registry.json names"));
        }
        for row in &body.entries {
            self.digest(files, &format!("{dir}/entries/{}.env", row.id), &row.sha256);
        }
        if let Some(sha) = &body.notes_sha256 {
            self.digest(files, &format!("{dir}/notes.env"), sha);
        }
        if let Some(sha) = &body.merge_sha256 {
            self.memory(files, dir, sha);
        }
        body.entries.len()
    }

    fn digest(&mut self, files: &Files<'_>, path: &str, recorded: &str) {
        match files.get(path) {
            None => self.problem(format!("{path} is missing")),
            Some(bytes) if sha256_hex(bytes) != recorded => {
                self.problem(format!("{path} is damaged"));
            }
            Some(_) => {}
        }
    }

    /// The project memory, `merge.env` or `merge.env.prev`, whichever has the recorded digest: the reader takes either
    /// (`state/memory_file.rs`). A restored vault opens without it, so its loss is a warning.
    fn memory(&mut self, files: &Files<'_>, dir: &str, recorded: &str) {
        let path = format!("{dir}/merge.env");
        let kept = format!("{path}.prev");
        let found: Vec<_> = [path.as_str(), kept.as_str()]
            .into_iter()
            .filter_map(|p| files.get(p))
            .collect();
        if found.iter().any(|bytes| sha256_hex(bytes) == recorded) {
            return;
        }
        let what = if found.is_empty() {
            "missing"
        } else {
            "damaged"
        };
        self.warnings.add(format!(
            "{path} is {what}: that project's descriptions, notes on entries and favourites would be lost; its credentials are not affected"
        ));
    }
}
