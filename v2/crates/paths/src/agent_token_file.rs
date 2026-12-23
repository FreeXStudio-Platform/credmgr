//! The agent token file (`30_TOKENS_AND_AGENT_SCOPE.md` A-6): `<state>/agents/<public id>.token`, the path
//! [`StatePaths::agent_token`] names and no other. `credmgr agent connect` and the app's Settings → Agents write it
//! (folder `0700`, a new temporary file created `0600`, then a rename); `credmgr agent token revoke` removes it;
//! `credmgr mcp --agent <public id>` reads it (`credmgr_mcp::token_file`, which opens it `O_NOFOLLOW`). A client
//! configuration file names only the public id, so it can be committed without leaking anything.
//!
//! Never inside the vault folder (a backup must not carry it), never inside a git working tree, never echoed: every
//! message names the public id, never the value. Shared here so the CLI and the desktop shell write it with one
//! implementation; this crate stays `std`-only (a new file is created with `O_CREAT|O_EXCL`, which never follows a
//! link, so no `O_NOFOLLOW` is needed to write).

use std::path::{Path, PathBuf};

use crate::state::StatePaths;

/// The prefix every agent token carries (`credmgr_brokerd::token::AGENT_BEARER_PREFIX`, restated).
const AGENT_TOKEN_PREFIX: &str = "cma_";

/// Whether `token` is shaped like an agent token: `cma_` and 64 hex digits. A login (`cmt_…`) never is.
pub fn is_agent_bearer(token: &str) -> bool {
    token.len() == AGENT_TOKEN_PREFIX.len() + 64
        && token.starts_with(AGENT_TOKEN_PREFIX)
        && token[AGENT_TOKEN_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
}

/// The token file of `public_id` in this account's state folder. Refuses an id that is not `a_` and 16 lower-case
/// hex digits, so no path is ever built from anything else.
pub fn path_for(public_id: &str) -> Result<PathBuf, String> {
    StatePaths::default_location()
        .agent_token(public_id)
        .map_err(|_| {
            format!(
                "'{public_id}' is not an agent token id (a_ followed by 16 lower-case hex digits); \
                 `credmgr agent token ls` lists them"
            )
        })
}

/// A-6: a token file is never inside a git working tree, written or read.
pub fn refuse_in_git(path: &Path, public_id: &str) -> Result<(), String> {
    if crate::is_inside_git_working_tree(path) {
        return Err(format!(
            "the token file for {public_id} would be inside a git working tree ({}); CredMgr never keeps an \
             agent token there. Set CREDMGR_STATE_DIR to a folder outside any repository",
            path.parent().unwrap_or(path).display()
        ));
    }
    Ok(())
}

/// A-6, checked **before** a token is issued: the state folder's token files would be neither inside a git working
/// tree nor inside the vault folder. `Ok` names the folder they go in.
pub fn check_location() -> Result<PathBuf, String> {
    let probe = path_for("a_0000000000000000")?;
    location_ok(&probe, &crate::default_vault_dir(), "a new agent token")?;
    Ok(probe.parent().map(Path::to_path_buf).unwrap_or_default())
}

fn location_ok(path: &Path, vault_dir: &Path, public_id: &str) -> Result<(), String> {
    refuse_in_git(path, public_id)?;
    if path.starts_with(vault_dir) {
        return Err(format!(
            "the token file for {public_id} would be inside the vault folder, which a backup carries; set \
             CREDMGR_STATE_DIR to a folder outside it"
        ));
    }
    Ok(())
}

/// A-6: write `bearer` as the token file of `public_id` at its state-folder path.
pub fn write(public_id: &str, bearer: &str) -> Result<PathBuf, String> {
    let path = path_for(public_id)?;
    write_at(&path, &crate::default_vault_dir(), public_id, bearer)?;
    Ok(path)
}

/// [`write`] at a given path, refusing one inside `vault_dir` (the testable half).
pub fn write_at(
    path: &Path,
    vault_dir: &Path,
    public_id: &str,
    bearer: &str,
) -> Result<(), String> {
    if !is_agent_bearer(bearer) {
        return Err(format!(
            "the broker's answer for {public_id} did not carry an agent token; nothing was written"
        ));
    }
    location_ok(path, vault_dir, public_id)?;
    let dir = path.parent().ok_or("the token file has no folder")?;
    write_private(dir, path, bearer.as_bytes())
        .map_err(|e| format!("cannot write the token file for {public_id}: {e}"))
}

#[cfg(unix)]
fn write_private(dir: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // The folder holds bearer secrets: owner only, whatever it was created with before, and never a link.
    if !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(std::io::Error::other("the agents folder is not a folder"));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("token"),
        std::process::id(),
        salt()
    ));
    let written = (|| {
        // `create_new` is `O_CREAT|O_EXCL`: a planted file or link at the temporary name is refused, never
        // followed.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(windows)]
fn write_private(_dir: &Path, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "owner-only file permissions are not implemented on Windows before CredMgr 2.1 (register row X12)",
    ))
}

#[cfg(not(any(unix, windows)))]
fn write_private(_dir: &Path, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "writing an agent token file is not implemented for this platform",
    ))
}

/// A temporary-name salt another process cannot predict (std's randomly keyed hasher over the clock). Not key
/// material.
#[cfg(unix)]
fn salt() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    format!("{:016x}", h.finish())
}

/// A rotated token replaces the one in this machine's token file, when there is one: the public id stays the same, so
/// a connected client keeps working after its next start. `Ok(false)` when this machine has no file for `public_id`
/// (nothing is created: the token was never kept here).
pub fn refresh(public_id: &str, bearer: &str) -> Result<bool, String> {
    refresh_at(
        &path_for(public_id)?,
        &crate::default_vault_dir(),
        public_id,
        bearer,
    )
}

/// [`refresh`] at a given path (the testable half).
pub fn refresh_at(
    path: &Path,
    vault_dir: &Path,
    public_id: &str,
    bearer: &str,
) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => write_at(path, vault_dir, public_id, bearer).map(|()| true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot read the token file for {public_id}: {e}")),
    }
}

/// A-9: remove the token file of `public_id` when this machine has one. `Ok(true)` when a file was removed.
pub fn remove(public_id: &str) -> Result<bool, String> {
    remove_at(&path_for(public_id)?, public_id)
}

/// [`remove`] at a given path (the testable half).
pub fn remove_at(path: &Path, public_id: &str) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot remove the token file for {public_id}: {e}")),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const ID: &str = "a_0f1e2d3c4b5a6978";

    fn token() -> String {
        format!("cma_{}", "3c".repeat(32))
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "credmgr-paths-token-{name}-{}-{}",
            std::process::id(),
            salt()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_rotated_token_replaces_an_existing_file_and_never_creates_one() {
        let dir = scratch("refresh");
        let vault = dir.join("vault");
        let path = dir.join("agents").join(format!("{ID}.token"));
        assert_eq!(refresh_at(&path, &vault, ID, &token()), Ok(false));
        assert!(!path.exists(), "no file is created for a token never kept");
        write_at(&path, &vault, ID, &token()).unwrap();
        let new = format!("cma_{}", "7d".repeat(32));
        assert_eq!(refresh_at(&path, &vault, ID, &new), Ok(true));
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), new);
        assert!(refresh_at(&path, &vault, ID, "not a token").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), new);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_token_file_is_written_owner_only_and_only_an_agent_token_is_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("write");
        let vault = dir.join("vault");
        let path = dir.join("state").join("agents").join(format!("{ID}.token"));
        write_at(&path, &vault, ID, &token()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), token());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        // Rewritten in place by a rename (a rotate writes over it).
        write_at(&path, &vault, ID, &format!("cma_{}", "4d".repeat(32))).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .starts_with("cma_4d"));
        // A login or anything else is never written; the message never echoes it.
        let other = path.with_file_name("a_1111111111111111.token");
        let login = format!("cmt_{}", "1".repeat(32));
        let err = write_at(&other, &vault, "a_1111111111111111", &login).unwrap_err();
        assert!(!err.contains(&login), "{err}");
        assert!(!other.exists());
        // Inside the vault folder: refused.
        let inside = vault.join("agents").join(format!("{ID}.token"));
        assert!(write_at(&inside, &vault, ID, &token())
            .unwrap_err()
            .contains("vault folder"));
        assert!(!inside.exists());
        assert_eq!(remove_at(&path, ID), Ok(true));
        assert_eq!(remove_at(&path, ID), Ok(false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_token_file_inside_a_git_working_tree_is_never_written() {
        let dir = scratch("git");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let path = dir.join("agents").join(format!("{ID}.token"));
        let err = write_at(&path, &dir.join("vault"), ID, &token()).unwrap_err();
        assert!(err.contains("git working tree"), "{err}");
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_path_is_built_from_anything_but_a_public_id() {
        for bad in [
            "../x",
            "a_0f1e",
            "cma_00",
            "a_0F1E2D3C4B5A6978",
            "a_0f1e2d3c4b5a6978/x",
        ] {
            assert!(path_for(bad).is_err(), "{bad}");
        }
        assert!(is_agent_bearer(&token()));
        assert!(!is_agent_bearer(&format!("cmt_{}", "3c".repeat(32))));
    }
}
