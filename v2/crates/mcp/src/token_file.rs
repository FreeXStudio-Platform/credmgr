//! Reading an agent token file (`30_TOKENS_AND_AGENT_SCOPE.md` A-7): `credmgr mcp --agent <public id>` reads
//! `<state>/agents/<public id>.token` (`O_NOFOLLOW`) and presents what it holds. Writing and removing it is
//! `credmgr_paths::agent_token_file`, shared with the desktop shell, and re-exported here for the CLI.
//!
//! A missing, unreadable, malformed or login file is refused with a message that names the public id and
//! `credmgr agent connect`, never the value; there is no fall-back to the folder scope.

use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use credmgr_paths::agent_token_file::refuse_in_git;
pub use credmgr_paths::agent_token_file::{check_location, path_for, refresh, remove, write};

fn missing(public_id: &str, why: &str) -> String {
    format!(
        "no token {public_id} on this machine ({why}); connect the project here with \
         `credmgr agent connect <client> --project <node>`"
    )
}

/// A-7: the token `public_id` names, read from its file. A missing, unreadable, malformed or login (`cmt_`) file is
/// refused with a message that names the public id and `credmgr agent connect`, never the value.
pub fn read(public_id: &str) -> Result<Zeroizing<String>, String> {
    let path = path_for(public_id)?;
    read_at(&path, public_id)
}

/// [`read`] at a given path (the testable half).
pub fn read_at(path: &Path, public_id: &str) -> Result<Zeroizing<String>, String> {
    refuse_in_git(path, public_id)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(missing(public_id, "its token file does not exist"))
        }
        Err(_) => return Err(missing(public_id, "its token file cannot be read")),
    };
    match file.metadata() {
        Ok(m) if m.is_file() => {}
        _ => return Err(missing(public_id, "its token file is not a regular file")),
    }
    let mut raw = Zeroizing::new(String::new());
    // A token is 68 bytes; anything much longer is not one, and is not read whole.
    if file.by_ref().take(1024).read_to_string(&mut raw).is_err() {
        return Err(missing(public_id, "its token file cannot be read"));
    }
    match crate::transport::agent_token_from(Some(raw.to_string())) {
        Ok(Some(token)) => Ok(Zeroizing::new(token)),
        _ => Err(missing(
            public_id,
            "its token file does not hold an agent token (cma_ followed by 64 hex digits)",
        )),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const ID: &str = "a_0f1e2d3c4b5a6978";

    fn token() -> String {
        format!("cma_{}", "3c".repeat(32))
    }

    #[test]
    fn mcp_agent_flag_reads_only_its_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agents").join(format!("{ID}.token"));
        credmgr_paths::agent_token_file::write_at(&path, &dir.path().join("vault"), ID, &token())
            .unwrap();
        assert_eq!(read_at(&path, ID).unwrap().as_str(), token());
        // A trailing newline (a hand-written file) is tolerated; the value presented is the token alone.
        std::fs::write(&path, format!("{}\n", token())).unwrap();
        assert_eq!(read_at(&path, ID).unwrap().as_str(), token());
        // A link is never followed.
        std::fs::remove_file(&path).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, token()).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = read_at(&path, ID).unwrap_err();
        assert!(err.contains(ID) && !err.contains(&token()), "{err}");
    }

    #[test]
    fn mcp_refuses_a_missing_file_a_login_or_a_malformed_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{ID}.token"));
        let err = read_at(&path, ID).unwrap_err();
        assert!(
            err.contains("does not exist") && err.contains("credmgr agent connect"),
            "{err}"
        );
        for bad in [
            format!("cmt_{}", "1".repeat(32)),
            "cma_short".into(),
            String::new(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            let err = read_at(&path, ID).unwrap_err();
            assert!(
                err.contains(ID) && err.contains("credmgr agent connect"),
                "{err}"
            );
            assert!(bad.is_empty() || !err.contains(&bad), "{err}");
        }
    }

    #[test]
    fn a_token_file_inside_a_git_working_tree_is_never_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        let path = dir.path().join(format!("{ID}.token"));
        std::fs::write(&path, token()).unwrap();
        let err = read_at(&path, ID).unwrap_err();
        assert!(err.contains("git working tree"), "{err}");
        assert!(!err.contains(&token()));
    }
}
