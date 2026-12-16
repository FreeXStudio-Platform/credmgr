//! The owner login bound to the process that asked for it (`30_TOKENS_AND_AGENT_SCOPE.md` §4.3, B-1…B-9; X08).
//!
//! A login carries a [`Binding`] to one process (its [`ProcRef`]: pid and start time). The broker honours it only
//! from that process (`self`), or from its descendants (`wrapper`, `terminal`) when every process on the way is a
//! shell, a trusted `credmgr`, the wrapper's own child, or a program the owner approved with a presence proof. This
//! module holds the decisions; the reads are `credmgr_ipc::ProcessTable`'s, and the server and the scope resolver
//! call [`compute`] at mint and [`check`] at use.
//!
//! B-9's mode (`vault.loginBinding`) is format-3 content: [`crate::format3_seams::login_binding_mode`] answers the
//! design's default until register item X17 stores the setting.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use credmgr_ipc::{PeerIdentity, ProcRef, ProcessTable, SystemProcessTable};

use crate::format3_seams::LoginBindingMode;

/// B-1: a `terminal` login's absolute life. Not renewable: `credmgr unlock --export` again.
pub const TERMINAL_LIFE_SECONDS: i64 = 8 * 3600;
/// B-4: the longest parent walk from the requester to the anchor.
pub const MAX_WALK_STEPS: usize = 64;
/// B-6: approvals a login holds at once.
pub const MAX_APPROVALS: usize = 16;

/// B-1's three forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindKind {
    /// Honoured only from the minting process itself (the default; the desktop app).
    SelfProcess,
    /// `credmgr session`: honoured from the minting process's descendants; its direct child is pre-approved.
    Wrapper,
    /// `credmgr unlock --export`: anchored to the terminal's session leader, which must be a shell; 8 hours.
    Terminal,
}

impl BindKind {
    /// `params.bind`: absent means `self` (M-4: an older client sends nothing and gets the strictest form).
    pub fn from_param(value: Option<&serde_json::Value>) -> Result<BindKind, String> {
        match value {
            None | Some(serde_json::Value::Null) => Ok(BindKind::SelfProcess),
            Some(serde_json::Value::String(s)) => match s.as_str() {
                "self" => Ok(BindKind::SelfProcess),
                "wrapper" => Ok(BindKind::Wrapper),
                "terminal" => Ok(BindKind::Terminal),
                _ => Err("params.bind must be \"self\", \"wrapper\" or \"terminal\"".to_string()),
            },
            Some(_) => Err("params.bind must be a string".to_string()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BindKind::SelfProcess => "self",
            BindKind::Wrapper => "wrapper",
            BindKind::Terminal => "terminal",
        }
    }
}

/// B-2: kept with the login in memory, never written to disk, never returned beyond its kind, and named in audit
/// records only by kind and anchor pid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub kind: BindKind,
    pub anchor: ProcRef,
    /// The anchor's executable at mint: B-3 compares it, which closes `exec` in the anchor.
    pub anchor_exe: PathBuf,
    pub minted_at: i64,
}

/// What the binding rules read: the process table, the shells `/etc/shells` lists, and where a trusted `credmgr`
/// lives. Built once per broker ([`BindingEnv::system`]); a test supplies its own table.
pub struct BindingEnv {
    pub table: Arc<dyn ProcessTable>,
    /// B-5: full paths from `/etc/shells` (and what each resolves to). A basename never counts.
    pub shells: HashSet<PathBuf>,
    /// B-5: the `credmgr` beside the broker (or in the app bundle's `Contents/MacOS`).
    pub trusted_cli: HashSet<PathBuf>,
    /// Where `~` points in the B-6 sentence; `None` shows full paths.
    pub home: Option<PathBuf>,
}

impl std::fmt::Debug for BindingEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingEnv")
            .field("shells", &self.shells.len())
            .field("trusted_cli", &self.trusted_cli)
            .finish()
    }
}

impl BindingEnv {
    /// The operating system's table, `/etc/shells` read now, and the trusted `credmgr` beside this executable.
    pub fn system() -> BindingEnv {
        let shells = std::fs::read_to_string("/etc/shells")
            .map(|text| shells_from(&text))
            .unwrap_or_default();
        BindingEnv {
            table: Arc::new(SystemProcessTable),
            shells,
            trusted_cli: trusted_cli_paths(),
            home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }

    fn is_shell(&self, p: ProcRef) -> bool {
        self.table
            .exe_path(p)
            .is_some_and(|path| self.shells.contains(&path))
    }

    fn is_trusted_cli(&self, p: ProcRef) -> bool {
        self.table
            .exe_path(p)
            .is_some_and(|path| self.trusted_cli.contains(&path))
    }

    /// B-5's barrier: a trusted `credmgr` whose argv\[1\] is `run`, or cannot be read (fail closed).
    fn is_run_barrier(&self, p: ProcRef) -> bool {
        self.is_trusted_cli(p) && !matches!(self.table.arg1(p), Some(a) if a != "run")
    }

    fn shown_path(&self, path: &Path) -> String {
        match self.home.as_deref().and_then(|h| path.strip_prefix(h).ok()) {
            Some(rest) => format!("~/{}", rest.display()),
            None => path.display().to_string(),
        }
    }
}

/// `/etc/shells`: one full path per line, `#` comments. Each listed path counts, and so does the file it resolves
/// to (`/bin/sh` is often a link, and the process table reports the target).
pub fn shells_from(text: &str) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.starts_with('/') {
            continue;
        }
        let path = PathBuf::from(line);
        if let Ok(real) = std::fs::canonicalize(&path) {
            out.insert(real);
        }
        out.insert(path);
    }
    out
}

fn trusted_cli_paths() -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    let mut add = |p: PathBuf| {
        if let Ok(real) = std::fs::canonicalize(&p) {
            out.insert(real);
        }
        out.insert(p);
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            add(dir.join("credmgr"));
        }
        // The app bundle: `…/CredMgr.app/Contents/MacOS/credmgr`, wherever inside `Contents` the broker sits.
        if let Some(contents) = exe.ancestors().find(|a| a.ends_with("Contents")) {
            add(contents.join("MacOS").join("credmgr"));
        }
    }
    // A debug build also trusts the CLI a developer names (B-5); a release build never reads this.
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("CREDMGR_CLI_PATH") {
        add(PathBuf::from(p));
    }
    out
}

/// B-1: why a binding could not be computed. The request is refused with `malformed_request` before any key work.
pub const NO_TERMINAL: &str =
    "this process has no terminal session to bind to; use `credmgr session`";

/// B-1: the binding a mint gets, computed **before** any key work. `Err` is the `malformed_request` message.
pub fn compute(
    env: &BindingEnv,
    kind: BindKind,
    peer: &PeerIdentity,
    mode: LoginBindingMode,
    now: i64,
) -> Result<Binding, String> {
    let cannot = || {
        format!(
            "the login cannot be bound to the process that asked for it (its start time or executable cannot be \
             read), so none was minted; bind: \"{}\"",
            kind.as_str()
        )
    };
    let peer_ref = peer.proc_ref().ok_or_else(cannot)?;
    let anchor = match kind {
        BindKind::SelfProcess | BindKind::Wrapper => peer_ref,
        BindKind::Terminal => {
            if mode == LoginBindingMode::Strict {
                return Err(
                    "this vault's login binding is strict: a terminal login (`credmgr unlock --export`) is not \
                     minted; use `credmgr session`"
                        .to_string(),
                );
            }
            let leader = env
                .table
                .session_leader(peer_ref)
                .ok_or_else(|| NO_TERMINAL.to_string())?;
            let same_owner = env.table.owner_of(leader).as_ref() == Some(peer.owner());
            if leader.pid <= 1 || leader == peer_ref || !same_owner || !env.is_shell(leader) {
                return Err(NO_TERMINAL.to_string());
            }
            leader
        }
    };
    let anchor_exe = env.table.exe_path(anchor).ok_or_else(cannot)?;
    // A wrapper's descendants are walked at use; a table that cannot answer about the anchor's parent link now
    // would refuse every one of them, so it refuses the mint instead.
    if kind != BindKind::SelfProcess && env.table.start_of(anchor.pid) != Some(anchor.start) {
        return Err(cannot());
    }
    Ok(Binding {
        kind,
        anchor,
        anchor_exe,
        minted_at: now,
    })
}

/// A program on the path that needs the owner's presence (B-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub proc: ProcRef,
    /// The executable's name (its own choice, AR-9: a hint).
    pub name: String,
    /// Its full path, home shown as `~`.
    pub path: String,
    /// The processes above it up to the anchor, nearest first, by name.
    pub chain: Vec<String>,
}

impl Program {
    /// B-6's Touch ID sentence.
    pub fn sentence(&self) -> String {
        let chain = if self.chain.is_empty() {
            String::new()
        } else {
            format!(" \u{2190} {}", self.chain.join(" \u{2190} "))
        };
        format!(
            "Allow {} (pid {}, {}){chain} to use your CredMgr login until it exits?",
            self.name, self.proc.pid, self.path
        )
    }

    /// B-6: what to do without a presence key.
    pub fn remedy(&self) -> String {
        format!("start {} with `credmgr session -- <command>`", self.name)
    }
}

/// B-4's who-asked text: [`credmgr_ipc::describe`] of `peer` without its folder (the record must not name it).
pub fn who_asked(env: &BindingEnv, peer: &PeerIdentity) -> String {
    let full = credmgr_ipc::describe(env.table.as_ref(), peer);
    match peer.cwd() {
        Some(cwd) => {
            let shown: String = cwd.chars().filter(|c| !c.is_control()).collect();
            full.strip_suffix(&format!(", in {shown}"))
                .map_or_else(|| full.clone(), str::to_string)
        }
        None => full,
    }
}

/// What [`check`] decided for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Honour the login.
    Honoured,
    /// B-3 (or a `terminal` login past its 8 hours): revoke it now and answer `session_expired`.
    Revoke,
    /// B-4: not on the path (or a `credmgr run` barrier). Not honoured, not revoked.
    Outside,
    /// B-6: the topmost process on the path that is not allowed and not approved.
    NeedsPresence(Program),
}

/// B-3: the anchor is alive and runs what it ran at mint; a `terminal` login is within its 8 hours.
pub fn anchor_holds(env: &BindingEnv, binding: &Binding, now: i64) -> bool {
    if binding.kind == BindKind::Terminal
        && now.saturating_sub(binding.minted_at) >= TERMINAL_LIFE_SECONDS
    {
        return false;
    }
    env.table.start_of(binding.anchor.pid) == Some(binding.anchor.start)
        && env.table.exe_path(binding.anchor).as_deref() == Some(binding.anchor_exe.as_path())
}

/// B-3…B-6 for a login presented by `peer`. `approved` are this login's B-6 approvals.
pub fn check(
    env: &BindingEnv,
    binding: &Binding,
    peer: &PeerIdentity,
    approved: &[ProcRef],
    now: i64,
) -> Verdict {
    if !anchor_holds(env, binding, now) {
        return Verdict::Revoke;
    }
    let Some(peer_ref) = peer.proc_ref() else {
        return Verdict::Outside;
    };
    if peer_ref == binding.anchor {
        // Zero steps: the anchor itself (`credmgr session`'s own requests, the session-leader shell).
        return Verdict::Honoured;
    }
    if binding.kind == BindKind::SelfProcess {
        return Verdict::Outside;
    }
    // B-4: walk up from the peer. `path` is the peer and every process strictly between it and the anchor.
    let mut path = vec![peer_ref];
    let mut current = peer_ref;
    loop {
        if path.len() > MAX_WALK_STEPS {
            return Verdict::Outside;
        }
        if env.table.owner_of(current).as_ref() != Some(peer.owner()) {
            return Verdict::Outside;
        }
        let Some(parent) = env.table.parent_of(current) else {
            return Verdict::Outside;
        };
        if parent == binding.anchor {
            break;
        }
        if parent.pid <= 1 || env.table.start_of(parent.pid) != Some(parent.start) {
            return Verdict::Outside;
        }
        path.push(parent);
        current = parent;
    }
    // B-5's barrier: a `credmgr run` strictly between the peer and the anchor.
    if path[1..].iter().any(|&p| env.is_run_barrier(p)) {
        return Verdict::Outside;
    }
    // B-5 from the top down: an approved process approves what it starts.
    let top = path.len() - 1;
    for (i, &p) in path.iter().enumerate().rev() {
        if approved.contains(&p) {
            return Verdict::Honoured;
        }
        let pre_approved = binding.kind == BindKind::Wrapper && i == top;
        if pre_approved || env.is_shell(p) || env.is_trusted_cli(p) {
            continue;
        }
        return Verdict::NeedsPresence(describe_program(env, p, &path[i + 1..], binding));
    }
    Verdict::Honoured
}

fn describe_program(env: &BindingEnv, p: ProcRef, above: &[ProcRef], binding: &Binding) -> Program {
    let name_of = |q: ProcRef| {
        env.table
            .exe_name(q)
            .or_else(|| env.table.display_name(q))
            .unwrap_or_else(|| "a program".to_string())
    };
    let mut chain: Vec<String> = above.iter().map(|&q| name_of(q)).collect();
    chain.push(name_of(binding.anchor));
    Program {
        proc: p,
        name: name_of(p),
        path: env
            .table
            .exe_path(p)
            .map_or_else(|| "path unknown".to_string(), |path| env.shown_path(&path)),
        chain,
    }
}

thread_local! {
    /// The binding the server computed for the mint op it is dispatching on this thread (B-1), taken by
    /// `ops::mint_session_token`. Cleared when the request ends, whatever happened.
    static MINT: std::cell::RefCell<Option<Binding>> = const { std::cell::RefCell::new(None) };
    /// B-6: the program a `presence.challenge` on this thread is asked for, so its sentence names it.
    static PENDING_PROGRAM: std::cell::RefCell<Option<Program>> = const { std::cell::RefCell::new(None) };
}

/// Clears this thread's request-scoped binding state when the request ends (a panic in an op included).
pub(crate) struct RequestGuard;

impl Drop for RequestGuard {
    fn drop(&mut self) {
        MINT.with(|m| m.borrow_mut().take());
        PENDING_PROGRAM.with(|p| p.borrow_mut().take());
    }
}

/// Set the binding the next mint on this thread gets, and the B-6 program a challenge on it names, for the life of
/// the returned guard.
pub(crate) fn begin_request(mint: Option<Binding>, program: Option<Program>) -> RequestGuard {
    MINT.with(|m| *m.borrow_mut() = mint);
    PENDING_PROGRAM.with(|p| *p.borrow_mut() = program);
    RequestGuard
}

/// The binding the server computed for this request's mint (`None` outside the server: a test that dispatches
/// directly mints an unbound login).
pub(crate) fn take_mint() -> Option<Binding> {
    MINT.with(|m| m.borrow_mut().take())
}

/// B-6: the program this request's `presence.challenge` is for, if it is one.
pub(crate) fn pending_program() -> Option<Program> {
    PENDING_PROGRAM.with(|p| p.borrow().clone())
}

/// B-6: the parameter the server adds, on both the challenge and the retry, so a proof approves exactly the
/// program it was asked for (the client cannot set it: the server removes any value it sends).
pub const PROGRAM_PARAM: &str = "_program";

/// `params` with [`PROGRAM_PARAM`] naming `program` (its pid and start), replacing anything the client sent.
pub fn tag_program(params: &serde_json::Value, program: &Program) -> serde_json::Value {
    let mut tagged = match params {
        serde_json::Value::Object(_) => params.clone(),
        _ => serde_json::json!({}),
    };
    if let Some(map) = tagged.as_object_mut() {
        map.insert(
            PROGRAM_PARAM.to_string(),
            serde_json::json!({ "pid": program.proc.pid, "path": program.path }),
        );
    }
    tagged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_param_defaults_to_self_and_refuses_anything_else() {
        assert_eq!(BindKind::from_param(None), Ok(BindKind::SelfProcess));
        assert_eq!(
            BindKind::from_param(Some(&serde_json::json!("terminal"))),
            Ok(BindKind::Terminal)
        );
        assert!(BindKind::from_param(Some(&serde_json::json!("bogus"))).is_err());
        assert!(BindKind::from_param(Some(&serde_json::json!(1))).is_err());
    }

    #[test]
    fn a_shell_is_a_full_path_from_etc_shells() {
        let shells = shells_from("# comment\n/bin/zsh\n\nzsh\n");
        assert!(shells.contains(Path::new("/bin/zsh")));
        assert!(!shells.contains(Path::new("zsh")));
    }
}
