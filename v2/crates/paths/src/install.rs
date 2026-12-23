//! Part A of the check-up (`docs/25_VAULT_HYGIENE.md`, ADR-194 item 2): what is wrong with this installation. Used by the CLI and by the
//! desktop shell, never by the broker. Standard library only, and no program found on `PATH` is ever executed.
//!
//! Three steps, so that the rules can be tested without a machine that has the faults:
//! 1. [`read`] collects [`Facts`]: files, folders, the login agent, free space. It writes nothing. What only the client
//!    knows (its own build, and how the broker answered `vault.status`) is handed in as [`Broker`].
//! 2. [`judge`] turns facts into a [`Report`]. No I/O.
//! 3. [`fix_permissions`] and [`remove_leftovers`] are the two repairs that belong to this module. They run only when
//!    the person asks, look again before each change, and never act through a link.
//!
//! A check that could not look is in [`Report::skipped`] with the reason, never among the passed ones. All of this is
//! advice about this machine: no access decision depends on it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::{Flavour, RUN_DIR_NAME};

/// The launchd label of the login agent, the one `login_agent.rs` of the desktop shell writes.
pub const LOGIN_AGENT_LABEL: &str = "com.credmgr.brokerd";

const COMMAND_NAME: &str = "credmgr";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MIB: u64 = 1024 * 1024;
/// Less free space than this is a warning ...
const DISK_WARN_BYTES: u64 = 1024 * MIB;
/// ... and less than this is an error: the next write may fail.
const DISK_ERROR_BYTES: u64 = 200 * MIB;
/// The service is slow when the median round trip takes longer.
const SLOW: Duration = Duration::from_millis(500);
/// How many round trips the client measures.
pub const ROUND_TRIPS: usize = 3;

/// Stages the broker settles itself at the next unlock: never leftovers, and never walked into.
const BROKER_STAGES: &[&str] = &["rotation-pending", "rekey-pending", "move-pending"];

// ---- what is looked at -------------------------------------------------------------------------------------------

/// Where this installation lives.
#[derive(Debug, Clone)]
pub struct Places {
    pub vault: PathBuf,
    pub state: PathBuf,
    pub home: PathBuf,
    /// The value of `PATH`.
    pub path: OsString,
    pub edition: Flavour,
}

impl Places {
    /// The places this program itself uses.
    pub fn of_this_program() -> Places {
        Places {
            vault: crate::default_vault_dir(),
            state: crate::default_state_dir(),
            home: crate::real_home(&crate::home_dir()),
            path: std::env::var_os("PATH").unwrap_or_default(),
            edition: crate::FLAVOUR,
        }
    }
}

/// A program's version and the commit it was built from (`None` in a development build).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub version: String,
    pub commit: Option<String>,
}

/// How the background service answered the client.
#[derive(Debug, Clone)]
pub enum Broker {
    /// Nothing answered on the socket.
    Silent,
    Answered {
        /// `vault.status.broker`; `None` when the field is absent, which means older than `2.11.0`.
        build: Option<Build>,
        /// How long [`ROUND_TRIPS`] calls of `vault.status` took.
        round_trips: Vec<Duration>,
    },
}

/// Asks the service [`ROUND_TRIPS`] times and times each. `call` answers `None` when nothing came back, else the build
/// the reply names. Only a first call without an answer means [`Broker::Silent`]: a service that has answered once is
/// running, and fewer timings only leave its speed unjudged.
pub fn ask_the_service(mut call: impl FnMut() -> Option<Option<Build>>) -> Broker {
    let mut round_trips = Vec::with_capacity(ROUND_TRIPS);
    let mut build = None;
    for _ in 0..ROUND_TRIPS {
        let started = Instant::now();
        let Some(answered) = call() else {
            break;
        };
        round_trips.push(started.elapsed());
        build = answered;
    }
    if round_trips.is_empty() {
        Broker::Silent
    } else {
        Broker::Answered { build, round_trips }
    }
}

/// The client's own build. One without a commit stamp cannot say whether the service is from the same commit, so it
/// takes the service's: a difference nobody can know must not be reported as one.
pub fn own_build(version: &str, commit: Option<&str>, broker: &Broker) -> Build {
    let commit = match (commit, broker) {
        (Some(c), _) if !c.is_empty() => Some(c.to_string()),
        (_, Broker::Answered { build: Some(b), .. }) => b.commit.clone(),
        _ => None,
    };
    Build {
        version: version.to_string(),
        commit,
    }
}

/// Why a check did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The App Store edition may not look there.
    Sandbox,
    /// This system has no such thing.
    Platform,
    /// The service did not answer.
    NoAnswer,
    /// It is there and could not be read.
    Unreadable,
}

impl Skip {
    /// The word a report carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Skip::Sandbox => "sandbox",
            Skip::Platform => "platform",
            Skip::NoAnswer => "no_answer",
            Skip::Unreadable => "unreadable",
        }
    }
}

/// What kind of file a `credmgr` command is, by its first line alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    Program,
    /// A `node` script: the first CredMgr.
    V1,
    /// Any other script.
    UnknownScript,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub path: PathBuf,
    pub kind: CommandKind,
    /// Found through `PATH`, and not only in a usual folder that `PATH` does not name.
    pub on_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginAgent {
    /// The program it starts; `None` when its file could not be understood.
    pub program: Option<PathBuf>,
    pub program_exists: bool,
}

/// A folder or file others may get at, or that is not this user's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loose {
    pub path: PathBuf,
    pub mode: u32,
    pub foreign_owner: bool,
    /// Reached through a link: said, and left to the person.
    pub through_link: bool,
}

impl Loose {
    fn repairable(&self) -> bool {
        !self.foreign_owner && !self.through_link
    }
}

/// Everything [`judge`] decides from.
#[derive(Debug, Clone)]
pub struct Facts {
    pub own: Build,
    pub broker: Broker,
    /// In the order a shell looks, one row for each file after resolving links.
    pub commands: Result<Vec<Command>, Skip>,
    /// `Ok(None)`: no login agent is installed.
    pub agent: Result<Option<LoginAgent>, Skip>,
    pub loose: Result<Vec<Loose>, Skip>,
    pub leftovers: Result<Vec<PathBuf>, Skip>,
    pub free_bytes: Result<u64, Skip>,
}

// ---- what is said ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warn,
    Info,
}

impl Severity {
    /// The word a report carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warn => "warn",
            Severity::Info => "info",
        }
    }
}

/// What the client can offer for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repair {
    /// [`fix_permissions`].
    Permissions,
    /// [`remove_leftovers`] with exactly the finding's paths.
    Leftovers,
    /// The client's own: restart the login agent.
    RestartService,
    /// The client's own: write the login agent again from the running app.
    ReinstallService,
}

impl Repair {
    /// The word a report carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Repair::Permissions => "permissions",
            Repair::Leftovers => "leftovers",
            Repair::RestartService => "restart_service",
            Repair::ReinstallService => "reinstall_service",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub path: PathBuf,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub text: String,
    pub items: Vec<Item>,
    pub repair: Option<Repair>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub skipped: Vec<(&'static str, Skip)>,
}

impl Report {
    /// The one JSON form both clients answer with:
    /// `{"findings":[{"id","severity","text","items":[{"path","note"}],"repair":text|null}],"skipped":[{"id","reason"}]}`.
    /// Written here, by hand, so that the two cannot drift apart and this crate still needs nothing but `std`.
    pub fn to_json(&self) -> String {
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                let items: Vec<String> = f
                    .items
                    .iter()
                    .map(|i| {
                        format!(
                            "{{\"path\":{},\"note\":{}}}",
                            json_text(&i.path.to_string_lossy()),
                            json_text(&i.note)
                        )
                    })
                    .collect();
                format!(
                    "{{\"id\":\"{}\",\"severity\":\"{}\",\"text\":{},\"items\":[{}],\"repair\":{}}}",
                    f.id,
                    f.severity.as_str(),
                    json_text(&f.text),
                    items.join(","),
                    f.repair
                        .map_or("null".to_string(), |r| format!("\"{}\"", r.as_str()))
                )
            })
            .collect();
        let skipped: Vec<String> = self
            .skipped
            .iter()
            .map(|(id, why)| format!("{{\"id\":\"{id}\",\"reason\":\"{}\"}}", why.as_str()))
            .collect();
        format!(
            "{{\"findings\":[{}],\"skipped\":[{}]}}",
            findings.join(","),
            skipped.join(",")
        )
    }
}

fn json_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---- the rules ---------------------------------------------------------------------------------------------------

/// Doc 25 §2, on facts alone. Findings come worst first.
pub fn judge(facts: &Facts) -> Report {
    let mut report = Report::default();
    two_commands(facts, &mut report);
    service(facts, &mut report);
    permissions(facts, &mut report);
    leftovers(facts, &mut report);
    disk(facts, &mut report);
    report.findings.sort_by_key(|f| f.severity);
    report
}

fn two_commands(facts: &Facts, report: &mut Report) {
    let commands = match &facts.commands {
        Ok(c) => c,
        Err(why) => return report.skipped.push(("two_commands", *why)),
    };
    if commands.len() < 2 {
        return;
    }
    let first = &commands[0];
    let which = if first.on_path {
        format!("{} runs first", first.path.display())
    } else {
        "which one runs depends on the PATH of your terminal".to_string()
    };
    report.findings.push(Finding {
        id: "two_commands",
        severity: Severity::Warn,
        text: format!(
            "{} different credmgr commands are installed; {which}",
            commands.len()
        ),
        items: commands
            .iter()
            .map(|c| Item {
                path: c.path.clone(),
                note: match c.kind {
                    CommandKind::Program => "program",
                    CommandKind::V1 => "V1",
                    CommandKind::UnknownScript => "unknown",
                }
                .to_string(),
            })
            .collect(),
        repair: None,
    });
}

fn service(facts: &Facts, report: &mut Report) {
    let answered = match &facts.broker {
        Broker::Answered { build, round_trips } => Some((build, round_trips)),
        Broker::Silent => None,
    };
    match &facts.agent {
        Err(why) => {
            report.skipped.push(("service_stopped", *why));
            report.skipped.push(("service_missing_program", *why));
        }
        Ok(None) => {}
        Ok(Some(agent)) => match &agent.program {
            // Restarting cannot start a program that is not there, so this is said instead of `service_stopped`.
            Some(program) if !agent.program_exists => report.findings.push(Finding {
                id: "service_missing_program",
                severity: Severity::Error,
                text: "the background service is set to start a program that is not there"
                    .to_string(),
                items: vec![Item {
                    path: program.clone(),
                    note: "missing".to_string(),
                }],
                repair: Some(Repair::ReinstallService),
            }),
            program => {
                if program.is_none() {
                    report
                        .skipped
                        .push(("service_missing_program", Skip::Unreadable));
                }
                if answered.is_none() {
                    report.findings.push(Finding {
                        id: "service_stopped",
                        severity: Severity::Error,
                        text: "the background service is installed and does not answer".to_string(),
                        items: Vec::new(),
                        repair: Some(Repair::RestartService),
                    });
                }
            }
        },
    }
    let Some((build, round_trips)) = answered else {
        report.skipped.push(("version_mismatch", Skip::NoAnswer));
        report.skipped.push(("service_slow", Skip::NoAnswer));
        return;
    };
    let mismatch = match build {
        None => Some("a version older than 2.11.0".to_string()),
        Some(b) if *b != facts.own => Some(describe(b)),
        Some(_) => None,
    };
    if let Some(theirs) = mismatch {
        report.findings.push(Finding {
            id: "version_mismatch",
            severity: Severity::Warn,
            text: format!(
                "the background service is {theirs}, and this is {}",
                describe(&facts.own)
            ),
            items: Vec::new(),
            repair: Some(Repair::RestartService),
        });
    }
    let mut trips = round_trips.clone();
    trips.sort_unstable();
    if trips.len() < ROUND_TRIPS {
        report.skipped.push(("service_slow", Skip::NoAnswer));
    } else if trips[trips.len() / 2] > SLOW {
        report.findings.push(Finding {
            id: "service_slow",
            severity: Severity::Info,
            text: format!(
                "the background service takes {} ms to answer; a restart may help",
                trips[trips.len() / 2].as_millis()
            ),
            items: Vec::new(),
            repair: None,
        });
    }
}

fn describe(b: &Build) -> String {
    match &b.commit {
        Some(c) => format!("{} ({})", b.version, c.chars().take(8).collect::<String>()),
        None => format!("{} (no commit recorded)", b.version),
    }
}

fn permissions(facts: &Facts, report: &mut Report) {
    let loose = match &facts.loose {
        Ok(l) => l,
        Err(why) => return report.skipped.push(("permissions", *why)),
    };
    if loose.is_empty() {
        return;
    }
    report.findings.push(Finding {
        id: "permissions",
        severity: Severity::Error,
        text: "other users of this computer may reach files that are only yours".to_string(),
        items: loose
            .iter()
            .map(|l| Item {
                path: l.path.clone(),
                note: if l.foreign_owner {
                    "owned by another user".to_string()
                } else if l.through_link {
                    format!("mode {:03o}, through a link", l.mode)
                } else {
                    format!("mode {:03o}", l.mode)
                },
            })
            .collect(),
        repair: loose
            .iter()
            .any(Loose::repairable)
            .then_some(Repair::Permissions),
    });
}

fn leftovers(facts: &Facts, report: &mut Report) {
    match &facts.leftovers {
        Err(why) => report.skipped.push(("leftovers", *why)),
        Ok(paths) if paths.is_empty() => {}
        Ok(paths) => report.findings.push(Finding {
            id: "leftovers",
            severity: Severity::Info,
            text: "files of an interrupted write or restore are left over; removing them cannot be undone"
                .to_string(),
            items: paths
                .iter()
                .map(|p| Item {
                    path: p.clone(),
                    note: "older than a day".to_string(),
                })
                .collect(),
            repair: Some(Repair::Leftovers),
        }),
    }
}

fn disk(facts: &Facts, report: &mut Report) {
    match facts.free_bytes {
        Err(why) => report.skipped.push(("disk_low", why)),
        Ok(free) if free >= DISK_WARN_BYTES => {}
        Ok(free) => report.findings.push(Finding {
            id: "disk_low",
            severity: if free < DISK_ERROR_BYTES {
                Severity::Error
            } else {
                Severity::Warn
            },
            text: format!(
                "{} MiB are free on the disk that holds the vault",
                free / MIB
            ),
            items: Vec::new(),
            repair: None,
        }),
    }
}

// ---- reading the facts -------------------------------------------------------------------------------------------

/// Look at this machine. Reads only.
pub fn read(places: &Places, own: Build, broker: Broker, now: SystemTime) -> Facts {
    let sandboxed = places.edition == Flavour::Mas;
    Facts {
        own,
        broker,
        commands: if sandboxed {
            Err(Skip::Sandbox)
        } else {
            Ok(find_commands(places))
        },
        agent: if sandboxed {
            Err(Skip::Sandbox)
        } else {
            read_login_agent(&places.home)
        },
        loose: find_loose(places),
        leftovers: find_leftovers(&places.vault, now),
        free_bytes: free_space(&places.vault).map_err(
            |why| {
                if sandboxed {
                    Skip::Sandbox
                } else {
                    why
                }
            },
        ),
    }
}

/// Every different `credmgr` in `PATH` and in the usual folders, in that order.
fn find_commands(places: &Places) -> Vec<Command> {
    let on_path: Vec<PathBuf> = std::env::split_paths(&places.path)
        // A relative entry means another folder each time; an answer about it would be about this process only.
        .filter(|d| d.is_absolute())
        .collect();
    let usual = [
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        places.home.join(".local").join("bin"),
        places.home.join(".cargo").join("bin"),
        places.home.join("bin"),
    ];
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut found = Vec::new();
    for (dir, on_path) in on_path
        .iter()
        .map(|d| (d, true))
        .chain(usual.iter().map(|d| (d, false)))
    {
        let path = dir.join(COMMAND_NAME);
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || !executable(&meta) {
            continue;
        }
        let resolved = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen.contains(&resolved) {
            continue;
        }
        seen.push(resolved);
        found.push(Command {
            kind: kind_of(&first_bytes(&path)),
            path,
            on_path,
        });
    }
    found
}

#[cfg(unix)]
fn executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_meta: &std::fs::Metadata) -> bool {
    true
}

fn first_bytes(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(256).read_to_end(&mut out);
    }
    out
}

fn kind_of(start: &[u8]) -> CommandKind {
    if !start.starts_with(b"#!") {
        return CommandKind::Program;
    }
    let line = start.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(&line[2..]).into_owned();
    let node = line
        .split_whitespace()
        .any(|word| word.rsplit('/').next() == Some("node"));
    if node {
        CommandKind::V1
    } else {
        CommandKind::UnknownScript
    }
}

fn read_login_agent(home: &Path) -> Result<Option<LoginAgent>, Skip> {
    if !cfg!(target_os = "macos") {
        return Err(Skip::Platform);
    }
    let file = home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LOGIN_AGENT_LABEL}.plist"));
    match std::fs::read(&file) {
        Ok(bytes) => {
            let program = std::str::from_utf8(&bytes)
                .ok()
                .and_then(program_of_plist)
                .map(PathBuf::from);
            Ok(Some(LoginAgent {
                program_exists: program.as_deref().is_some_and(Path::is_file),
                program,
            }))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Skip::Unreadable),
    }
}

/// The first `ProgramArguments` string of an XML property list. `None` for a file of another shape.
fn program_of_plist(text: &str) -> Option<String> {
    let after = text.split_once("<key>ProgramArguments</key>")?.1;
    let array = after.trim_start().strip_prefix("<array>")?;
    let value = array.trim_start().strip_prefix("<string>")?;
    let raw = value.split_once("</string>")?.0;
    // `&amp;` last, so that an escaped entity is not read twice.
    let program = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    program.starts_with('/').then_some(program)
}

/// Which user this is, from the system's own `id`: `std` has no call for it.
#[cfg(unix)]
fn my_uid() -> Result<u32, Skip> {
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map_err(|_| Skip::Unreadable)?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .map_err(|_| Skip::Unreadable)
}

#[cfg(unix)]
fn find_loose(places: &Places) -> Result<Vec<Loose>, Skip> {
    find_loose_for(places, my_uid()?)
}

#[cfg(not(unix))]
fn find_loose(_places: &Places) -> Result<Vec<Loose>, Skip> {
    Err(Skip::Platform)
}

/// The vault, state and run folders, and the regular files directly inside them and in `keys/`.
#[cfg(unix)]
fn find_loose_for(places: &Places, me: u32) -> Result<Vec<Loose>, Skip> {
    use std::os::unix::fs::MetadataExt;
    let run = places.vault.join(RUN_DIR_NAME);
    let keys = places.vault.join("keys");
    let mut out: Vec<Loose> = Vec::new();
    for (dir, itself) in [
        (&places.vault, true),
        (&places.state, true),
        (&run, true),
        (&keys, false),
    ] {
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            continue; // not there: nothing to protect
        };
        let through_link = meta.is_symlink();
        let Ok(meta) = std::fs::metadata(dir) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let mode = meta.mode() & 0o777;
        if itself && (mode & 0o077 != 0 || meta.uid() != me) {
            out.push(Loose {
                path: dir.clone(),
                mode,
                foreign_owner: meta.uid() != me,
                through_link,
            });
        }
        let listing = match std::fs::read_dir(dir) {
            Ok(l) => l,
            // Another user's folder is already named above; one of ours that cannot be listed is not "in order".
            Err(_) if meta.uid() != me => continue,
            Err(_) => return Err(Skip::Unreadable),
        };
        let mut files: Vec<PathBuf> = listing.flatten().map(|e| e.path()).collect();
        files.sort();
        for path in files {
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let mode = meta.mode() & 0o777;
            if meta.is_file() && (mode & 0o066 != 0 || meta.uid() != me) {
                out.push(Loose {
                    path,
                    mode,
                    foreign_owner: meta.uid() != me,
                    through_link,
                });
            }
        }
    }
    Ok(out)
}

/// Whether `name` is what the atomic writer calls a file it is still writing: `.<name>.tmp.<pid>.<n>`.
fn is_atomic_temp(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = name.rsplitn(4, '.');
    let (Some(n), Some(pid), Some("tmp"), Some(rest)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    digits(n) && digits(pid) && rest.len() > 1 && rest.starts_with('.')
}

/// Whether `name` is the folder a restore into `vault` builds beside it: `.<vault>.restoring.<pid>.<hex>`.
fn is_restore_stage(name: &str, vault: &str) -> bool {
    let Some(rest) = name
        .strip_prefix('.')
        .and_then(|n| n.strip_prefix(vault))
        .and_then(|n| n.strip_prefix(".restoring."))
    else {
        return false;
    };
    let Some((pid, salt)) = rest.split_once('.') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !salt.is_empty()
        && salt.bytes().all(|b| b.is_ascii_hexdigit())
}

fn older_than_a_day(meta: &std::fs::Metadata, now: SystemTime) -> bool {
    meta.modified()
        .ok()
        .and_then(|at| now.duration_since(at).ok())
        .is_some_and(|age| age > DAY)
}

/// The folders of an interrupted restore beside the vault, and the temporary files of interrupted writes inside it.
/// Links are neither listed nor followed.
fn find_leftovers(vault: &Path, now: SystemTime) -> Result<Vec<PathBuf>, Skip> {
    let mut out = Vec::new();
    if let (Some(parent), Some(name)) = (vault.parent(), vault.file_name()) {
        let name = name.to_string_lossy();
        match std::fs::read_dir(parent) {
            Ok(listing) => {
                for entry in listing.flatten() {
                    let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                        continue;
                    };
                    if meta.is_dir()
                        && is_restore_stage(&entry.file_name().to_string_lossy(), &name)
                        && older_than_a_day(&meta, now)
                    {
                        out.push(entry.path());
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Skip::Unreadable),
        }
    }
    match std::fs::read_dir(vault) {
        Ok(_) => walk_temps(vault, now, true, &mut out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Skip::Unreadable),
    }
    out.sort();
    Ok(out)
}

fn walk_temps(dir: &Path, now: SystemTime, top: bool, out: &mut Vec<PathBuf>) {
    let Ok(listing) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in listing.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if meta.is_dir() {
            if !(top && BROKER_STAGES.contains(&name.as_ref())) {
                walk_temps(&entry.path(), now, false, out);
            }
        } else if meta.is_file() && is_atomic_temp(&name) && older_than_a_day(&meta, now) {
            out.push(entry.path());
        }
    }
}

/// Free space on the volume of `vault`, or of the nearest folder above it that exists.
#[cfg(unix)]
fn free_space(vault: &Path) -> Result<u64, Skip> {
    let at = vault
        .ancestors()
        .find(|p| p.is_absolute() && p.exists())
        .ok_or(Skip::Unreadable)?;
    let out = std::process::Command::new("/bin/df")
        .arg("-Pk")
        .arg(at)
        .env("LC_ALL", "C")
        .output()
        .map_err(|_| Skip::Unreadable)?;
    if !out.status.success() {
        return Err(Skip::Unreadable);
    }
    free_of_df(&String::from_utf8_lossy(&out.stdout)).ok_or(Skip::Unreadable)
}

#[cfg(not(unix))]
fn free_space(_vault: &Path) -> Result<u64, Skip> {
    Err(Skip::Platform)
}

/// The available bytes in `df -Pk` output. Counted from the capacity column, because the name of a file system and the
/// folder it is mounted on may both hold spaces.
fn free_of_df(text: &str) -> Option<u64> {
    let words: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    let capacity = (3..words.len()).find(|i| {
        words[*i]
            .strip_suffix('%')
            .is_some_and(|n| n.parse::<u32>().is_ok())
            && words[i - 3..*i].iter().all(|w| w.parse::<u64>().is_ok())
    })?;
    words[capacity - 1].parse::<u64>().ok()?.checked_mul(1024)
}

// ---- the two repairs ---------------------------------------------------------------------------------------------

/// What a repair did, path by path.
#[derive(Debug, Default)]
pub struct Repaired {
    pub done: Vec<PathBuf>,
    pub failed: Vec<(PathBuf, String)>,
}

impl Repaired {
    fn note(&mut self, path: &Path, result: Result<(), String>) {
        match result {
            Ok(()) => self.done.push(path.to_path_buf()),
            Err(why) => self.failed.push((path.to_path_buf(), why)),
        }
    }
}

/// Remove the group and other bits from what the `permissions` check names now. What another user owns, or what is
/// reached through a link, is left alone and said.
#[cfg(unix)]
pub fn fix_permissions(places: &Places) -> Repaired {
    let mut out = Repaired::default();
    let me = match my_uid() {
        Ok(me) => me,
        Err(why) => {
            out.note(&places.vault, Err(why.as_str().to_string()));
            return out;
        }
    };
    let loose = match find_loose_for(places, me) {
        Ok(l) => l,
        Err(why) => {
            out.note(&places.vault, Err(why.as_str().to_string()));
            return out;
        }
    };
    for l in loose {
        let result = if l.foreign_owner {
            Err("owned by another user".to_string())
        } else if l.through_link {
            Err("reached through a link".to_string())
        } else {
            tighten(&l.path, me)
        };
        out.note(&l.path, result);
    }
    out
}

#[cfg(not(unix))]
pub fn fix_permissions(places: &Places) -> Repaired {
    let mut out = Repaired::default();
    out.note(&places.vault, Err(Skip::Platform.as_str().to_string()));
    out
}

/// Tighten the very file that was looked at. The change goes through an open handle that is first compared with what the
/// path names, so a link put there in between is refused instead of followed.
#[cfg(unix)]
fn tighten(path: &Path, me: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let said = |e: std::io::Error| e.to_string();
    let named = std::fs::symlink_metadata(path).map_err(said)?;
    if !named.is_file() && !named.is_dir() {
        return Err("it is no longer a file or a folder".to_string());
    }
    let handle = std::fs::File::open(path).map_err(said)?;
    let open = handle.metadata().map_err(said)?;
    if (open.dev(), open.ino()) != (named.dev(), named.ino()) || open.uid() != me {
        return Err("it changed while it was looked at".to_string());
    }
    handle
        .set_permissions(std::fs::Permissions::from_mode(open.mode() & 0o700))
        .map_err(said)
}

/// Remove exactly `listed`, the paths a `leftovers` finding showed. Each is looked up again first: one that is no longer
/// a leftover (changed, younger, a link, or never one) is refused.
pub fn remove_leftovers(places: &Places, listed: &[PathBuf], now: SystemTime) -> Repaired {
    let mut out = Repaired::default();
    for path in listed {
        let still = find_leftovers(&places.vault, now).is_ok_and(|l| l.contains(path));
        let result = if !still {
            Err("it is not a leftover now".to_string())
        } else {
            // Neither call follows a link: the one removes a name, the other refuses a folder that became a link.
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
                Ok(m) if m.is_file() => std::fs::remove_file(path),
                Ok(_) => Err(std::io::Error::other("it changed while it was looked at")),
                Err(e) => Err(e),
            }
            .map_err(|e| e.to_string())
        };
        out.note(path, result);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(version: &str, commit: Option<&str>) -> Build {
        Build {
            version: version.to_string(),
            commit: commit.map(str::to_string),
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// An installation with nothing wrong.
    fn fine() -> Facts {
        Facts {
            own: build("2.12.0", Some("abc")),
            broker: Broker::Answered {
                build: Some(build("2.12.0", Some("abc"))),
                round_trips: vec![ms(3), ms(900), ms(4)],
            },
            commands: Ok(vec![command(
                "/usr/local/bin/credmgr",
                CommandKind::Program,
            )]),
            agent: Ok(Some(LoginAgent {
                program: Some(PathBuf::from("/Applications/x/credmgrd")),
                program_exists: true,
            })),
            loose: Ok(Vec::new()),
            leftovers: Ok(Vec::new()),
            free_bytes: Ok(50 * 1024 * MIB),
        }
    }

    fn command(path: &str, kind: CommandKind) -> Command {
        Command {
            path: PathBuf::from(path),
            kind,
            on_path: true,
        }
    }

    fn ids(r: &Report) -> Vec<(&'static str, Severity)> {
        r.findings.iter().map(|f| (f.id, f.severity)).collect()
    }

    #[test]
    fn a_sound_installation_has_no_finding_and_no_skipped_check() {
        assert_eq!(judge(&fine()), Report::default());
    }

    #[test]
    fn two_commands_name_both_and_which_runs_first() {
        let mut f = fine();
        f.commands = Ok(vec![
            command("/opt/homebrew/bin/credmgr", CommandKind::V1),
            command("/usr/local/bin/credmgr", CommandKind::Program),
        ]);
        let r = judge(&f);
        assert_eq!(ids(&r), vec![("two_commands", Severity::Warn)]);
        let found = &r.findings[0];
        assert!(found.text.contains("/opt/homebrew/bin/credmgr runs first"));
        assert_eq!(found.items.len(), 2);
        assert_eq!(found.items[0].note, "V1");
        assert_eq!(found.repair, None);
        // An app started from the Finder does not know the terminal's PATH, and does not pretend to.
        if let Ok(c) = &mut f.commands {
            c[0].on_path = false;
        }
        assert!(judge(&f).findings[0].text.contains("depends on the PATH"));
    }

    #[test]
    fn the_version_table() {
        let table = [
            (Some(build("2.12.0", Some("abc"))), false),
            (Some(build("2.12.0", Some("abd"))), true),
            (Some(build("2.12.0", None)), true),
            (Some(build("2.11.0", Some("abc"))), true),
            (None, true),
        ];
        for (theirs, wrong) in table {
            let mut f = fine();
            f.broker = Broker::Answered {
                build: theirs.clone(),
                round_trips: vec![ms(1); 3],
            };
            let r = judge(&f);
            assert_eq!(
                ids(&r) == vec![("version_mismatch", Severity::Warn)],
                wrong,
                "{theirs:?}"
            );
            if wrong {
                assert_eq!(r.findings[0].repair, Some(Repair::RestartService));
            }
        }
    }

    #[test]
    fn a_silent_service_is_a_finding_only_when_it_is_installed() {
        let mut f = fine();
        f.broker = Broker::Silent;
        let r = judge(&f);
        assert_eq!(ids(&r), vec![("service_stopped", Severity::Error)]);
        assert_eq!(
            r.skipped,
            vec![
                ("version_mismatch", Skip::NoAnswer),
                ("service_slow", Skip::NoAnswer)
            ]
        );
        f.agent = Ok(None);
        assert_eq!(ids(&judge(&f)), vec![]);
        // A missing program is the cause, and the one to repair.
        f.agent = Ok(Some(LoginAgent {
            program: Some(PathBuf::from("/gone/credmgrd")),
            program_exists: false,
        }));
        let r = judge(&f);
        assert_eq!(ids(&r), vec![("service_missing_program", Severity::Error)]);
        assert_eq!(r.findings[0].repair, Some(Repair::ReinstallService));
        // A file nobody understands says nothing about the program, and that is said.
        f.agent = Ok(Some(LoginAgent {
            program: None,
            program_exists: false,
        }));
        let r = judge(&f);
        assert_eq!(ids(&r), vec![("service_stopped", Severity::Error)]);
        assert!(r
            .skipped
            .contains(&("service_missing_program", Skip::Unreadable)));
    }

    #[test]
    fn slow_is_the_median_of_three() {
        for (trips, slow) in [
            ([600, 700, 1], true),
            ([1, 900, 2], false),
            ([500, 500, 500], false),
            ([501, 501, 1], true),
        ] {
            let mut f = fine();
            f.broker = Broker::Answered {
                build: Some(f.own.clone()),
                round_trips: trips.iter().map(|t| ms(*t)).collect(),
            };
            assert_eq!(
                ids(&judge(&f)) == vec![("service_slow", Severity::Info)],
                slow,
                "{trips:?}"
            );
        }
    }

    #[test]
    fn the_disk_table_and_the_order_of_a_report() {
        for (free, expected) in [
            (1024 * MIB, None),
            (1024 * MIB - 1, Some(Severity::Warn)),
            (200 * MIB, Some(Severity::Warn)),
            (200 * MIB - 1, Some(Severity::Error)),
            (0, Some(Severity::Error)),
        ] {
            let mut f = fine();
            f.free_bytes = Ok(free);
            assert_eq!(judge(&f).findings.first().map(|f| f.severity), expected);
        }
        let mut f = fine();
        f.leftovers = Ok(vec![PathBuf::from("/x")]);
        f.commands = Ok(vec![
            command("/a/credmgr", CommandKind::Program),
            command("/b/credmgr", CommandKind::UnknownScript),
        ]);
        f.free_bytes = Ok(0);
        assert_eq!(
            ids(&judge(&f)),
            vec![
                ("disk_low", Severity::Error),
                ("two_commands", Severity::Warn),
                ("leftovers", Severity::Info)
            ],
            "worst first"
        );
    }

    #[test]
    fn permissions_offer_the_repair_only_where_it_can_help() {
        let loose = |foreign_owner, through_link| Loose {
            path: PathBuf::from("/v"),
            mode: 0o755,
            foreign_owner,
            through_link,
        };
        for (l, repair) in [
            (loose(false, false), Some(Repair::Permissions)),
            (loose(true, false), None),
            (loose(false, true), None),
        ] {
            let mut f = fine();
            f.loose = Ok(vec![l]);
            let r = judge(&f);
            assert_eq!(ids(&r), vec![("permissions", Severity::Error)]);
            assert_eq!(r.findings[0].repair, repair);
        }
    }

    #[test]
    fn what_could_not_be_looked_at_is_skipped_and_never_passed() {
        let mut f = fine();
        f.commands = Err(Skip::Sandbox);
        f.agent = Err(Skip::Sandbox);
        f.loose = Err(Skip::Unreadable);
        f.leftovers = Err(Skip::Unreadable);
        f.free_bytes = Err(Skip::Sandbox);
        let r = judge(&f);
        assert_eq!(r.findings, vec![]);
        let skipped: Vec<&str> = r.skipped.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            skipped,
            vec![
                "two_commands",
                "service_stopped",
                "service_missing_program",
                "permissions",
                "leftovers",
                "disk_low"
            ]
        );
    }

    #[test]
    fn the_json_is_escaped() {
        let r = Report {
            findings: vec![Finding {
                id: "leftovers",
                severity: Severity::Info,
                text: "a \"b\"\n".to_string(),
                items: vec![Item {
                    path: PathBuf::from("/x\\y"),
                    note: String::new(),
                }],
                repair: Some(Repair::Leftovers),
            }],
            skipped: vec![("disk_low", Skip::Sandbox)],
        };
        assert_eq!(
            r.to_json(),
            r#"{"findings":[{"id":"leftovers","severity":"info","text":"a \"b\"\u000a","items":[{"path":"/x\\y","note":""}],"repair":"leftovers"}],"skipped":[{"id":"disk_low","reason":"sandbox"}]}"#
        );
        assert_eq!(
            Report::default().to_json(),
            r#"{"findings":[],"skipped":[]}"#
        );
    }

    #[test]
    fn first_lines_plists_df_and_names() {
        for (start, kind) in [
            (&b"#!/usr/bin/env node\nx"[..], CommandKind::V1),
            (b"#!/opt/homebrew/bin/node --no-warnings\n", CommandKind::V1),
            (b"#!/bin/sh\nexec node x\n", CommandKind::UnknownScript),
            (b"\xcf\xfa\xed\xfe", CommandKind::Program),
            (b"", CommandKind::Program),
        ] {
            assert_eq!(kind_of(start), kind, "{start:?}");
        }

        let plist = "<dict>\n <key>ProgramArguments</key>\n <array>\n  <string>/A &amp;lt; B/credmgrd</string>";
        assert_eq!(
            program_of_plist(plist).as_deref(),
            Some("/A &lt; B/credmgrd")
        );
        for bad in [
            "",
            "bplist00",
            "<key>ProgramArguments</key><array></array>",
            "<key>ProgramArguments</key><array><string>credmgrd</string>",
        ] {
            assert_eq!(program_of_plist(bad), None, "{bad}");
        }

        let head = "Filesystem 1024-blocks Used Available Capacity Mounted on\n";
        for (row, free) in [
            (
                "/dev/disk3s5 971350180 700000000 2048 73% /data",
                Some(2048 * 1024),
            ),
            ("map auto home 0 0 0 100% /a b 5%", Some(0)),
            ("/dev/disk3s5 what", None),
        ] {
            assert_eq!(free_of_df(&format!("{head}{row}\n")), free, "{row}");
        }
        assert_eq!(free_of_df(head), None);

        for (name, yes) in [
            (".registry.json.tmp.123.4", true),
            (".e_1.env.tmp.1.22", true),
            ("registry.json.tmp.123.4", false),
            (".registry.json.tmp.123.x", false),
            (".tmp.1.2", false),
            (".x.tmp", false),
        ] {
            assert_eq!(is_atomic_temp(name), yes, "{name}");
        }
        for (name, yes) in [
            (".vault.restoring.12.00ff", true),
            (".other.restoring.12.00ff", false),
            ("vault.restoring.12.00ff", false),
            (".vault.restoring.12", false),
            (".vault.restoring.x.00ff", false),
            (".vault.restoring.12.zz", false),
        ] {
            assert_eq!(is_restore_stage(name, "vault"), yes, "{name}");
        }
    }

    #[cfg(unix)]
    mod on_disk {
        use super::super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::sync::atomic::{AtomicU32, Ordering};

        /// A new folder of this test's own, removed again when the test ends.
        struct Scratch(PathBuf);

        impl Scratch {
            fn new() -> Scratch {
                static N: AtomicU32 = AtomicU32::new(0);
                let dir = std::env::temp_dir().join(format!(
                    "credmgr-install-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir(&dir).unwrap();
                Scratch(std::fs::canonicalize(dir).unwrap())
            }

            fn places(&self) -> Places {
                Places {
                    vault: self.0.join("vault"),
                    state: self.0.join("state"),
                    home: self.0.join("home"),
                    path: std::env::join_paths([self.0.join("bin-a"), self.0.join("bin-b")])
                        .unwrap(),
                    edition: Flavour::Direct,
                }
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn write(path: &Path, bytes: &[u8], mode: u32) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
            chmod(path, mode);
        }

        fn chmod(path: &Path, mode: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn mode(path: &Path) -> u32 {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        /// The commands of the scratch folder alone: this Mac may have a `credmgr` of its own in a usual folder.
        fn commands_in(s: &Scratch) -> Vec<Command> {
            find_commands(&s.places())
                .into_iter()
                .filter(|c| c.path.starts_with(&s.0))
                .collect()
        }

        #[test]
        fn commands_are_told_apart_by_file_and_never_run() {
            let s = Scratch::new();
            let ran = s.0.join("it-ran");
            let script = format!("#!/bin/sh\ntouch '{}'\n", ran.display());
            write(&s.0.join("bin-a/credmgr"), script.as_bytes(), 0o755);
            // The same file under a second name is one command.
            std::fs::create_dir_all(s.0.join("bin-b")).unwrap();
            symlink(s.0.join("bin-a/credmgr"), s.0.join("bin-b/credmgr")).unwrap();
            assert_eq!(commands_in(&s).len(), 1);

            write(
                &s.0.join("home/bin/credmgr"),
                b"#!/usr/bin/env node\n",
                0o755,
            );
            write(&s.0.join("home/.cargo/bin/credmgr"), b"not runnable", 0o644);
            let found = commands_in(&s);
            assert_eq!(found.len(), 2, "{found:?}");
            assert_eq!(found[0].kind, CommandKind::UnknownScript);
            assert!(found[0].on_path);
            assert_eq!(found[1].kind, CommandKind::V1);
            assert!(!found[1].on_path);
            assert!(!ran.exists(), "a command that is found is never executed");
        }

        #[test]
        fn loose_files_are_found_and_tightened_and_a_link_is_not_followed() {
            let s = Scratch::new();
            let p = s.places();
            let v = &p.vault;
            write(&v.join("registry.json"), b"{}", 0o644);
            write(&v.join("config.json"), b"{}", 0o600);
            write(&v.join("keys/root.wrap.pass"), b"k", 0o640);
            write(&v.join("run/rotation.lock"), b"", 0o600);
            write(&p.state.join("counter"), b"1", 0o600);
            for dir in [v.clone(), p.state.clone(), v.join("run")] {
                chmod(&dir, 0o700);
            }
            chmod(&v.join("run"), 0o755);
            // A link to a file that is meant to be readable: not ours to change.
            let outside = s.0.join("outside.txt");
            write(&outside, b"public", 0o644);
            symlink(&outside, v.join("linked.txt")).unwrap();

            let names = |l: Vec<Loose>| -> Vec<PathBuf> {
                let mut n: Vec<PathBuf> = l.into_iter().map(|l| l.path).collect();
                n.sort();
                n
            };
            let expected = vec![
                v.join("keys/root.wrap.pass"),
                v.join("registry.json"),
                v.join("run"),
            ];
            assert_eq!(names(find_loose(&p).unwrap()), expected);
            assert_eq!(
                mode(&v.join("registry.json")),
                0o644,
                "looking changes nothing"
            );

            let fixed = fix_permissions(&p);
            assert_eq!(fixed.failed.len(), 0, "{fixed:?}");
            assert_eq!(fixed.done.len(), 3);
            assert_eq!(mode(&v.join("registry.json")), 0o600);
            assert_eq!(mode(&v.join("run")), 0o700);
            assert_eq!(mode(&outside), 0o644, "never through a link");
            assert_eq!(find_loose(&p).unwrap(), vec![]);

            // Another user's: seen, never repaired.
            let me = my_uid().unwrap();
            assert!(find_loose_for(&p, me + 1)
                .unwrap()
                .iter()
                .all(|l| l.foreign_owner && !l.repairable()));
            assert!(tighten(&v.join("registry.json"), me + 1).is_err());

            // A vault that is itself a link is reported and left alone.
            chmod(v, 0o755);
            let linked = Places {
                vault: s.0.join("link-to-vault"),
                ..p.clone()
            };
            symlink(v, &linked.vault).unwrap();
            assert!(find_loose(&linked).unwrap().iter().all(|l| l.through_link));
            assert_eq!(fix_permissions(&linked).done.len(), 0);
            assert_eq!(mode(v), 0o755);
        }

        #[test]
        fn leftovers_are_old_named_exactly_and_removed_only_when_listed() {
            let s = Scratch::new();
            let p = s.places();
            let v = &p.vault;
            let temp = v.join("nodes/acme/.manifest.json.tmp.12.3");
            let stage = s.0.join(".vault.restoring.12.00ff");
            write(&temp, b"half", 0o600);
            write(&stage.join("registry.json"), b"half", 0o600);
            write(&v.join("registry.json"), b"{}", 0o600);
            // Not leftovers: the broker's own stages, another vault's restore, a link with the right name.
            write(&v.join("rotation-pending/.x.tmp.1.1"), b"", 0o600);
            write(&v.join("move-pending/e/.x.tmp.1.1"), b"", 0o600);
            write(&s.0.join(".other.restoring.12.00ff/x"), b"", 0o600);
            let kept = s.0.join("kept");
            write(&kept.join("important"), b"1", 0o600);
            symlink(&kept, s.0.join(".vault.restoring.13.00ff")).unwrap();
            symlink(kept.join("important"), v.join(".y.tmp.1.1")).unwrap();

            let now = SystemTime::now();
            let tomorrow = now + DAY + Duration::from_secs(60);
            assert_eq!(find_leftovers(v, now).unwrap(), Vec::<PathBuf>::new());
            let found = find_leftovers(v, tomorrow).unwrap();
            assert_eq!(found, vec![stage.clone(), temp.clone()]);

            // Too young, or never a leftover: refused, and still there.
            assert_eq!(remove_leftovers(&p, &found, now).done.len(), 0);
            let never = vec![
                v.join("registry.json"),
                kept.clone(),
                s.0.join(".vault.restoring.13.00ff"),
                v.join("../kept"),
            ];
            let r = remove_leftovers(&p, &never, tomorrow);
            assert_eq!((r.done.len(), r.failed.len()), (0, 4));

            // Exactly the listed one.
            let r = remove_leftovers(&p, &found[..1], tomorrow);
            assert_eq!(r.done, vec![stage.clone()]);
            assert!(!stage.exists() && temp.exists());
            let r = remove_leftovers(&p, &found, tomorrow);
            assert_eq!((r.done.len(), r.failed.len()), (1, 1), "{r:?}");
            assert!(!temp.exists());
            assert!(kept.join("important").exists());
            assert!(v.join("rotation-pending/.x.tmp.1.1").exists());
        }

        #[test]
        fn a_whole_look_at_a_scratch_installation() {
            let s = Scratch::new();
            let p = s.places();
            write(&p.vault.join("registry.json"), b"{}", 0o600);
            chmod(&p.vault, 0o700);
            let own = Build {
                version: "2.12.0".to_string(),
                commit: None,
            };
            let facts = read(&p, own.clone(), Broker::Silent, SystemTime::now());
            assert!(facts.free_bytes.is_ok(), "df answers: {facts:?}");
            assert_eq!(facts.loose, Ok(vec![]));
            assert_eq!(facts.leftovers, Ok(vec![]));

            // A login agent whose program is gone.
            if cfg!(target_os = "macos") {
                assert_eq!(facts.agent, Ok(None));
                write(
                    &p.home
                        .join("Library/LaunchAgents/com.credmgr.brokerd.plist"),
                    b"<key>ProgramArguments</key><array><string>/nowhere/credmgrd</string></array>",
                    0o644,
                );
                let facts = read(&p, own.clone(), Broker::Silent, SystemTime::now());
                assert!(judge(&facts)
                    .findings
                    .iter()
                    .any(|f| f.id == "service_missing_program"));
            }

            // The App Store edition says what it may not see.
            let boxed = Places {
                edition: Flavour::Mas,
                ..p
            };
            let r = judge(&read(&boxed, own, Broker::Silent, SystemTime::now()));
            for id in ["two_commands", "service_stopped", "service_missing_program"] {
                assert!(r.skipped.contains(&(id, Skip::Sandbox)), "{id}: {r:?}");
            }
        }
    }

    #[test]
    fn a_service_that_stops_answering_after_the_first_call_is_not_stopped() {
        let theirs = build("2.12.0", Some("abc"));
        let mut calls = 0;
        let broker = ask_the_service(|| {
            calls += 1;
            (calls == 1).then(|| Some(theirs.clone()))
        });
        let Broker::Answered { build, round_trips } = broker else {
            panic!("it answered once");
        };
        assert_eq!((build, round_trips.len(), calls), (Some(theirs), 1, 2));
        assert!(matches!(ask_the_service(|| None), Broker::Silent));
        let mut calls = 0;
        let all = ask_the_service(|| {
            calls += 1;
            Some(None)
        });
        assert!(
            matches!(all, Broker::Answered { build: None, round_trips } if round_trips.len() == ROUND_TRIPS)
        );
    }

    #[test]
    fn a_program_without_a_commit_stamp_claims_no_difference_in_commits() {
        let theirs = Broker::Answered {
            build: Some(build("0.0.1", Some("0123456789ab"))),
            round_trips: vec![],
        };
        for unknown in [None, Some("")] {
            let own = own_build("2.12.0", unknown, &theirs);
            assert_eq!(own, build("2.12.0", Some("0123456789ab")));
        }
        assert_eq!(
            own_build("2.12.0", Some("fed"), &theirs),
            build("2.12.0", Some("fed"))
        );
        assert_eq!(
            own_build("2.12.0", None, &Broker::Silent),
            build("2.12.0", None)
        );
    }
}
