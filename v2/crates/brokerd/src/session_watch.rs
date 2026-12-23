//! Session-lock observers in the broker (register X09, `docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §4`, ADR-188).
//!
//! The broker owns lock-on-sleep, lock-on-screen-lock and lock-on-user-switch, whether or not the app runs
//! (§4.1). An observer delivers [`SessionEvent`]s to a sink the broker gives it; the sink locks the vault
//! through [`BrokerState::session_lock`] with a fixed reason word (`sleep`, `screen_locked`, `left_console`),
//! audited. Screen **unlock** and console **return** are not events: nothing ever unlocks by itself.
//!
//! On macOS the observer is [`HelperObserver`] over `credmgr-session-watch` (`v2/native/macos/session-watch`),
//! a small Swift helper the broker starts from its own directory and supervises (§4.3): one JSON object per
//! line, `ready` first, then events and a heartbeat (`{"alive":<seq>}`) every 10 seconds; the broker answers
//! only `{"ack":<seq>}` to a `will_sleep`. The helper holds no secret and is sent none.
//!
//! Three rules turn a lost observer into a lock rather than a silent gap (§4.3, normative):
//! - **SL-1** two missed heartbeats, by the broker's monotonic clock, count as an exit;
//! - **SL-2** going from `active`/`degraded` to `unavailable` while the vault is unlocked locks it with reason
//!   `session_watch_lost` (an observer that never reached `ready` locks nothing);
//! - **SL-3** on every auto-lock tick, a wall clock that ran more than 90 seconds ahead of the monotonic clock
//!   with no `will_sleep` seen means the machine slept unobserved: lock with `slept_unobserved`. No helper
//!   is needed, so this holds on every OS.
//!
//! Linux (logind over D-Bus) and Windows (WTS and power broadcasts) observers are `planned` (§4.4, ports X11
//! and X12): they need `zbus` and `windows-sys`, which this crate does not take yet. There the observer is
//! [`Unavailable`] with reason `source_unavailable`; the idle timer and SL-3 keep working.
//!
//! This module has no `unsafe` (the crate denies it) and no network code.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use crate::state::BrokerState;

/// The helper's file name, beside `credmgrd` (§4.7).
pub const HELPER_NAME: &str = "credmgr-session-watch";

/// The `mechanism` word of a state reached through the helper.
pub const HELPER_MECHANISM: &str = "credmgr-session-watch";

/// A debug build may name another helper here (the ADR-148 rule for `credmgr-presence`): a release build never
/// reads it, because an environment variable is not a place a release takes its root of trust from.
pub const HELPER_ENV: &str = "CREDMGR_SESSION_WATCH_HELPER";

/// The words a lock is recorded with (`lastLock.reason`, §4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Sleep,
    ScreenLocked,
    LeftConsole,
    Idle,
    SessionWatchLost,
    SleptUnobserved,
    /// An explicit `vault.lock`.
    Owner,
    Shutdown,
}

impl LockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            LockReason::Sleep => "sleep",
            LockReason::ScreenLocked => "screen_locked",
            LockReason::LeftConsole => "left_console",
            LockReason::Idle => "idle",
            LockReason::SessionWatchLost => "session_watch_lost",
            LockReason::SleptUnobserved => "slept_unobserved",
            LockReason::Owner => "owner",
            LockReason::Shutdown => "shutdown",
        }
    }

    pub fn from_word(word: &str) -> Option<LockReason> {
        [
            LockReason::Sleep,
            LockReason::ScreenLocked,
            LockReason::LeftConsole,
            LockReason::Idle,
            LockReason::SessionWatchLost,
            LockReason::SleptUnobserved,
            LockReason::Owner,
            LockReason::Shutdown,
        ]
        .into_iter()
        .find(|r| r.as_str() == word)
    }

    /// The session reasons write their own audit record (§4.3: "an audit record per loss"); `vault.lock` is
    /// audited by the request that asked for it, and the idle timer's lock is not audited (unchanged).
    fn audited(self) -> bool {
        matches!(
            self,
            LockReason::Sleep
                | LockReason::ScreenLocked
                | LockReason::LeftConsole
                | LockReason::SessionWatchLost
                | LockReason::SleptUnobserved
        )
    }
}

/// A session event (§4.2), plus the loss of the observer itself (SL-2, see [`SessionEvent::ObserverLost`]).
#[derive(Debug)]
pub enum SessionEvent {
    /// The machine is about to sleep. The ack, when there is one, is completed after the vault is locked, so an
    /// observer that holds sleep releases it only once the keys are gone.
    WillSleep {
        ack: Option<SleepAck>,
    },
    ScreenLocked,
    LeftConsole,
    /// The observer went from `active` or `degraded` to `unavailable` for a reason other than a clean stop
    /// (SL-2). Not one of §4.2's three events: an observer reports it through the same sink so the broker can
    /// lock at once, instead of finding out on its next look at [`SessionObserver::state`].
    ObserverLost {
        reason: &'static str,
    },
}

/// The one-shot a `will_sleep` carries: completing it tells the helper `{"ack":<seq>}`, and nothing else.
pub struct SleepAck {
    seq: u64,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
}

impl SleepAck {
    /// Tell the observer the vault is locked. Consumes the ack: it is sent at most once.
    pub fn complete(self) {
        let line = format!("{}\n", json!({ "ack": self.seq }));
        if let Some(stdin) = self
            .stdin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            let _ = stdin.write_all(line.as_bytes());
            let _ = stdin.flush();
        }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }
}

impl std::fmt::Debug for SleepAck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SleepAck").field("seq", &self.seq).finish()
    }
}

/// What the broker can observe now (§4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchState {
    /// Every event is observed.
    Active { mechanism: &'static str },
    /// Some events are observed; `missing` names the sources that are not.
    Degraded {
        mechanism: &'static str,
        missing: Vec<&'static str>,
        reason: &'static str,
    },
    /// Nothing is observed; the idle timer (and SL-3) only.
    Unavailable { reason: &'static str },
}

impl WatchState {
    pub fn word(&self) -> &'static str {
        match self {
            WatchState::Active { .. } => "active",
            WatchState::Degraded { .. } => "degraded",
            WatchState::Unavailable { .. } => "unavailable",
        }
    }

    /// `active` or `degraded`: losing such an observer while unlocked locks the vault (SL-2).
    pub fn observes(&self) -> bool {
        !matches!(self, WatchState::Unavailable { .. })
    }

    pub fn reason(&self) -> Option<&'static str> {
        match self {
            WatchState::Active { .. } => None,
            WatchState::Degraded { reason, .. } | WatchState::Unavailable { reason } => {
                Some(reason)
            }
        }
    }

    /// `vault.status`'s `sessionLock` (§4.6): no vault data, safe on the token-less passive path.
    pub fn to_status(&self, restarts: u32) -> Value {
        let (mechanism, missing): (Option<&str>, Vec<&str>) = match self {
            WatchState::Active { mechanism } => (Some(mechanism), Vec::new()),
            WatchState::Degraded {
                mechanism, missing, ..
            } => (Some(mechanism), missing.clone()),
            WatchState::Unavailable { .. } => (None, Vec::new()),
        };
        json!({
            "state": self.word(),
            "mechanism": mechanism,
            "missing": missing,
            "reason": self.reason(),
            "restarts": restarts,
        })
    }
}

/// The sink an observer delivers to.
pub type EventSink = Arc<dyn Fn(SessionEvent) + Send + Sync>;

/// A source of session events (§4.2).
pub trait SessionObserver: Send {
    /// Start delivering events to `sink`. Never blocks; returns the state actually reached.
    fn start(&mut self, sink: EventSink) -> WatchState;
    /// Re-read by `vault.status`; may change (the helper died).
    fn state(&self) -> WatchState;
    /// How many times the observer was restarted (`sessionLock.restarts`). Additive to §4.2.
    fn restarts(&self) -> u32 {
        0
    }
}

/// An observer that observes nothing and says why: Linux and Windows before their ports (§4.4), and an
/// in-process broker nobody gave an observer.
pub struct Unavailable {
    pub reason: &'static str,
}

impl SessionObserver for Unavailable {
    fn start(&mut self, _sink: EventSink) -> WatchState {
        self.state()
    }
    fn state(&self) -> WatchState {
        WatchState::Unavailable {
            reason: self.reason,
        }
    }
}

/// The reason a platform with no observer reports (§4.4 rows not built: `zbus`, `windows-sys` are not taken).
pub const SOURCE_UNAVAILABLE: &str = "source_unavailable";

// ---- the helper's line protocol (§4.3) ------------------------------------------------------------------

/// One line from the helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperLine {
    Ready {
        power: bool,
        screen_lock: bool,
        console: bool,
    },
    Event {
        kind: HelperEvent,
        seq: u64,
    },
    Alive {
        seq: u64,
    },
    /// Anything else: ignored, and never counted as a heartbeat.
    Malformed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperEvent {
    WillSleep,
    ScreenLocked,
    LeftConsole,
}

/// The longest line the broker reads from the helper; a longer one is malformed (a helper cannot make the
/// broker hold an unbounded line).
pub const HELPER_LINE_MAX: usize = 1024;

/// Parse one line (without its newline). Exactly one member per object, as §4.3 writes them.
pub fn parse_line(line: &str) -> HelperLine {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line.trim()) else {
        return HelperLine::Malformed;
    };
    if let Some(ready) = map.get("ready") {
        if map.len() != 1 {
            return HelperLine::Malformed;
        }
        let flag = |k: &str| ready.get(k).and_then(Value::as_bool);
        return match (flag("power"), flag("screen_lock"), flag("console")) {
            (Some(power), Some(screen_lock), Some(console)) => HelperLine::Ready {
                power,
                screen_lock,
                console,
            },
            _ => HelperLine::Malformed,
        };
    }
    if let Some(alive) = map.get("alive") {
        return match (map.len(), alive.as_u64()) {
            (1, Some(seq)) => HelperLine::Alive { seq },
            _ => HelperLine::Malformed,
        };
    }
    if let (Some(event), Some(seq)) = (
        map.get("event").and_then(Value::as_str),
        map.get("seq").and_then(Value::as_u64),
    ) {
        if map.len() != 2 {
            return HelperLine::Malformed;
        }
        let kind = match event {
            "will_sleep" => HelperEvent::WillSleep,
            "screen_locked" => HelperEvent::ScreenLocked,
            "left_console" => HelperEvent::LeftConsole,
            _ => return HelperLine::Malformed,
        };
        return HelperLine::Event { kind, seq };
    }
    HelperLine::Malformed
}

/// The state a `ready` line reaches (§4.3 Fallback): every source → `active`; none of the session sources
/// (outside a GUI session) → `no_gui_session`; any other gap → `source_unavailable`; nothing at all →
/// `unavailable`.
pub fn state_from_ready(power: bool, screen_lock: bool, console: bool) -> WatchState {
    let mut missing = Vec::new();
    if !power {
        missing.push("power");
    }
    if !screen_lock {
        missing.push("screen_lock");
    }
    if !console {
        missing.push("console");
    }
    let reason = if !screen_lock && !console {
        "no_gui_session"
    } else {
        SOURCE_UNAVAILABLE
    };
    match missing.len() {
        0 => WatchState::Active {
            mechanism: HELPER_MECHANISM,
        },
        3 => WatchState::Unavailable { reason },
        _ => WatchState::Degraded {
            mechanism: HELPER_MECHANISM,
            missing,
            reason,
        },
    }
}

// ---- where the helper may come from (§4.3 "Starting the helper") ------------------------------------------

/// The helper path: `<broker dir>/credmgr-session-watch`, or, in a debug build only, the path [`HELPER_ENV`]
/// names (`honour_env` is `cfg!(debug_assertions)` in the daemon; a release build ignores the variable).
pub fn helper_path(
    broker_dir: &Path,
    env_override: Option<std::ffi::OsString>,
    honour_env: bool,
) -> PathBuf {
    match env_override {
        Some(p) if honour_env => PathBuf::from(p),
        _ => broker_dir.join(HELPER_NAME),
    }
}

/// The check made before every spawn: the helper exists (`helper_missing`), is a regular file that resolves —
/// symbolic links followed — to a file directly in the broker's own directory, and is not writable by group or
/// others (`helper_untrusted`). The code-signature check against the broker's team identifier (§4.3, `34 §2`)
/// is not built: it waits for R01, as `credmgr-presence`'s does; a self-built broker checks location only
/// (§4.7). Returns the resolved path to spawn.
pub fn check_helper(path: &Path, broker_dir: &Path) -> Result<PathBuf, &'static str> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("helper_missing"),
        Err(_) => return Err("helper_untrusted"),
    };
    let dir = std::fs::canonicalize(broker_dir).map_err(|_| "helper_untrusted")?;
    if resolved.parent() != Some(dir.as_path()) {
        return Err("helper_untrusted");
    }
    let meta = std::fs::metadata(&resolved).map_err(|_| "helper_untrusted")?;
    if !meta.is_file() {
        return Err("helper_untrusted");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 || mode & 0o111 == 0 {
            return Err("helper_untrusted");
        }
    }
    Ok(resolved)
}

// ---- the supervised helper (§4.3) --------------------------------------------------------------------------

/// Timings of the supervision. The defaults are §4.3's; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct HelperConfig {
    /// The helper's heartbeat interval. Two missed (plus a quarter of one, for scheduling) count as an exit.
    pub heartbeat: Duration,
    /// How long a started helper may take to print `ready` before it counts as exited.
    pub ready_timeout: Duration,
    /// The first restart back-off; it doubles up to `backoff_max`.
    pub backoff_first: Duration,
    pub backoff_max: Duration,
}

impl Default for HelperConfig {
    fn default() -> Self {
        HelperConfig {
            heartbeat: Duration::from_secs(10),
            ready_timeout: Duration::from_secs(20),
            backoff_first: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
        }
    }
}

impl HelperConfig {
    fn silence_limit(&self) -> Duration {
        self.heartbeat * 2 + self.heartbeat / 4
    }
}

/// The reason while a started helper has not printed `ready` yet. Not one of §4.3's words: before the first
/// `ready` nothing is observed, and saying `helper_exited` would be untrue.
pub const HELPER_STARTING: &str = "helper_starting";
/// The reason after the helper exited, closed its output, went silent past SL-1, or never got ready in time.
pub const HELPER_EXITED: &str = "helper_exited";

struct Shared {
    state: WatchState,
    restarts: u32,
    stopping: bool,
    /// The running session's control channel, so `stop` can end it at once.
    session: Option<mpsc::Sender<Msg>>,
}

enum Msg {
    Line(HelperLine),
    Eof,
    Stop,
}

/// `credmgr-session-watch`, started from the broker's directory and supervised (§4.3).
pub struct HelperObserver {
    path: PathBuf,
    broker_dir: PathBuf,
    config: HelperConfig,
    shared: Arc<(Mutex<Shared>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HelperObserver {
    pub fn new(path: PathBuf, broker_dir: PathBuf, config: HelperConfig) -> Self {
        HelperObserver {
            path,
            broker_dir,
            config,
            shared: Arc::new((
                Mutex::new(Shared {
                    state: WatchState::Unavailable {
                        reason: HELPER_STARTING,
                    },
                    restarts: 0,
                    stopping: false,
                    session: None,
                }),
                Condvar::new(),
            )),
            thread: None,
        }
    }

    /// A clean stop (a broker shutting down, a test ending): the helper is killed and nothing is locked.
    pub fn stop(&mut self) {
        {
            let (lock, cv) = &*self.shared;
            let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
            s.stopping = true;
            if let Some(tx) = s.session.take() {
                let _ = tx.send(Msg::Stop);
            }
            cv.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for HelperObserver {
    fn drop(&mut self) {
        self.stop();
    }
}

impl SessionObserver for HelperObserver {
    fn start(&mut self, sink: EventSink) -> WatchState {
        if self.thread.is_some() {
            return self.state();
        }
        if let Err(reason) = check_helper(&self.path, &self.broker_dir) {
            let state = WatchState::Unavailable { reason };
            lock_shared(&self.shared).state = state.clone();
            return state;
        }
        let supervisor = Supervisor {
            path: self.path.clone(),
            broker_dir: self.broker_dir.clone(),
            config: self.config,
            shared: Arc::clone(&self.shared),
            sink,
        };
        self.thread = Some(std::thread::spawn(move || supervisor.run()));
        self.state()
    }

    fn state(&self) -> WatchState {
        lock_shared(&self.shared).state.clone()
    }

    fn restarts(&self) -> u32 {
        lock_shared(&self.shared).restarts
    }
}

fn lock_shared(shared: &Arc<(Mutex<Shared>, Condvar)>) -> std::sync::MutexGuard<'_, Shared> {
    shared.0.lock().unwrap_or_else(|e| e.into_inner())
}

struct Supervisor {
    path: PathBuf,
    broker_dir: PathBuf,
    config: HelperConfig,
    shared: Arc<(Mutex<Shared>, Condvar)>,
    sink: EventSink,
}

/// How a session ended.
enum Ended {
    Stopped,
    /// The helper is gone; `observed_for` is how long it had been `ready` (`None`: never ready).
    Exited {
        observed_for: Option<Duration>,
    },
}

impl Supervisor {
    fn run(self) {
        let mut backoff = self.config.backoff_first;
        loop {
            if lock_shared(&self.shared).stopping {
                return;
            }
            // §4.3: checked before each spawn, not only the first.
            let ended = match check_helper(&self.path, &self.broker_dir) {
                Err(reason) => {
                    self.set_state(WatchState::Unavailable { reason });
                    Ended::Exited { observed_for: None }
                }
                Ok(resolved) => self.session(&resolved),
            };
            let observed_for = match ended {
                Ended::Stopped => return,
                Ended::Exited { observed_for } => observed_for,
            };
            // A helper that stayed up past the longest back-off was healthy: the next restart is quick again.
            if observed_for.is_some_and(|d| d >= self.config.backoff_max) {
                backoff = self.config.backoff_first;
            }
            if self.wait(backoff) {
                return;
            }
            backoff = (backoff * 2).min(self.config.backoff_max);
            lock_shared(&self.shared).restarts += 1;
        }
    }

    fn set_state(&self, state: WatchState) {
        lock_shared(&self.shared).state = state;
    }

    /// Sleep `d` unless stopped first; `true` when stopped.
    fn wait(&self, d: Duration) -> bool {
        let (lock, cv) = &*self.shared;
        let deadline = Instant::now() + d;
        let mut s = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if s.stopping {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            s = cv
                .wait_timeout(s, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn session(&self, resolved: &Path) -> Ended {
        self.set_state(WatchState::Unavailable {
            reason: HELPER_STARTING,
        });
        // Nothing of the broker's goes to the helper: no arguments, an empty environment, `/` as its folder, and
        // a stdin that only ever carries `{"ack":<seq>}`.
        let spawned = Command::new(resolved)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                let reason = if e.kind() == std::io::ErrorKind::NotFound {
                    "helper_missing"
                } else {
                    HELPER_EXITED
                };
                self.set_state(WatchState::Unavailable { reason });
                return Ended::Exited { observed_for: None };
            }
        };
        let stdin = Arc::new(Mutex::new(child.stdin.take()));
        let stdout = child.stdout.take();
        let (tx, rx) = mpsc::channel();
        {
            let mut s = lock_shared(&self.shared);
            if s.stopping {
                drop(s);
                end_child(&mut child);
                return Ended::Stopped;
            }
            s.session = Some(tx.clone());
        }
        if let Some(stdout) = stdout {
            let reader_tx = tx;
            std::thread::spawn(move || read_lines(stdout, &reader_tx));
        }

        let started = Instant::now();
        let mut ready_at: Option<Instant> = None;
        let mut last_seen = started;
        let outcome = loop {
            let deadline = match ready_at {
                Some(_) => last_seen + self.config.silence_limit(),
                None => started + self.config.ready_timeout,
            };
            let msg = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(m) => m,
                // SL-1: silence past two heartbeats (or no `ready` in time) is an exit.
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    break None;
                }
            };
            match msg {
                Msg::Stop => break Some(Ended::Stopped),
                Msg::Eof => break None,
                Msg::Line(HelperLine::Malformed) => {}
                Msg::Line(HelperLine::Alive { .. }) => last_seen = Instant::now(),
                Msg::Line(HelperLine::Ready {
                    power,
                    screen_lock,
                    console,
                }) => {
                    last_seen = Instant::now();
                    ready_at.get_or_insert(last_seen);
                    self.set_state(state_from_ready(power, screen_lock, console));
                }
                Msg::Line(HelperLine::Event { kind, seq }) => {
                    last_seen = Instant::now();
                    let event = match kind {
                        HelperEvent::WillSleep => SessionEvent::WillSleep {
                            ack: Some(SleepAck {
                                seq,
                                stdin: Arc::clone(&stdin),
                            }),
                        },
                        HelperEvent::ScreenLocked => SessionEvent::ScreenLocked,
                        HelperEvent::LeftConsole => SessionEvent::LeftConsole,
                    };
                    (self.sink)(event);
                }
            }
        };
        stdin.lock().unwrap_or_else(|e| e.into_inner()).take();
        end_child(&mut child);
        let was_observing = {
            let mut s = lock_shared(&self.shared);
            s.session = None;
            s.state.observes()
        };
        // SL-2: the observer is gone and this is not a clean stop. The vault is locked before the state says
        // `helper_exited`, so whoever reads that state can rely on the lock having happened.
        if outcome.is_none() && was_observing {
            (self.sink)(SessionEvent::ObserverLost {
                reason: HELPER_EXITED,
            });
        }
        self.set_state(WatchState::Unavailable {
            reason: HELPER_EXITED,
        });
        if let Some(ended) = outcome {
            return ended;
        }
        Ended::Exited {
            observed_for: ready_at.map(|at| at.elapsed()),
        }
    }
}

fn end_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Read capped lines from the helper until EOF.
fn read_lines(stdout: impl Read, tx: &mpsc::Sender<Msg>) {
    let mut reader = BufReader::new(stdout);
    loop {
        let mut buf = Vec::new();
        let mut limited = (&mut reader).take(HELPER_LINE_MAX as u64 + 1);
        match limited.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => {
                let _ = tx.send(Msg::Eof);
                return;
            }
            Ok(_) => {}
        }
        let line = if buf.last() == Some(&b'\n') {
            buf.pop();
            match std::str::from_utf8(&buf) {
                Ok(s) => parse_line(s),
                Err(_) => HelperLine::Malformed,
            }
        } else {
            // Over the cap (or a last line with no newline): drop the rest of it.
            if buf.len() > HELPER_LINE_MAX && skip_to_newline(&mut reader).is_err() {
                let _ = tx.send(Msg::Eof);
                return;
            }
            HelperLine::Malformed
        };
        if tx.send(Msg::Line(line)).is_err() {
            return;
        }
    }
}

fn skip_to_newline(reader: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let (done, used) = {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(i) => (true, i + 1),
                None => (false, buf.len()),
            }
        };
        reader.consume(used);
        if done {
            return Ok(());
        }
    }
}

// ---- SL-3, the slept-through backstop ------------------------------------------------------------------

/// How far the wall clock may run ahead of the monotonic clock between two ticks before the gap counts as an
/// unobserved sleep (§4.3 SL-3).
pub const SLEPT_THROUGH_GAP: Duration = Duration::from_secs(90);

/// SL-3's two clocks at the previous tick. It rests on `Instant` not advancing while the machine sleeps
/// (`CLOCK_MONOTONIC` on Linux; `mach_absolute_time` on macOS) — §4.3 marks the macOS half unverified until a
/// by-hand sleep test; a wall-clock change by the user over 90 seconds also locks, which is accepted.
#[derive(Debug, Default)]
pub struct SleptThrough {
    last: Option<(SystemTime, Instant)>,
}

impl SleptThrough {
    /// One tick: `true` when the wall clock advanced more than [`SLEPT_THROUGH_GAP`] beyond the monotonic clock
    /// since the previous tick and no `will_sleep` was received in between.
    pub fn tick(&mut self, wall: SystemTime, mono: Instant, will_sleep_seen: bool) -> bool {
        let previous = self.last.replace((wall, mono));
        let Some((last_wall, last_mono)) = previous else {
            return false;
        };
        let mono_advance = mono.saturating_duration_since(last_mono);
        let Ok(wall_advance) = wall.duration_since(last_wall) else {
            return false; // the wall clock went back: not a sleep
        };
        !will_sleep_seen && wall_advance > mono_advance + SLEPT_THROUGH_GAP
    }
}

// ---- the broker's side ---------------------------------------------------------------------------------

/// What `BrokerState` keeps for session locking: the observer, the last lock's reason, and SL-3's clocks.
pub struct SessionLock {
    observer: Mutex<Option<Box<dyn SessionObserver>>>,
    last_lock: Mutex<Option<(LockReason, i64)>>,
    backstop: Mutex<SleptThrough>,
    will_sleep_seen: AtomicBool,
}

impl Default for SessionLock {
    fn default() -> Self {
        SessionLock {
            observer: Mutex::new(None),
            last_lock: Mutex::new(None),
            backstop: Mutex::new(SleptThrough::default()),
            will_sleep_seen: AtomicBool::new(false),
        }
    }
}

impl SessionLock {
    /// The observer's state; an in-process broker nobody gave one has none (`source_unavailable`).
    pub fn state(&self) -> (WatchState, u32) {
        let observer = self.observer.lock().unwrap_or_else(|e| e.into_inner());
        match observer.as_ref() {
            Some(o) => (o.state(), o.restarts()),
            None => (
                WatchState::Unavailable {
                    reason: SOURCE_UNAVAILABLE,
                },
                0,
            ),
        }
    }

    pub fn status(&self) -> Value {
        let (state, restarts) = self.state();
        state.to_status(restarts)
    }

    pub fn last_lock(&self) -> Option<(LockReason, i64)> {
        *self.last_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `vault.status`'s `lastLock` (§4.5): `null` until this broker first locked an unlocked vault.
    pub fn last_lock_status(&self) -> Value {
        match self.last_lock() {
            Some((reason, at)) => json!({ "reason": reason.as_str(), "at": at }),
            None => Value::Null,
        }
    }

    fn note_lock(&self, reason: LockReason, at: i64) {
        *self.last_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some((reason, at));
    }

    fn note_will_sleep(&self) {
        self.will_sleep_seen.store(true, Ordering::SeqCst);
    }

    /// SL-3, once per auto-lock tick.
    pub fn backstop_tick(&self, wall: SystemTime, mono: Instant) -> bool {
        let seen = self.will_sleep_seen.swap(false, Ordering::SeqCst);
        self.backstop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tick(wall, mono, seen)
    }
}

/// The sentence the doctor (and the desktop Security settings) show for a broker that cannot observe session
/// events (§4.6); `None` when it can.
pub fn doctor_sentence(state: &WatchState, idle_seconds: u32) -> Option<String> {
    let reason = match state {
        WatchState::Active { .. } => return None,
        WatchState::Degraded { reason, .. } | WatchState::Unavailable { reason } => *reason,
    };
    let minutes = (idle_seconds / 60).max(1);
    let machine = if cfg!(target_os = "macos") {
        "this Mac"
    } else {
        "this computer"
    };
    let why = match reason {
        "helper_missing" => {
            "the session watcher (credmgr-session-watch) is not installed beside the broker"
        }
        "helper_untrusted" => {
            "the session watcher beside the broker failed its check and was not started"
        }
        "helper_exited" => "the session watcher stopped; the broker is restarting it",
        HELPER_STARTING => "the session watcher has not reported ready yet",
        "no_gui_session" => "the broker is running outside a desktop session",
        _ if cfg!(target_os = "macos") => {
            "the system did not let the session watcher observe every event"
        }
        _ => "session events are not observed on this operating system yet",
    };
    let what = match state {
        WatchState::Degraded { missing, .. } => format!(
            "not on every session event (missing: {})",
            missing.join(", ")
        ),
        _ => format!("not when {machine} sleeps or its screen locks"),
    };
    Some(format!(
        "The vault will lock after {minutes} minutes of inactivity, but {what}, because {why}."
    ))
}

impl BrokerState {
    /// Lock the vault for `reason`. Recorded as `lastLock` only when the vault was unlocked (a second
    /// `vault.lock` after a sleep must not overwrite `sleep` with `owner`); a session reason also writes an audit
    /// record first, while the root key still exists to sign it.
    pub fn session_lock(&self, reason: LockReason, now: i64) {
        let was_unlocked = !self.is_locked();
        if was_unlocked && reason.audited() {
            // ADR-076: an audit write holds the request barrier, so it is never signed under a root key a
            // rotation is replacing. The callers are the observer's and the ticker's threads, never a request.
            let _barrier = self.request_barrier(false);
            self.audit_session_lock(reason, now);
            self.lock();
        } else {
            self.lock();
        }
        if was_unlocked {
            self.session.note_lock(reason, now);
        }
    }

    fn audit_session_lock(&self, reason: LockReason, now: i64) {
        use secrecy::ExposeSecret;
        let Ok(root_key) = self.reauth_root_key("audit: session lock") else {
            return;
        };
        let event = credmgr_store::audit::NewEvent {
            actor: "system:session_lock".to_string(),
            action: "vault.lock".to_string(),
            node_id: Some(credmgr_core::registry::GLOBAL_ID.to_string()),
            entry_id: None,
            decision: Some("allow".to_string()),
            detail: Some(format!("reason: {}", reason.as_str())),
            generation: None,
        };
        let year_month = credmgr_store::audit::year_month_for(now);
        let _ = credmgr_store::audit::append(
            &self.paths,
            root_key.expose_secret(),
            &year_month,
            event,
            now,
        );
    }

    /// SL-3: on the auto-lock tick, before the idle check. Returns whether it locked.
    pub fn tick_session_backstop(&self, wall: SystemTime, mono: Instant, now: i64) -> bool {
        if self.session.backstop_tick(wall, mono) {
            self.session_lock(LockReason::SleptUnobserved, now);
            return true;
        }
        false
    }

    /// `vault.status`'s `sessionLock` and `lastLock`.
    pub fn session_lock_status(&self) -> (Value, Value) {
        (self.session.status(), self.session.last_lock_status())
    }

    /// The doctor's finding (§4.6), `None` while every event is observed.
    pub fn session_lock_finding(&self) -> Option<Value> {
        let (state, restarts) = self.session.state();
        let message = doctor_sentence(&state, self.vault_idle_seconds())?;
        Some(json!({
            "kind": "session_lock",
            "state": state.word(),
            "reason": state.reason(),
            "restarts": restarts,
            "message": message,
        }))
    }
}

pub(crate) fn epoch_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The sink an observer of `state` delivers to. It holds the broker weakly: the broker owns the observer.
pub fn sink_for(state: &Arc<BrokerState>) -> EventSink {
    let weak: Weak<BrokerState> = Arc::downgrade(state);
    Arc::new(move |event: SessionEvent| {
        let Some(state) = weak.upgrade() else {
            return;
        };
        let now = epoch_now();
        match event {
            SessionEvent::WillSleep { ack } => {
                state.session.note_will_sleep();
                state.session_lock(LockReason::Sleep, now);
                // §4.2: the ack is completed only after `lock()` returned.
                if let Some(ack) = ack {
                    ack.complete();
                }
            }
            SessionEvent::ScreenLocked => state.session_lock(LockReason::ScreenLocked, now),
            SessionEvent::LeftConsole => state.session_lock(LockReason::LeftConsole, now),
            SessionEvent::ObserverLost { .. } => {
                state.session_lock(LockReason::SessionWatchLost, now)
            }
        }
    })
}

/// Give `state` its observer and start it. Returns the state reached.
pub fn install(state: &Arc<BrokerState>, mut observer: Box<dyn SessionObserver>) -> WatchState {
    let reached = observer.start(sink_for(state));
    *state
        .session
        .observer
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(observer);
    reached
}

/// The daemon's observer: the helper beside `credmgrd` on macOS; elsewhere none (`source_unavailable`), except
/// that a debug build given [`HELPER_ENV`] runs that helper on any OS (how a fake helper is tested end to end).
pub fn platform_observer() -> Box<dyn SessionObserver> {
    let override_path = if cfg!(debug_assertions) {
        std::env::var_os(HELPER_ENV)
    } else {
        None
    };
    if !cfg!(target_os = "macos") && override_path.is_none() {
        return Box::new(Unavailable {
            reason: SOURCE_UNAVAILABLE,
        });
    }
    let broker_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let Some(broker_dir) = broker_dir else {
        return Box::new(Unavailable {
            reason: "helper_missing",
        });
    };
    let path = helper_path(&broker_dir, override_path.clone(), cfg!(debug_assertions));
    // A debug override is trusted where it is (the ADR-148 rule); its own folder is the one checked.
    let allowed_dir = match override_path {
        Some(_) => path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(broker_dir.clone()),
        None => broker_dir,
    };
    Box::new(HelperObserver::new(
        path,
        allowed_dir,
        HelperConfig::default(),
    ))
}

/// `credmgrd`'s start-up: install the platform observer. Never blocks.
pub fn start_for_daemon(state: &Arc<BrokerState>) -> WatchState {
    install(state, platform_observer())
}

// ---- a fake observer, for tests ------------------------------------------------------------------------

/// A [`SessionObserver`] a test drives by hand: it delivers what the test tells it to through the real sink.
#[cfg(feature = "test-utils")]
pub mod fake {
    use super::*;

    #[derive(Default)]
    struct Inner {
        sink: Option<EventSink>,
        state: Option<WatchState>,
        restarts: u32,
    }

    /// A handle the test keeps after the observer itself has been given to the broker.
    #[derive(Clone, Default)]
    pub struct FakeHandle(Arc<Mutex<Inner>>);

    pub struct FakeObserver {
        handle: FakeHandle,
        initial: WatchState,
    }

    impl FakeObserver {
        pub fn new(initial: WatchState) -> (FakeObserver, FakeHandle) {
            let handle = FakeHandle::default();
            (
                FakeObserver {
                    handle: handle.clone(),
                    initial,
                },
                handle,
            )
        }
    }

    impl SessionObserver for FakeObserver {
        fn start(&mut self, sink: EventSink) -> WatchState {
            let mut inner = self.handle.0.lock().unwrap_or_else(|e| e.into_inner());
            inner.sink = Some(sink);
            inner.state = Some(self.initial.clone());
            self.initial.clone()
        }
        fn state(&self) -> WatchState {
            self.handle
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .state
                .clone()
                .unwrap_or(WatchState::Unavailable {
                    reason: HELPER_STARTING,
                })
        }
        fn restarts(&self) -> u32 {
            self.handle
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restarts
        }
    }

    impl FakeHandle {
        fn sink(&self) -> EventSink {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sink
                .clone()
                .expect("the fake observer was started")
        }

        /// Deliver an event through the broker's real sink.
        pub fn emit(&self, event: SessionEvent) {
            (self.sink())(event);
        }

        /// Move to `state`. Leaving `active`/`degraded` for `unavailable` reports the loss (SL-2), as the
        /// helper's supervisor does; `restarted` counts a restart.
        pub fn set_state(&self, state: WatchState, restarted: bool) {
            let lost = {
                let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
                let was = inner.state.as_ref().is_some_and(WatchState::observes);
                if restarted {
                    inner.restarts += 1;
                }
                let lost = was && !state.observes();
                inner.state = Some(state.clone());
                lost.then(|| state.reason().unwrap_or(HELPER_EXITED))
            };
            if let Some(reason) = lost {
                self.emit(SessionEvent::ObserverLost { reason });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protocol_parser_reads_each_line_kind_and_refuses_the_rest() {
        assert_eq!(
            parse_line(r#"{"ready":{"power":true,"screen_lock":false,"console":true}}"#),
            HelperLine::Ready {
                power: true,
                screen_lock: false,
                console: true
            }
        );
        assert_eq!(
            parse_line(r#"{"event":"will_sleep","seq":7}"#),
            HelperLine::Event {
                kind: HelperEvent::WillSleep,
                seq: 7
            }
        );
        assert_eq!(
            parse_line(r#"{"event":"screen_locked","seq":8}"#),
            HelperLine::Event {
                kind: HelperEvent::ScreenLocked,
                seq: 8
            }
        );
        assert_eq!(
            parse_line(r#"{"event":"left_console","seq":9}"#),
            HelperLine::Event {
                kind: HelperEvent::LeftConsole,
                seq: 9
            }
        );
        assert_eq!(parse_line(r#"{"alive":12}"#), HelperLine::Alive { seq: 12 });
        for bad in [
            "",
            "not json",
            "[]",
            r#"{"ready":{"power":true}}"#,
            r#"{"ready":{"power":true,"screen_lock":true,"console":"yes"}}"#,
            r#"{"event":"screen_unlocked","seq":1}"#,
            r#"{"event":"will_sleep"}"#,
            r#"{"event":"will_sleep","seq":-1}"#,
            r#"{"alive":"x"}"#,
            r#"{"alive":1,"extra":true}"#,
            r#"{"ack":3}"#,
        ] {
            assert_eq!(parse_line(bad), HelperLine::Malformed, "{bad}");
        }
    }

    #[test]
    fn ready_maps_to_active_degraded_or_unavailable_with_the_reason() {
        assert_eq!(
            state_from_ready(true, true, true),
            WatchState::Active {
                mechanism: HELPER_MECHANISM
            }
        );
        assert_eq!(
            state_from_ready(true, false, false),
            WatchState::Degraded {
                mechanism: HELPER_MECHANISM,
                missing: vec!["screen_lock", "console"],
                reason: "no_gui_session"
            }
        );
        assert_eq!(
            state_from_ready(false, true, true),
            WatchState::Degraded {
                mechanism: HELPER_MECHANISM,
                missing: vec!["power"],
                reason: SOURCE_UNAVAILABLE
            }
        );
        assert_eq!(
            state_from_ready(false, false, false),
            WatchState::Unavailable {
                reason: "no_gui_session"
            }
        );
    }

    #[test]
    fn the_status_object_carries_exactly_the_section_4_6_members() {
        let v = state_from_ready(true, false, false).to_status(3);
        assert_eq!(
            v,
            json!({ "state": "degraded", "mechanism": HELPER_MECHANISM, "missing": ["screen_lock", "console"],
                    "reason": "no_gui_session", "restarts": 3 })
        );
        let v = WatchState::Unavailable {
            reason: SOURCE_UNAVAILABLE,
        }
        .to_status(0);
        assert_eq!(
            v,
            json!({ "state": "unavailable", "mechanism": null, "missing": [], "reason": "source_unavailable", "restarts": 0 })
        );
    }

    #[test]
    fn a_wall_clock_jump_without_will_sleep_is_a_slept_through_gap() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mono = Instant::now();
        let mut b = SleptThrough::default();
        assert!(
            !b.tick(wall, mono, false),
            "the first tick only sets the baseline"
        );
        // An ordinary tick: both clocks moved 30 s.
        let (wall, mono) = (
            wall + Duration::from_secs(30),
            mono + Duration::from_secs(30),
        );
        assert!(!b.tick(wall, mono, false));
        // Exactly 90 s ahead is not over the line.
        let (wall, mono) = (
            wall + Duration::from_secs(120),
            mono + Duration::from_secs(30),
        );
        assert!(!b.tick(wall, mono, false));
        // Slept an hour between ticks: the monotonic clock moved 30 s, the wall clock an hour more.
        let (wall, mono) = (
            wall + Duration::from_secs(3630),
            mono + Duration::from_secs(30),
        );
        assert!(b.tick(wall, mono, false));
        // The same gap with a will_sleep seen is the observed case: the sleep already locked.
        let (wall, mono) = (
            wall + Duration::from_secs(3630),
            mono + Duration::from_secs(30),
        );
        assert!(!b.tick(wall, mono, true));
        // A wall clock set back is not a sleep.
        let (wall, mono) = (
            wall - Duration::from_secs(600),
            mono + Duration::from_secs(30),
        );
        assert!(!b.tick(wall, mono, false));
    }

    #[test]
    fn the_doctor_sentence_names_the_minutes_and_the_reason_and_is_silent_when_active() {
        assert_eq!(
            doctor_sentence(
                &WatchState::Active {
                    mechanism: HELPER_MECHANISM
                },
                900
            ),
            None
        );
        let s = doctor_sentence(
            &WatchState::Unavailable {
                reason: "helper_missing",
            },
            900,
        )
        .unwrap();
        assert!(
            s.starts_with("The vault will lock after 15 minutes of inactivity, but not when"),
            "{s}"
        );
        assert!(s.contains("credmgr-session-watch"), "{s}");
        let s = doctor_sentence(&state_from_ready(true, false, false), 300).unwrap();
        assert!(s.contains("missing: screen_lock, console"), "{s}");
        assert!(s.contains("outside a desktop session"), "{s}");
    }

    #[test]
    fn the_helper_path_ignores_the_environment_unless_told_to_honour_it() {
        let dir = Path::new("/opt/credmgr/bin");
        let env = Some(std::ffi::OsString::from("/tmp/elsewhere/helper"));
        assert_eq!(
            helper_path(dir, env.clone(), false),
            dir.join(HELPER_NAME),
            "a release build never reads the variable"
        );
        assert_eq!(
            helper_path(dir, env, true),
            PathBuf::from("/tmp/elsewhere/helper")
        );
        assert_eq!(helper_path(dir, None, true), dir.join(HELPER_NAME));
    }

    #[test]
    fn lock_reason_words_round_trip() {
        for word in [
            "sleep",
            "screen_locked",
            "left_console",
            "idle",
            "session_watch_lost",
            "slept_unobserved",
            "owner",
            "shutdown",
        ] {
            assert_eq!(
                LockReason::from_word(word).map(LockReason::as_str),
                Some(word)
            );
        }
        assert_eq!(LockReason::from_word("screen locked"), None);
    }
}
