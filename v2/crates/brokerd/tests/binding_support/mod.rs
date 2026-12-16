//! A process table the binding tests write (`30_TOKENS_AND_AGENT_SCOPE.md` §4.3, B-1…B-6): processes with chosen
//! pids, start times, parents, owners, executables, argv\[1\] and session leaders, so I-37 and I-38 can start, exec
//! and end processes without touching the machine's own. Installed into a broker with
//! [`install`]; [`send_as`] presents a request from one of its processes through the real server wiring.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::Value;

use credmgr_brokerd::binding::BindingEnv;
use credmgr_brokerd::protocol::{OpError, Request};
use credmgr_brokerd::server;
use credmgr_brokerd::state::BrokerState;
use credmgr_ipc::{OwnerId, PeerIdentity, ProcRef, ProcStart, ProcessTable};

/// The account every process here runs as, unless a test says otherwise.
pub const OWNER: u32 = 501;
/// The trusted `credmgr` (B-5).
pub const CLI: &str = "/opt/credmgr-test/credmgr";
pub const ZSH: &str = "/bin/zsh";
pub const BASH: &str = "/bin/bash";
pub const TERMINAL: &str = "/Applications/Terminal.app/Contents/MacOS/Terminal";
pub const NODE: &str = "/usr/local/bin/node";

#[derive(Clone, Debug)]
struct Proc {
    start: u64,
    parent: u32,
    owner: u32,
    exe: PathBuf,
    arg1: Option<String>,
    sid: u32,
}

/// The table. Pid 1 is always there; every other process is one a test started.
#[derive(Debug)]
pub struct FakeTable {
    procs: Mutex<HashMap<u32, Proc>>,
    next_start: Mutex<u64>,
}

impl FakeTable {
    pub fn new() -> Arc<FakeTable> {
        let t = FakeTable {
            procs: Mutex::new(HashMap::new()),
            next_start: Mutex::new(10),
        };
        t.procs.lock().unwrap().insert(
            1,
            Proc {
                start: 1,
                parent: 0,
                owner: 0,
                exe: PathBuf::from("/sbin/launchd"),
                arg1: None,
                sid: 1,
            },
        );
        Arc::new(t)
    }

    fn fresh_start(&self) -> u64 {
        let mut n = self.next_start.lock().unwrap();
        *n += 1;
        *n
    }

    /// Start `pid` under `parent`, running `exe`, in its parent's session (or its own when `parent` is 1).
    pub fn spawn(&self, pid: u32, parent: u32, exe: &str) -> ProcRef {
        let sid = self.procs.lock().unwrap().get(&parent).map_or(pid, |p| {
            if parent == 1 {
                pid
            } else {
                p.sid
            }
        });
        let start = self.fresh_start();
        self.procs.lock().unwrap().insert(
            pid,
            Proc {
                start,
                parent,
                owner: OWNER,
                exe: PathBuf::from(exe),
                arg1: None,
                sid,
            },
        );
        self.r(pid)
    }

    /// `pid` becomes the leader of a new session (`setsid`).
    pub fn setsid(&self, pid: u32) {
        self.procs.lock().unwrap().get_mut(&pid).unwrap().sid = pid;
    }

    pub fn set_arg1(&self, pid: u32, arg1: Option<&str>) {
        self.procs.lock().unwrap().get_mut(&pid).unwrap().arg1 = arg1.map(str::to_string);
    }

    pub fn set_owner(&self, pid: u32, owner: u32) {
        self.procs.lock().unwrap().get_mut(&pid).unwrap().owner = owner;
    }

    /// `pid` ends; its children are re-parented to pid 1, as the kernel does.
    pub fn exit(&self, pid: u32) {
        let mut procs = self.procs.lock().unwrap();
        procs.remove(&pid);
        for p in procs.values_mut() {
            if p.parent == pid {
                p.parent = 1;
            }
        }
    }

    /// `pid` calls `exec`: same pid, same start, another executable.
    pub fn exec(&self, pid: u32, exe: &str) {
        self.procs.lock().unwrap().get_mut(&pid).unwrap().exe = PathBuf::from(exe);
    }

    /// `pid` ends and a new process takes its number.
    pub fn reuse(&self, pid: u32, parent: u32, exe: &str) -> ProcRef {
        self.exit(pid);
        self.spawn(pid, parent, exe)
    }

    pub fn r(&self, pid: u32) -> ProcRef {
        ProcRef {
            pid,
            start: ProcStart::for_test(self.procs.lock().unwrap()[&pid].start),
        }
    }

    /// `pid` as the broker sees it on a connection, in `cwd`.
    pub fn peer(&self, pid: u32, cwd: Option<&str>) -> PeerIdentity {
        PeerIdentity::for_test_started(OwnerId::for_test(OWNER), pid, self.r(pid).start, cwd)
    }

    fn live(&self, p: ProcRef) -> Option<Proc> {
        let procs = self.procs.lock().unwrap();
        let found = procs.get(&p.pid)?;
        (ProcStart::for_test(found.start) == p.start).then(|| found.clone())
    }
}

impl ProcessTable for FakeTable {
    fn start_of(&self, pid: u32) -> Option<ProcStart> {
        self.procs
            .lock()
            .unwrap()
            .get(&pid)
            .map(|p| ProcStart::for_test(p.start))
    }

    fn parent_of(&self, p: ProcRef) -> Option<ProcRef> {
        let parent = self.live(p)?.parent;
        let start = self.start_of(parent)?;
        Some(ProcRef { pid: parent, start })
    }

    fn owner_of(&self, p: ProcRef) -> Option<OwnerId> {
        self.live(p).map(|x| OwnerId::for_test(x.owner))
    }

    fn exe_path(&self, p: ProcRef) -> Option<PathBuf> {
        self.live(p).map(|x| x.exe)
    }

    fn exe_name(&self, p: ProcRef) -> Option<String> {
        self.live(p)
            .and_then(|x| x.exe.file_name().map(|n| n.to_string_lossy().into_owned()))
    }

    fn arg1(&self, p: ProcRef) -> Option<String> {
        self.live(p).and_then(|x| x.arg1)
    }

    fn session_leader(&self, p: ProcRef) -> Option<ProcRef> {
        let sid = self.live(p)?.sid;
        let start = self.start_of(sid)?;
        Some(ProcRef { pid: sid, start })
    }
}

/// Install `table` as the broker's process table, with zsh and bash as the shells `/etc/shells` lists and
/// [`CLI`] as the trusted `credmgr`.
pub fn install(state: &BrokerState, table: &Arc<FakeTable>) {
    install_with_shells(state, table, &[ZSH, BASH]);
}

pub fn install_with_shells(state: &BrokerState, table: &Arc<FakeTable>, shells: &[&str]) {
    let table: Arc<dyn ProcessTable> = Arc::clone(table) as Arc<dyn ProcessTable>;
    state.tokens.set_binding_env_for_test(BindingEnv {
        table,
        shells: shells.iter().map(PathBuf::from).collect::<HashSet<_>>(),
        trusted_cli: [PathBuf::from(CLI)].into_iter().collect(),
        home: Some(PathBuf::from("/Users/test")),
    });
}

/// A request from `peer`, through `server::handle_request_at` (scope, binding, B-6 and dispatch).
pub fn send_as(
    state: &Arc<BrokerState>,
    peer: &PeerIdentity,
    token: Option<&str>,
    now: i64,
    op: &str,
    params: Value,
) -> Result<Value, OpError> {
    let request = Request {
        id: "r".to_string(),
        op: op.to_string(),
        token: token.map(str::to_string),
        params,
    };
    server::handle_request_at(state, peer, &request, now, Instant::now()).0
}

/// The usual desk: a terminal app, its login shell (a session leader), and nothing else yet.
///
/// | pid | process                 |
/// |-----|-------------------------|
/// | 100 | Terminal                |
/// | 200 | zsh (session leader)    |
pub fn desk() -> Arc<FakeTable> {
    let t = FakeTable::new();
    t.spawn(100, 1, TERMINAL);
    t.spawn(200, 100, ZSH);
    t.setsid(200);
    t
}
