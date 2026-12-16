<!-- artifact-hardened: NOT HARDENED — build design for register row X03, first draft 2026-11-30 on lane/w2-x03-design from 11f4b13; not yet adversarially reviewed; ADR-182 accepted 2026-11-30 (Q-1 to Q-9 as recommended); PR-1 to PR-7 built; macOS LOCAL_PEERPID (Q-6) not yet measured. -->

# The `credmgr-ipc` crate — build design (X03)

## Status

**What this is.** The build design for register row X03: one crate, `credmgr-ipc`, that replaces the three hand-copied
client transports and the broker's listener, and hides Unix-only peer identity behind an opaque `OwnerId`. The
contract is `28_IPC_AND_PEER_IDENTITY.md`; the owner answered its three questions on 2026-11-30 (D24, "all rec": Q-1
no Windows pipe code before 2.0.0, Q-2 the client checks the server in two steps, Q-3 the four step-6 changes). This
document does not restate doc 28. It records what the tree holds today, read line by line; fixes the Rust API; corrects
doc 28 where the code or a later decision disagrees; and cuts the work into pull requests that each merge alone.

**Decides.** (1) `credmgr-ipc` depends on `std`, `libc` (Unix only) and `zeroize`, and on no other crate, ours or
outside, so it can land before or after X04. (2) `OwnerId`, `PeerIdentity` and `Endpoint` are opaque: no uid, SID,
path or handle type crosses the crate's API, and only the listener can make a `PeerIdentity` outside tests. (3) A new
broker-lifetime lock, `run/broker.lock`, replaces doc 28's claim that the rotation lock stops two brokers (it does
not). (4) Windows compiles in 2.0.0 and refuses at run time; the 2.1 pipe module uses our own `extern "system"`
declarations, not `windows-sys` (decision 29, the absorb rule; ADR-181 is reserved for it). (5) Eight pull requests,
in §7.

**Left open.** Nine questions in §9, each with a recommended answer.

**Labels.** VERIFIED means read in the tree at `11f4b13` or measured in this session; ASSUMED means not checked. A
design statement ("the listener does X") is a decision, not a claim, and carries no label.

Register rows: **X03** (this crate), **M01** (doc 28), **X05** (the Windows compile leg), **S28** (the client checks
the server). ADR: **ADR-182**, accepted 2026-11-30 with the recommended answers to Q-1 to Q-9 (§9). **PR-1 to
PR-7 are built** (§7.2 to §7.8); what is left is §9 Q-6's macOS measurement and the 2.1 pipe (§6.4). PR-6's first test, `the_client_end_reports_the_listening_process`, passes on Linux;
it has not been run on macOS, so whether `LOCAL_PEERPID` reports the listener there is still unmeasured, and §9 Q-6
applies if that test fails on a macOS runner. The executable check is wired on every Unix target and fails closed.

## 1. Scope

In scope: the endpoint, framing, the listener, the client, peer identity and the process table; the broker, CLI, MCP
server and desktop shell moving onto the crate; the Windows compile-only state; the security of this layer. Out of
scope: the folder rules themselves (X04, `28_IPC_AND_PEER_IDENTITY.md §4.4`), scope decisions taken from the peer
(`30_TOKENS_AND_AGENT_SCOPE.md`), the code-signature form of the server check (IPC-9, after R01), and the Windows pipe
implementation (2.1).

## 2. Today in code — the inventory

Every line in this section is VERIFIED by reading at `11f4b13` unless it says otherwise.

### 2.1 The three client transports

| | CLI `crates/cli/src/transport.rs` | MCP `crates/mcp/src/transport.rs` | Shell `apps/desktop/src-tauri/src/transport.rs` |
|---|---|---|---|
| Size | 79 lines | 179 lines | 278 lines |
| Socket path | `socket_path()` `:44-46`: `VaultPaths::default_location().run_socket()` | same, `:55-57` | `vault_paths::resolve_socket_path()` (`vault_paths.rs:202`), the shell's own copy of the folder rules, MAS branch included |
| Platform gate | none: `std::os::unix::net::UnixStream::connect` at `:63-64` | none: `:130-131` | `#[cfg(unix)]` `:67-124`; `#[cfg(not(unix))]` returns `platform_unsupported` `:126-138` |
| Request id | constant `"1"` (`:68`) | constant `"1"` (`:136`) | counter `NEXT_REQUEST_ID` (`:44-48`) |
| Echo check | none | none | `interpret_audited`: the echo must be the id sent or `"?"` |
| Read timeout | none | none | 30 s (`READ_TIMEOUT`, `:39`), set at `:97-99` |
| Write timeout | none | none | none |
| Reply buffer | `String`, no cap, not wiped (`:71-72`) | same (`:139-140`) | `Zeroizing<String>` (`:116`), no cap |
| Request write | `writeln!(writer, "{request}")` from a `serde_json::Value` | same | same |
| Errors | `TransportError {Connect, Io, Malformed}` (`:14-21`) | the same plus `Config` (`:23-31`) | `BridgeError`; the connect message names the socket path (`:91-96`) |
| Token | the caller's | only `CREDMGR_AGENT_TOKEN`, refused unless it starts `cma_` (`:78-97`) | the caller's |

The MCP file says it is "deliberately duplicated" (`:6-13`). Its crate uses `credmgr-store` for one thing,
`VaultPaths` (`transport.rs:21`). The MCP server is a library inside `credmgr` (`credmgr mcp`), not a binary of its own
(`crates/mcp/Cargo.toml:10-11`, `crates/cli/Cargo.toml:27`).

### 2.2 The other socket code

- **The listener**, `server::run` (`crates/brokerd/src/server.rs:974-1016`): `socket_path.exists()` (follows a
  symlink), then a connect test that refuses with `AddrInUse`, then `remove_file`, then `secure_socket_dir`
  (`:961-968`, a `set_permissions` that follows a symlink), `bind`, `chmod 0600` (`:994-997`), the auto-lock thread,
  and `for incoming in listener.incoming() { let stream = incoming?; … }`, one thread per connection. **An accept error
  ends `run`**, and `main.rs:225-238` then exits `io_error`; under launchd's `KeepAlive` the broker restarts locked.
- **The connection**, `serve_connection` (`server.rs:421-524`): identify (`:423`), the owner gate (`:434`), then the
  read loop with `read_request_line` (`:545-563`) under `REQUEST_LINE_MAX` (`:529`).
- **The start probe**, `broker_is_serving` (`crates/brokerd/src/main.rs:84-86`): `exists() && connect().is_ok()`,
  ungated; used at `:158` to leave rotation recovery to a broker that already serves.
- **The restore probe**, `restore_refusal` (`crates/cli/src/main.rs:2712-2723`): a connect test on two sockets
  (`:2585-2588`), ungated (`:2722`).
- **`interprocess = "2"`** is declared in `crates/brokerd/Cargo.toml:55` and used by no source file (grep).
- **Tests.** 18 test files use Unix sockets directly. 11 host a broker inside the test process with
  `credmgr_brokerd::server::run`: 10 under `crates/cli/tests`, which then run the real `credmgr` as a child, and
  `crates/brokerd/tests/durable_vault.rs:1440-1449`. `crates/cli/tests/code_not_on_argv.rs:39` binds a stand-in
  listener for a `credmgr` child; the shell's `tests/common/mod.rs:69` runs a fake broker on a `UnixListener` in the
  test process.

### 2.3 Peer identity

`crates/brokerd/src/peer.rs` (343 lines, `#![allow(unsafe_code)]` at `:9`). `PeerInfo { uid: u32, pid: i32, cwd:
Option<String> }` (`:16-23`). macOS (`:41-87`): `LOCAL_PEERCRED` for the uid, `LOCAL_PEERPID` for the pid,
`proc_pidinfo(PROC_PIDVNODEPATHINFO)` for the working folder, strict UTF-8 (`:94-126`). Linux (`:179-202`):
`SO_PEERCRED`, and `/proc/<pid>/cwd`, lossy (`:204-208`). `owning_uid()` is `getuid()` (`:223-226`). `describe`
(`:253-299`) walks up to `MAX_ANCESTORS = 32` parents for the Touch ID dialog's "who asked" line.

Who reads it: the owner gate `peer_is_owner` (`server.rs:413-415`); the auth backoff and rate limiter, keyed by
`peer_info.uid` (`server.rs:705`, `:772-799`, `:814`; maps at `auth_backoff.rs:30`, `rate_limit.rs:18`); scope
resolution, through `peer.cwd` (`scope.rs:9`, `:143`, `:176`), which is also K-6's project-login folder rule
(`30_TOKENS_AND_AGENT_SCOPE.md §3.6`). The audit record does not carry the uid (`server.rs:45-54`). 52 `PeerInfo {`
literals sit in 21 files under `crates/brokerd/tests` and 8 in `src`; `adr174_k6.rs` builds its peers through
`tests/common/mod.rs:93-94`.

### 2.4 Framing

Newline-delimited JSON, one reply per request, as `10_API_AND_MCP.md §1.1` and `28_IPC_AND_PEER_IDENTITY.md §7` state.
The server caps a request line at 128 MiB including the LF and wipes the buffer between requests (ADR-156, K-10 (a));
an over-long line is answered once with `id: "?"` and the connection is closed (`server.rs:452-466`). A final line
without an LF before EOF is read as a request (`read_request_line`, `:545-563`). No client caps a reply.

### 2.5 Socket path checks

`crates/store/src/paths.rs` defines `SOCKET_PATH_MAX = 103` (`:446`) and `socket_path_fits` (`:507-510`); nothing
outside that file calls either (grep). No caller checks the length before `bind` or `connect`, so a vault folder with a
long path fails at `bind` with the standard library's "path must be shorter than SUN_LEN" (ASSUMED, from the std source
as remembered), and the client says "is it running?". Neither side checks who owns the run folder or the vault folder.

### 2.6 Where doc 28 no longer matches

1. **L-4 is wrong** (`28_IPC_AND_PEER_IDENTITY.md §9.2`). The per-vault `flock` is taken only across a root-key
   rotation, its recovery and the machine-lock re-wraps (`state/rotate/vault_lock.rs`; acquired at
   `state/rotate.rs:432`, `:569` and `state/machine_lock.rs:1618`, `:1678`), not for the broker's
   life. Two brokers that start at once over a stale socket can both pass the connect test and both
   `remove_file`; the second removes the first's fresh socket and binds its own, leaving the first serving an
   unlinked inode (VERIFIED by reading the order at `server.rs:975-992`; the race itself is reasoned, not
   reproduced). §4.4 fixes it.
2. **`windows-sys` is out.** Doc 28 §6.3 recommends `windows-sys`; the absorb rule (decision 29, ADR-181 reserved)
   replaces `interprocess` with our own code and adds no outside dependency. §6.4.
3. **The broker library fails to compile for Windows in six more places** than doc 28 lists: the ops modules call
   `crate::server::record_item_event` (`ops/alias.rs:559`, `ops/merge_ops.rs:702`, `:714`, `ops/move_ops.rs:159`,
   `:171`, `:183`), and `server` is `#[cfg(unix)]` (`lib.rs:25`). §6.1.
4. **S-1's open fact is half answered.** On Linux, `SO_PEERCRED` read on the connecting end reports the process that
   called `listen()`; after a fork between `bind` and `listen` it is the child that listened (VERIFIED, a Python
   experiment on Linux 6.18 in this session). macOS is not measured (ASSUMED: `LOCAL_PEERCRED` holds the credentials
   cached at `listen()`; what `LOCAL_PEERPID` reports on the connecting end is unknown). §8.4.
5. **`OwnerId::from_uid` has no production caller**: the audit actor carries no uid (`server.rs:45-54`). §4.2.
6. **`16_CROSS_PLATFORM.md §5`** said a Windows build of `credmgrd` "compiles with no listener in it"; it did not
   compile at all (§6.1). Corrected there with PR-7.

## 3. The crate

### 3.1 Layout

```text
crates/ipc/
  Cargo.toml          name = "credmgr-ipc"; lints: unsafe_code = "deny" (sys/ allows it), like brokerd
  src/lib.rs          re-exports; #[cfg(not(any(unix, windows)))] compile_error!
  src/endpoint.rs     Endpoint, SOCKET_PATH_MAX, RUN_DIR, SOCKET_NAME
  src/owner.rs        OwnerId
  src/peer.rs         PeerIdentity, ProcStart, ProcRef, Refusal
  src/process.rs      ProcessTable, SystemProcessTable                       (PR-2)
  src/describe.rs     describe(&dyn ProcessTable, &PeerIdentity) -> String
  src/framing.rs      REQUEST_LINE_MAX, RESPONSE_LINE_MAX, LineRead, read_line_capped
  src/lock.rs         BrokerLock                                              (PR-6)
  src/listener.rs     ListenerOptions, Listener, Incoming, Connection
  src/client.rs       ClientOptions, round_trip, broker_is_serving, next_request_id, check_echo, trust (PR-6)
  src/error.rs        IpcError
  src/sys/mod.rs      the only module with unsafe; one file per target below
  src/sys/unix.rs     shared Unix: getuid, sockets, lstat checks
  src/sys/macos.rs    LOCAL_PEERCRED, LOCAL_PEERPID, proc_pidinfo, proc_pidpath
  src/sys/linux.rs    SO_PEERCRED, /proc
  src/sys/windows.rs  2.0.0: every function returns IpcError::Unsupported; 2.1: the pipe (§6.4)
  tests/              endpoint, framing, listener, peer, client, policy (doc 28 §14), windows (2.1)
```

### 3.2 Dependencies

| Dependency | Why | New to a lockfile? |
|---|---|---|
| `std` | everything | — |
| `libc` (`cfg(unix)` only) | the credential and process calls, as `brokerd` uses today | no: in both lockfiles (VERIFIED; desktop lock `0.2.189`) |
| `zeroize` | request and reply buffers (F-5) | no: in both lockfiles (VERIFIED; desktop lock `1.8.2`) |

No dependency on `credmgr-core`, `credmgr-store` or `credmgr-paths`: callers pass the vault folder to
`Endpoint::for_vault_dir`. Doc 28 §4.1's `Endpoint::for_default_vault()` is dropped; it was the only edge to
`credmgr-paths`. So X03 does not wait for X04 (the register's "X04 needs X03" ordering is a preference, not a need), and
X04 later changes only where callers get the folder. Removing `interprocess` from `brokerd` drops `interprocess`,
`doctest-file`, `recvmsg` and `widestring` from `Cargo.lock`; `windows-sys 0.61.2` stays, pulled by `errno` (VERIFIED in
`Cargo.lock`).

Feature `test-utils` (the name `brokerd` already uses for its own test helpers, `crates/brokerd/Cargo.toml`) enables
`OwnerId::for_test` and `PeerIdentity::for_test`. Resolver 2 (VERIFIED, `v2/Cargo.toml:2`) keeps a dev-dependency's
features out of a normal build, so a release binary never has them; `policy.rs` also fails if any `[dependencies]`
table (not `[dev-dependencies]`) names `credmgr-ipc` with `test-utils`.

### 3.3 Rules

Doc 28's R-C1 (no crypto, JSON or async), R-C2 (`unsafe` only in `sys/`), R-C3 (the workspace MSRV, 1.89 after X01)
and R-C4 (no socket code outside the crate) hold. Two more:

- **R-C5. Nothing platform-shaped in the API.** No `u32` uid, `RawFd`, `UnixStream`, `PathBuf`-as-endpoint, SID or
  `HANDLE` appears in a public signature. `policy.rs` scans `src/` outside `sys/` for `std::os::`, `libc::` and
  `RawFd`.
- **R-C6. No permissive arm.** FC-3 of `28_IPC_AND_PEER_IDENTITY.md §9.1`, checked by the same scan and by
  `tools/check_platform_stubs.py` (`32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.2`).

## 4. The API

Signatures are the target after PR-6; where an earlier PR has a narrower form, the PR in §7 says so.

### 4.1 Endpoint

```rust
/// Where the broker for one vault listens. Opaque: Unix a socket path, Windows (2.1) a pipe name.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint(sys::EndpointRepr);

pub const RUN_DIR: &str = "run";
pub const SOCKET_NAME: &str = "broker.sock";
/// Longest socket path `bind` and `connect` accept: 103 on macOS, 107 on Linux (sun_path less its NUL).
#[cfg(unix)]
pub const SOCKET_PATH_MAX: usize = sys::SOCKET_PATH_MAX;

impl Endpoint {
    /// `<vault_dir>/run/broker.sock`, used as given (E-1, E-3). `PathTooLong` when it exceeds
    /// `SOCKET_PATH_MAX` (E-2; from PR-6). Windows 2.0.0: `Unsupported`.
    pub fn for_vault_dir(vault_dir: &std::path::Path) -> Result<Endpoint, IpcError>;
    /// "unix socket" or "named pipe": what the diagnostic log may say (ADR-159 logs no paths).
    pub fn kind(&self) -> &'static str;
}
/// For messages to the person: the socket path or the pipe name.
impl std::fmt::Display for Endpoint { /* … */ }
impl std::fmt::Debug for Endpoint { /* the kind only */ }
```

The store's `SOCKET_PATH_MAX` and `socket_path_fits` (`paths.rs:446`, `:507-510`) and the MAS fit test
(`paths.rs:735-754`) move here in PR-6; until X04, `paths.rs` keeps a copy and a test asserts the two constants agree on
macOS.

### 4.2 Owner and process identity

```rust
/// The account a process runs as. Equality and hashing only: no getter, no Display; Debug prints `OwnerId(..)`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OwnerId(sys::OwnerRepr);           // Unix: the uid. Windows (2.1): the user SID's bytes.

impl OwnerId {
    /// The calling process's owner. Unix: `getuid()`, never fails. Windows 2.0.0: `Unsupported`.
    pub fn current() -> Result<OwnerId, IpcError>;
    /// Tests only: a distinct owner per `n` (Unix: uid `n`).
    #[cfg(feature = "test-utils")]
    pub fn for_test(n: u32) -> OwnerId;
}

/// When a process started (PR-2). Equality only. Defeats pid reuse.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcStart(sys::StartRepr);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcRef { pub pid: u32, pub start: ProcStart }

/// What the broker knows about a connected process before it reads a byte. Fields are private: outside tests,
/// only `Incoming::identify` makes one, so no code in the broker can construct an identity it did not observe.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerIdentity { owner: OwnerId, pid: u32, start: Option<ProcStart>, cwd: Option<String> }

impl PeerIdentity {
    pub fn owner(&self) -> &OwnerId;
    /// 0 when the OS gives no pid (a peer in another pid namespace on Linux).
    pub fn pid(&self) -> u32;
    /// `None` before PR-2, when the lookup fails, or when the process started after the connection (I-3a).
    pub fn start(&self) -> Option<ProcStart>;
    pub fn proc_ref(&self) -> Option<ProcRef>;
    /// Best effort, never proof (AR-5). macOS strict UTF-8, Linux lossy (I-4); always `None` on Windows (W-4).
    pub fn cwd(&self) -> Option<&str>;
    #[cfg(feature = "test-utils")]
    pub fn for_test(owner: OwnerId, pid: u32, cwd: Option<&str>) -> PeerIdentity;
}
/// Prints the owner redacted, the pid, and whether a cwd is known; never the folder (ADR-159).
impl std::fmt::Debug for PeerIdentity { /* … */ }
```

`ProcessTable` and `SystemProcessTable` are doc 28 §6.1's, unchanged, and land in PR-2. One rule is added there:
**I-3a.** The start time read after `accept` must not be later than the moment of `accept` (macOS compares wall-clock
`pbi_start_tvsec/_tvusec`; Linux compares field 22 of `/proc/<pid>/stat` with boot-relative ticks). A later start means
the peer exited and its pid was reused before the lookup; `start` and `cwd` are then `None`, which K-6 already treats as
"not inside a project folder" (`30_TOKENS_AND_AGENT_SCOPE.md §3.6`).

`pid` changes from `i32` to `u32`. A pid of 0 or less from the OS is stored as 0 and makes `start` and `cwd` `None`.

### 4.3 Framing

```rust
pub const REQUEST_LINE_MAX: usize = 128 * 1024 * 1024;   // LF included; K-10 (a), unchanged
pub const RESPONSE_LINE_MAX: usize = 256 * 1024 * 1024;  // F-4, client side, from PR-6

#[derive(Debug, PartialEq, Eq)]
pub enum LineRead { Eof, Line, TooLong }

/// Today's `read_request_line` (`server.rs:545-563`), moved byte for byte.
pub fn read_line_capped<R: std::io::BufRead>(reader: &mut R, buf: &mut Vec<u8>, limit: usize)
    -> std::io::Result<LineRead>;
```

The JSON half (the `id: "?"` answers of doc 28 §7 F-2) stays in `server.rs`.

### 4.4 The broker lock and the listener

```rust
/// Held for the broker's life (PR-6). One broker per vault, whatever order two of them start in.
pub struct BrokerLock { /* run/broker.lock, open and exclusively locked */ }

impl BrokerLock {
    /// Checks the vault folder and the run folder (§8.1 P-1…P-3), creates the run folder 0700 if missing, opens
    /// `run/broker.lock` (no-follow, 0600), and takes `File::try_lock`, retrying every 50 ms for up to `wait`.
    /// Still held by another process at the deadline: `AlreadyServing`. Windows 2.0.0: `Unsupported`.
    pub fn acquire(endpoint: &Endpoint, wait: std::time::Duration) -> Result<BrokerLock, IpcError>;
}

pub struct ListenerOptions {
    /// A connection that has not delivered one complete line within this time of starting to read it is closed.
    /// A deadline per line, not a per-read timeout (§8.5). The broker is not timed while it works on a request.
    pub idle_timeout: Option<std::time::Duration>,
    /// A reply that cannot be written within this time is dropped and the connection closed.
    pub write_timeout: Option<std::time::Duration>,
    /// At most this many accepted connections at once; at the limit, `accept` waits for one to close.
    pub max_connections: Option<usize>,
}
impl ListenerOptions {
    /// PR-1's zero-change setting: no limit of any kind, as today.
    pub fn unlimited() -> ListenerOptions;
}
/// The PR-6 setting: 10 min (accepted, doc 28 Q-3), 60 s and 128 (§9 Q-2).
impl Default for ListenerOptions { /* … */ }

pub struct Listener { /* the bound socket, the BrokerLock, the connection count */ }

impl Listener {
    /// Unix: with the lock held, removes whatever non-directory sits at the socket path, binds at a temporary
    /// name beside it, sets 0600 and renames it into place, never touching the umask (L-3, amended 2026-12-04). A connect test first refuses with `AlreadyServing` if a
    /// broker that takes no lock (rc.3 and older) still answers. Windows (2.1): W-1, W-2.
    pub fn bind(endpoint: &Endpoint, lock: BrokerLock, opts: ListenerOptions) -> Result<Listener, IpcError>;
    /// Blocking. Retries EINTR and ECONNABORTED; on EMFILE, ENFILE, ENOBUFS or ENOMEM it waits 100 ms and retries
    /// rather than returning (§8.5). Any other error is returned and ends the broker, as today.
    pub fn accept(&self) -> Result<Incoming, IpcError>;
}

/// An accepted connection that has not been identified. It has no read or write method: identification comes
/// before any byte (I-1), by type.
pub struct Incoming { /* … */ }

impl Incoming {
    /// Reads the peer's credentials (I-1, I-3, I-3a, I-4) and compares the owner (I-2). On refusal the connection is
    /// already closed with no byte read or written, and the caller logs the `Refusal`.
    pub fn identify(self, broker_owner: &OwnerId) -> Result<Connection, Refusal>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal { Unidentified, NotOwner }

pub struct Connection { /* stream, peer, deadlines, the slot it holds */ }

impl Connection {
    pub fn peer(&self) -> &PeerIdentity;
    /// One request line, at most REQUEST_LINE_MAX, into a buffer the caller wipes. A missed idle deadline is
    /// `Err` of kind `TimedOut`.
    pub fn read_request(&mut self, buf: &mut zeroize::Zeroizing<Vec<u8>>) -> std::io::Result<LineRead>;
    /// Writes `line` and an LF in one `write_all`, under `write_timeout`.
    pub fn write_reply(&mut self, line: &[u8]) -> std::io::Result<()>;
}
```

Threads stay as today: the broker's loop calls `accept` and spawns one thread per `Incoming`, which calls `identify`
there, so a slow credential lookup never stalls `accept`. The thread model, the owner gate's place and the log lines are
unchanged.

### 4.5 The client

```rust
pub struct ClientOptions {
    /// None: wait for ever (CLI and MCP, as today). The shell passes 30 s (today's READ_TIMEOUT).
    pub read_timeout: Option<std::time::Duration>,
    /// From PR-6: 30 s for every client (§9 Q-4). A broker that does not take a request in 30 s is wedged.
    pub write_timeout: Option<std::time::Duration>,
    /// From PR-6: further executables accepted as the broker (§4.5.1). The shell passes the one its launch agent
    /// starts (`login_agent::locate_daemon()`); the CLI passes nothing.
    pub also_trust: Vec<std::path::PathBuf>,
}

/// One round trip: connect, check the server (§4.5.1, from PR-6), write `request_line` and an LF, read one line
/// of at most RESPONSE_LINE_MAX, close. Refuses a `request_line` that contains an LF (`NewlineInRequest`), so a
/// caller can never frame two requests as one. Checks nothing about the content.
pub fn round_trip(endpoint: &Endpoint, request_line: &[u8], opts: &ClientOptions)
    -> Result<zeroize::Zeroizing<Vec<u8>>, IpcError>;

/// Whether a broker serves `endpoint`: a connect succeeds, or (from PR-6) `run/broker.lock` is held. `Err` only
/// for a mechanism this target lacks; callers treat `Err` as "refuse", never as "not serving".
pub fn broker_is_serving(endpoint: &Endpoint) -> Result<bool, IpcError>;

/// F-3: decimal, monotonic per process, from 1.
pub fn next_request_id() -> String;
/// F-3: the reply's `id` must be the one sent or "?". The caller extracts it; the crate parses no JSON.
pub fn check_echo(sent: &str, got: &str) -> bool;
```

Callers serialise the request with `serde_json::to_writer` into a `Zeroizing<Vec<u8>>` and parse the reply from the
returned buffer, so the CLI and MCP gain what the shell already does (F-5). The lock probe in `broker_is_serving` takes
`try_lock_shared` and drops it at once; a broker starting in that instant retries for its `wait` (2 s) and is not
refused by the probe.

#### 4.5.1 The server check (IPC-9a; S28 step 1; from PR-6)

After `connect` and before writing a byte, `round_trip` reads the server's credentials from its own end of the socket
(S-1) and accepts the server only if all hold:

1. **Owner.** The server's owner equals `OwnerId::current()`.
2. **Executable.** The server's `exe_path` (`proc_pidpath`; `/proc/<pid>/exe`) equals one of, each canonicalised when
   the check runs and dropped if that fails: `credmgrd` beside the client's own canonicalised executable;
   `/Applications/CredMgr.app/Contents/MacOS/credmgrd` on macOS; each path in `also_trust`. A debug build also accepts
   the path in `CREDMGR_BROKER_PATH`, and a server whose pid is the client's own (an in-process test fake); a release
   build ignores both, the rule `crates/keystore/src/secure_enclave.rs:104-113` applies to `CREDMGR_PRESENCE_HELPER`.
3. **Readable.** Any credential or path that cannot be read refuses.

A refusal is `ForeignServer(reason)` and nothing is written. The message: "the program answering on the broker socket is
not a credmgrd this credmgr trusts; nothing was sent. If you have just upgraded, restart the broker." The second
sentence covers the common honest case: after `brew upgrade`, the running broker's executable sits in the old version's
folder (Homebrew installs `credmgr` and `credmgrd` into one `bin`, `packaging/homebrew/credmgr.rb:27`). The rules are
the ones doc 28 §9.4 S-1…S-3 accepted; the trusted list is narrower than the shell's `daemon_candidates`
(`login_agent.rs:255-266`, which adds `/usr/local/bin` and `/opt/homebrew/bin`), because a trusted path that does not
exist yet and sits in a folder the owner can write is one a squatter can create.

### 4.5a Signal forwarding (ADR-184, X08)

`credmgr session -- <command>` waits for its child and must pass the terminal's signals on, so the child decides how
to stop. `forward_signals(child: &std::process::Child) -> Result<(), IpcError>` installs `SIGINT`, `SIGTERM` and
`SIGHUP` handlers (`SA_RESTART`) that send the same signal to that child (`sys/unix.rs`; the handler only calls
`kill`, which is async-signal-safe). It lives here because this is the one crate allowed `unsafe` (§3.3). On Windows
it returns `IpcError::Unsupported`. A `SIGINT` typed at the terminal reaches the child twice (once from the terminal's
process group, once forwarded); a shell or a program that handles `SIGINT` treats that as one interrupt.
`PeerIdentity::for_test_started` and `for_test_this_process` are test constructors for the process-table walk of
`30_TOKENS_AND_AGENT_SCOPE.md §4.2`, behind the `test-utils` feature like `for_test`.

### 4.6 Errors

```rust
#[derive(Debug)]
#[non_exhaustive]
pub enum IpcError {
    NotRunning(std::io::Error),          // ENOENT, ECONNREFUSED
    Connect(std::io::Error),             // any other connect failure
    PathTooLong { len: usize, max: usize },
    AlreadyServing,                      // bind or lock: another broker serves this vault
    RunDirUnsafe(&'static str),          // a static reason, never a path
    ForeignServer(&'static str),         // §4.5.1; a static reason
    NewlineInRequest,                    // round_trip's argument check
    Io(std::io::Error),
    TimedOut(std::time::Duration),       // "no answer in time; the broker may still have done it" (TO-1)
    Closed,                              // EOF before any reply byte
    TooLarge { limit: usize },           // F-4
    Unsupported(&'static str),           // fail closed (FC-1)
}
impl IpcError {
    /// A stable tag for the diagnostic log and the shell's BridgeError code: "not_running", "foreign_server", …
    pub fn code(&self) -> &'static str;
}
impl std::fmt::Display for IpcError { /* the texts of doc 28 §8.3, no paths */ }
impl std::error::Error for IpcError {}
```

The mapping to the CLI, MCP and shell messages is doc 28 §8.3's table, with `ForeignServer`'s text from §4.5.1 and
`NewlineInRequest` mapped to `Malformed` (it is a caller bug). No wire error code is added; the broker's
`another_broker_serving` exit reason stays and `run_dir_unsafe` is added.

### 4.7 Timeouts and limits, together

| Where | Today (VERIFIED) | After PR-6 |
|---|---|---|
| Client connect | blocking, none | unchanged on macOS, where a full backlog refuses at once (ASSUMED); Linux, which may block, is a 2.1 item |
| Client write | none | 30 s, every client |
| Client read | CLI and MCP none; shell 30 s | unchanged (TO-1) |
| Client reply size | no cap | 256 MiB (F-4) |
| Server, per request line | no deadline | 10 min from the first byte awaited (TO-2) |
| Server write | none | 60 s |
| Server request size | 128 MiB | unchanged |
| Server connections | no cap; an accept error exits the broker | 128 at once with backpressure; transient accept errors retried |
| Broker lock wait | — | 2 s |

## 5. The broker after the move

- `peer.rs` is deleted. `scope.rs` and every test take `credmgr_ipc::PeerIdentity`; `peer.uid` becomes `peer.owner()`,
  `peer.cwd` becomes `peer.cwd()`.
- `server.rs` keeps the JSON framing answers, `handle_request`, the audit helpers and the loop, and loses every
  `std::os::unix` import (`:8-9`). Its signature becomes `run(state, listener: Listener) -> io::Result<()>`; a
  `bind_and_run(state, &Endpoint)` helper serves the 11 test files of §2.2 that call `run` today.
- `lib.rs` drops both `#[cfg(unix)]` gates (`:20`, `:25`): with no Unix code left in `server`, it compiles everywhere,
  which removes the six ops errors of §2.6 item 3 without moving `record_item_event`. Rejected: moving the audit
  helpers to a module of their own to keep the gate — it keeps a Unix gate on code that is not Unix.
- `AuthBackoff` and `RateLimiter` key on `OwnerId` (I-6): `HashMap<OwnerId, _>`, a type change with one key in
  practice.
- The owner gate reads `OwnerId::current()` once at start (I-2). For I-33, `server::run_as(state, listener, owner)` under
  `test-utils` lets a test give the broker an owner that is not the test's own; `run` calls it with `current()`.
- `main.rs`: PR-6 takes `BrokerLock::acquire` where `broker_is_serving` runs today (`:158`), before rotation recovery, so
  a second broker exits `another_broker_serving` before it touches the vault; the lock passes into `Listener::bind`.
- `brokerd`'s `unsafe_code = "deny"` stays for `locked_key.rs` and, until X02, `vault_lock.rs`; the comment in its
  `Cargo.toml` that names `peer.rs` is rewritten.

## 6. Windows: compile-only in 2.0.0 (X05 stage 2)

### 6.1 What fails today

VERIFIED: toolchain 1.94.1, `cargo check --locked --target x86_64-pc-windows-msvc`, run on a scratch copy of the tree;
the scratch copy stubbed the six store and keystore `compile_error!` items so that the check could reach later crates.

| Crate | Errors | Owner |
|---|---|---|
| `credmgr-store`, `credmgr-keystore` | `compile_error!` at `atomic.rs:50`, `:60`, `:165`, `:230`; `machine_lock.rs:333`, `:432` | X02 stage 1 |
| `credmgr-mcp` (lib) | `transport.rs:131`, `std::os::unix` | **X03 PR-4** |
| `credmgr-brokerd` (lib) | `scope.rs:9` (`crate::peer` is gated) and its knock-on at `:291`; the six ops calls of §2.6 item 3 | **X03 PR-1** |
| `credmgr-brokerd` (lib) | `locked_key.rs:116`, `vault_lock.rs:136` (`compile_error!`) | X02 |
| `credmgrd` (bin) | `main.rs:85`, `std::os::unix` (by reading: the library errors stop the check first) | **X03 PR-1** |
| `credmgr` (bin) | `transport.rs:64`, `main.rs:2722` | **X03 PR-3** |
| `credmgr` (bin) | `agent.rs:98`, `:105`, `:118`, `:187`, `:193`; `stable.rs:333`, `:342` | X02 |
| `credmgr` (bin) | `clip.rs:94`, `:103` (`process_group`) | X14 |

So the stage-2 leg goes green only when X02, X03 and X14's part are all in. `ops.rs:78` also warns (an import used only
from gated code); it disappears with PR-1.

### 6.2 What is gated, and where

| Item | Unix | Windows 2.0.0 | Other targets |
|---|---|---|---|
| `credmgr-ipc` public API | implemented | present; every function that would touch the OS returns `Unsupported("named-pipe transport: planned for 2.1")`; `SystemProcessTable` methods return `None` | `compile_error!` |
| `sys/unix.rs`, `sys/macos.rs`, `sys/linux.rs` | `#[cfg(unix)]`, `#[cfg(target_os = …)]` | not compiled | — |
| `sys/windows.rs` | not compiled | `#[cfg(windows)]`, refusals only, no FFI | — |
| `libc` | `[target.'cfg(unix)'.dependencies]` | not a dependency | — |
| `server.rs`, `scope.rs`, ops, CLI, MCP, shell transport | no `cfg` at all | the same code; calls into the crate refuse | — |
| `BrokerLock` | `File::try_lock` (std, 1.89) | `Unsupported` in 2.0.0 (the run-folder checks have no Windows form yet) | — |
| Start-up guard (FC-2) | — | first statement of `main` in `credmgrd` and `credmgr`: the doc 32 §3.1 message, exit 78 | — |

No `#[cfg(windows)]` arm outside `sys/windows.rs` and the two start-up guards. The shell's own guard and its Windows
compile are stage 3 (X04, X14), not this crate's.

### 6.3 The gate

The leg doc 32 §5.2 describes is `cargo build` on a Windows runner. While hosted runners are unavailable
(`32_PLATFORM_SEAMS_AND_CI_MATRIX.md §5.6`), the measurable gate is the cross check this design ran:

```text
rustup target add x86_64-pc-windows-msvc          # once, on the self-hosted runner
cargo check --locked --target x86_64-pc-windows-msvc -p credmgr-ipc -p credmgr-mcp
cargo check --locked --target x86_64-pc-windows-msvc -p credmgr-brokerd --lib --bins
cargo check --locked --target x86_64-pc-windows-msvc -p credmgr-cli --bins
```

`credmgr-cli` has no library target (VERIFIED: `--lib` fails with "no library targets"). A cross `cargo build` would
need the MSVC import libraries, which a Linux runner lacks (ASSUMED). Plus the source check of doc 32 §5.2 that each
binary's `main` starts with the guard.

### 6.4 2.1: our own Windows bindings

`sys/windows.rs` in 2.1 implements doc 28 §6.3 W-1…W-5 and §4.3 E-5 over hand-written declarations, one
`#[link(name = "kernel32")]`, `"advapi32"` and `"bcrypt"` block each, for the about twenty functions the rules name
(`CreateNamedPipeW`, `ConnectNamedPipe`, `GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`,
`ImpersonateNamedPipeClient`, `OpenThreadToken`, `GetTokenInformation`, `RevertToSelf`, `OpenProcess`,
`QueryFullProcessImageNameW`, `GetProcessTimes`, the security-descriptor calls, `BCryptHash`). Each declaration is
checked against the Windows SDK header by a test that compares sizes and offsets of the structs it uses
(`std::mem::size_of`, `offset_of!`), and the module carries its own review record. Reason: decision 29 adds no outside
dependency and lists this module as ours. Rejected: `windows-sys` (an outside crate, and the first one the absorb rule
would have to vendor and audit for one file); `interprocess` (its defaults would be overridden everywhere,
doc 28 §6.3). `windows-sys` stays in `Cargo.lock` as `errno`'s dependency; `credmgr-ipc` does not name it.

## 7. Migration — one pull request per step

### 7.1 Order and dependencies

| PR | Change | Needs | Size |
|---|---|---|---|
| PR-0 | this document, ADR-182 | — | — |
| PR-1 | create `credmgr-ipc`; the broker moves onto it; zero behaviour change | X01 merged (MSRV), ADR-182 accepted | M |
| PR-2 | `ProcStart`, `ProcRef`, `ProcessTable`, `SystemProcessTable`; `describe` on the table (T-1) | PR-1 | S–M |
| PR-3 | CLI on `round_trip`; F-3 ids; the restore probe on `broker_is_serving` | PR-1 | S |
| PR-4 | MCP on `round_trip`; F-3 ids | PR-1 | S |
| PR-5 | shell transport on the crate; `interprocess` removed; `no_socket_code_outside_ipc` | PR-1 | S |
| PR-6 | the named behaviour changes: E-2, P-1…P-3 and L-3, `BrokerLock`, TO-2 and the other limits, F-4, IPC-9a | PR-3, PR-4, PR-5 | M |
| PR-7 | Windows arms (FC-1), start-up guards (FC-2), the stage-2 check (X05) | PR-1, PR-3, PR-4; X02, X14 for green | S |
| 2.1 | `sys/windows.rs` (§6.4) | a Windows machine | M |

PR-2 to PR-5 merge in any order after PR-1. PR-1 and PR-6 edit `brokerd/src/main.rs` and PR-3 edits
`cli/src/main.rs`, the files lanes 2B and 2C of the build order also edit; the build order runs 2A (this work), 2B and 2C
strictly one after another for that reason, so all of X03 lands before 2B starts. Every PR runs the full workspace suite, `scripts/endpoint-matrix.py` (all 111 ops), `scripts/e2e-journey.sh`,
the isolation suite, and `crates/brokerd/tests/adr174_k6.rs` unchanged; the shell PR also runs the shell's
`cargo test`.

### 7.2 PR-1 — the crate, and the broker on it

Moves, byte for byte: `peer.rs`'s `identify` and `name_and_parent` into `sys/`, `describe` into `describe.rs`,
`read_request_line` as `read_line_capped`, the bind sequence of `server::run` and `secure_socket_dir` into
`Listener::bind` (with no lock, `bind(endpoint, opts)`), `broker_is_serving` into `client.rs`. The broker passes
`ListenerOptions::unlimited()`. The 52 + 8 literals become `PeerIdentity::for_test(OwnerId::for_test(uid), pid, cwd)`.

Tests, new: the endpoint, framing, listener and peer tests of doc 28 §14 that describe today's behaviour;
`owner_gate_refuses_any_other_owner` (the port of `peer_uid_gate_rejects_any_non_owning_uid`, `server.rs:1144`); **I-33**
in `crates/brokerd/tests/isolation.rs`: over a real `Listener` in a temporary vault, a broker run with
`run_as(…, OwnerId::for_test(u32::MAX - 1))` closes a real client's connection before the first frame (the client
reads EOF and zero bytes, no audit record is written, the diagnostic log has `peer result=not_owner`), and the same
broker run as the real owner serves it. A second account cannot be made in CI; giving the broker another owner exercises
the real credential read and the real comparison. Moved: `a_pre_existing_loose_run_folder_is_made_owner_only_before_the_bind`
(`server.rs:1157`). Kept, unchanged in meaning: `adr174_k6.rs`'s four tests.

### 7.3 PR-2 — the process table

Doc 28 §6.1's trait, I-3a (§4.2), and `describe` rewritten over `&dyn ProcessTable` with T-1 (the real name of pid 1) —
the one display change, named. X07 and X08 need it (register). Tests: `identifies_its_own_peer_owner_pid_start_and_cwd`,
`cwd_and_start_are_none_for_an_exited_peer`, `a_reused_pid_is_not_the_process_it_replaced` (fake table),
`a_peer_that_started_after_accept_has_no_cwd` (I-3a, fake table), `describe_names_the_real_root_or_falls_back`.

### 7.4 PR-3 — the CLI

`crates/cli/src/transport.rs` keeps `TransportError` and its messages; `call_at` builds the endpoint, serialises into a
`Zeroizing` buffer, calls `round_trip`, checks the echo and parses. `restore_refusal` uses `broker_is_serving`. Tests:
`broker_integration.rs`, `success_criteria.rs`, `vault_init.rs`, the restore test at `main.rs:3620-3640` (dead and live
listeners), and new `the_cli_refuses_a_reply_whose_id_is_not_its_own` (a stand-in listener echoes `"2"`).

### 7.5 PR-4 — the MCP server

The same shape; `TransportError::Config` and the `cma_` check stay in `crates/mcp` (they concern the token, not the
wire). Tests: `crates/cli/tests/mcp_integration.rs`, `only_an_agent_token_is_ever_presented`.

### 7.6 PR-5 — the shell

`apps/desktop/src-tauri/src/transport.rs` keeps `BridgeError`, `interpret_audited` and `READ_TIMEOUT`, and calls
`round_trip`; the `#[cfg(not(unix))]` arm goes, because the crate's `Unsupported` maps to the same
`platform_unsupported` code. The shell still resolves its own vault folder until X04. `interprocess` leaves
`brokerd/Cargo.toml`. New `crates/ipc/tests/policy.rs::no_socket_code_outside_ipc`: no file under `crates/*/src` or
`apps/desktop/src-tauri/src` outside `crates/ipc` names `UnixStream`, `UnixListener`, `std::os::unix::net`, `SO_PEERCRED`,
`LOCAL_PEER` or `proc_pidinfo`; test files are exempt. Tests: the shell's `cargo test` (with `real_broker.rs` and
`bridge_ops.rs`), `tests/real/` journeys, `the_shell_uses_credmgr_ipc_for_its_endpoint`.

### 7.7 PR-6 — the named behaviour changes

First, before anything is wired: **`the_client_end_reports_the_listening_process`** on macOS and Linux — a listener in a
child process, a client in the test, and the credentials read on the client's end must be the child's uid and pid.
Linux is expected to pass (§2.6 item 4). If macOS's `LOCAL_PEERPID` does not report the listener, §9 Q-6 applies before
the executable check is wired.

Then, each with its own test: E-2 (`a_socket_path_over_the_limit_is_refused_before_bind_and_connect`); P-1…P-3 and L-3
(`a_symlinked_run_folder_is_refused_before_bind`, `a_run_folder_of_another_owner_is_refused`,
`a_group_writable_vault_folder_is_refused`, `the_socket_is_never_looser_than_0600`); `BrokerLock`
(`a_second_broker_exits_before_recovery`, `two_brokers_started_together_leave_one_serving`, `a_symlink_at_the_lock_path_is_refused`,
`the_restore_probe_sees_a_broker_that_holds_the_lock_but_has_not_bound`); TO-2 (`an_idle_connection_is_closed_after_the_idle_timeout`,
`a_slow_drip_line_is_closed_at_the_deadline`, `a_touch_id_wait_is_not_timed`); write timeout
(`a_client_that_never_reads_is_dropped_and_the_reply_wiped`); the connection cap (`the_129th_connection_waits_for_a_slot`);
accept errors (`fd_exhaustion_does_not_stop_the_broker`); F-4 (`a_reply_over_256_mib_is_refused`); the request-newline
check; IPC-9a (`the_client_refuses_a_server_that_is_not_the_sibling_credmgrd`,
`the_client_refuses_a_server_of_another_owner` (owner injected), `a_release_build_ignores_credmgr_broker_path`).

Test harnesses that host the broker in the test process and run `credmgr` as a child (the 10 files under
`crates/cli/tests` of §2.2, and `code_not_on_argv.rs`) set `CREDMGR_BROKER_PATH` to the test binary in the child's
environment; a shared helper does it. The shell's
in-process fakes pass by the own-pid rule; its `real_broker.rs` sets `CREDMGR_BROKER_PATH` to the `credmgrd` it starts.

### 7.8 PR-7 — Windows arms and the stage-2 check

`sys/windows.rs` with refusals only, the two start-up guards, `ipc_has_no_permissive_windows_arm`, and the §6.3 check on
the self-hosted runner as a reported job (required after three green runs, doc 32 §5.2).

**Built 2026-12-04, with register row X05.** As written, with these differences, each for the reason given:

- The job (`cross-check` in `.github/workflows/selfhosted-gates.yml`) runs `cargo check --workspace --locked
  --keep-going` for `x86_64-pc-windows-msvc` and for `aarch64-unknown-linux-gnu`, not the three per-package commands
  of §6.3: the stage-1 crates (doc 32 §5.2) are checked in the same run, and `--keep-going` keeps one crate's errors
  from hiding another's. It also runs `crates/ipc/tests/policy.rs`, which holds doc 32 §5.2's source check of the
  start-up guards (`the_binaries_refuse_to_start_on_windows_before_anything_else`) beside FC-3's scan.
- Stage 1 came with it: the `compile_error!` items of `store/src/atomic.rs`, `brokerd/src/locked_key.rs`,
  `brokerd/src/state/rotate/vault_lock.rs` and `cli/src/agent.rs`, and the ungated Unix calls of `cli/src/stable.rs`
  and `cli/src/edit_cmd.rs`, are Windows refusals per doc 32 §3.1, with `compile_error!` kept for every other target.
  `vault_lock.rs` keeps `flock` on Unix (zero behaviour change there); its Windows open refuses, because a no-follow
  open needs our own declarations. `keystore/src/machine_lock.rs` and `cli/src/clip.rs` are X14's and still stop the
  Windows check (VERIFIED 2026-12-04: with only those two files given Windows arms in a scratch copy, the whole
  workspace's libraries and binaries check clean for Windows; arm64 checks clean as committed).
- `started_after` on Windows answers `true`, not `false`: with no clock to compare, a start counts as later than the
  accept, so a peer's start and folder are `None` (fail closed, I-3a). Unreachable before 2.1.

## 8. Security review

What this layer stops, what it does not, and why. Adversaries are `05_THREAT_MODEL.md`'s: another account, the owner's
own processes (A6, an injected agent A2), and a broker restarted or absent.

### 8.1 Path swap

- **P-1. The run folder.** `lstat` (not `stat`): a directory, not a symlink, owned by the broker's owner, else
  `RunDirUnsafe`. Today `secure_socket_dir` follows a symlink and chmods its target (`server.rs:961-968`).
- **P-2. The vault folder.** `stat` (it may be a symlink the owner chose through `CREDMGR_VAULT_DIR`): owned by the
  owner and not writable by group or others, else `RunDirUnsafe`. Without this, another account that owns or can write
  the vault folder could swap `run/` between our check and `bind`, which follows symlinks in every component except
  the last (ASSUMED, POSIX `bind` path resolution). Doc 28's L-1 checks only `run/`.
- **P-3. Then** `chmod 0700` the run folder and re-`lstat` it (L-2); the lock file is opened no-follow; the socket is bound at a
  temporary name, set `0600` and renamed into place (L-3, amended 2026-12-04: no umask change).
- **Same-account swaps** are not a separate threat: a process that can rename `run/` can also bind the socket while the
  broker is down, which §8.4 answers.

### 8.2 Stale socket

- **Two brokers at once.** `BrokerLock` makes the removal of a stale socket safe: only the lock holder removes and
  binds. Neither the connect test nor the rotation lock does this (§2.6 item 1). A separate lock file is needed because
  the broker takes and drops `rotation.lock` during its own life; holding that for the broker's life would deadlock its
  own rotation.
- **Two brokers of different versions.** An rc.3 broker takes no lock. The connect test before removal stays for that
  case, with its old race; it ends when no broker older than PR-6 can run.
- **A symlink or a file at the socket path.** Today `exists()` follows a link, so a dangling link reads as "no socket",
  and `bind` then fails, logged as `another_broker_serving` (ASSUMED: `bind` refuses a path that exists as a link).
  After PR-6: `symlink_metadata`; under the lock, anything that is not a directory is removed; a directory refuses
  (`RunDirUnsafe`).
- **A probe must not block a start.** `broker_is_serving` takes the shared lock only for an instant, and a starting
  broker retries for 2 s (§4.5).

### 8.3 Peer spoofing: whom the broker believes

- **Another account** cannot connect through a `0700` folder and a `0600` socket, and if it somehow did, I-2 refuses it
  from kernel credentials before a byte is read. Proven by I-33 and `owner_gate_refuses_any_other_owner`.
- **The owner's own processes pass I-2 by design.** What they reach is doc 30's scope decision. The working folder is
  spoofable by `chdir` (AR-5); the crate calls it best effort and K-6 uses it only to narrow.
- **A forged identity inside the broker** cannot be built: `PeerIdentity` has private fields and no public constructor
  outside `test-utils` (§4.2).
- **Pid reuse between `accept` and the lookup.** Today the working folder of a pid that was reused would be read as the
  peer's. I-3a (PR-2) makes it `None`.
- **Kernel credentials are the only input.** Nothing the peer writes on the socket changes `PeerIdentity`.

### 8.4 Server spoofing: whom the client believes (IPC-9a)

Today any process running as the owner can bind `run/broker.sock` while no broker runs (after a crash, during an update,
before launchd starts it) and receive the passphrase of the next `vault.unlock` (doc 28 §9.4). IPC-9a stops a squatter
that is not one of the trusted executables. It does not stop:

1. **A replaced `credmgrd`.** A user-owned install is writable by its owner (Homebrew, and an app dragged into
   `/Applications`). Closed by IPC-9 (signature, after R01).
2. **Listen, fork, exec.** A process listens, forks a child that keeps the listening socket and serves it, then execs a
   real `credmgrd` (for another vault, so it stays alive). On Linux the client's end reports the pid that listened
   (§2.6 item 4), whose executable is now the real `credmgrd`, so the check passes. The signature check of IPC-9 passes
   too if it is made on the pid. On macOS, whether it works depends on what `LOCAL_PEERPID` reports (unmeasured), and
   IPC-9 must use the audit token (`LOCAL_PEERTOKEN`), whose pid version may change on exec (ASSUMED; to measure in
   IPC-9's own design). The full answer is a proof the client can check cryptographically, a key only the signed broker
   can use (named IPC-9b here, needs R01 and X06, not designed).
3. **Pid reuse.** If the listener exits and its pid is reused by a trusted `credmgrd` while a forked child keeps
   serving, the check reads the new process. Needs the same wrapping of pids as any reuse attack; the same IPC-9b answer.
4. **A debugger or injected code in the real broker** (`05_THREAT_MODEL.md §6`: undefended until the hardened runtime).

The client check also refuses an honest broker after an upgrade until it restarts; the message says so (§4.5.1).

Two cross-design constraints: on Linux, S11's `PR_SET_DUMPABLE(0)` would make `/proc/<broker>/exe` unreadable to the
client and turn every check into a refusal — X11 must keep the broker's `exe` readable or give the client another
route. In the Mac App Store sandbox, `proc_pidpath` on another process may be denied (ASSUMED), which fails closed; §9 Q-7.

### 8.5 Framing and resource limits

- **Request size.** 128 MiB per line, unchanged; the line is wiped after use.
- **Slow drip.** `SO_RCVTIMEO` alone is reset by every byte, so one byte every nine minutes would hold a thread for
  ever under a 10-minute read timeout. The idle timeout is a deadline for the whole line: before each read the socket's
  timeout is set to what remains. A connection holds a thread at most 10 minutes per line while it sends.
- **Replies nobody reads.** A 60 s write timeout drops the reply (wiped with its buffer) and the connection. The
  operation itself has run and is audited.
- **Many connections.** At most 128 accepted at once; above that `accept` waits, so a burst of honest parallel calls
  queues in the kernel backlog instead of failing.
- **Descriptor exhaustion.** Today one failed `accept` ends the broker (§2.2) and launchd restarts it locked, so a
  runaway agent that opens enough connections locks the vault by accident. After PR-6, `accept` retries.
- **Framing injection.** `round_trip` refuses an LF inside the request line; `serde_json` never writes one (it escapes
  control characters), so this costs nothing and turns a future caller bug into an error.
- **Reply size.** 256 MiB on the client.
- **What remains.** 128 connections at 128 MiB each could hold 16 GiB. Availability against the owner's own processes
  is not defended at this layer: those processes can stop the broker outright. The limits bound accidents, not intent.

### 8.6 What stays open, in one list

Replaced executables and listen-fork-exec until IPC-9 and IPC-9b; macOS's `LOCAL_PEERPID` behaviour until PR-6's first
test; the Linux blocking connect (2.1); MAS (§9 Q-7); the rc.3 broker race until rc.3 brokers no longer run.

## 9. Open questions, each with a recommended answer

- **Q-1. May X03 merge before X04?** Recommended: **yes.** The crate takes a folder, not a folder rule (§3.2); X04
  then changes three call sites. If no: PR-1 waits for X04 and nothing else changes.
- **Q-2. Server write timeout and connection cap.** Recommended: **yes, 60 s and 128 with backpressure**, in PR-6 with
  the four accepted changes. They are not among the four the owner accepted, so they are asked here. If no: drop them;
  §8.5's two lines become residuals.
- **Q-3. Retry transient accept errors instead of exiting.** Recommended: **yes.** Today's exit locks the vault on fd
  exhaustion. If no: today's behaviour, recorded as a residual.
- **Q-4. A 30 s client write timeout for the CLI and MCP too.** Recommended: **yes.** The broker reads a request before
  doing anything slow, so a write that does not drain in 30 s means a wedged broker; a request cut short is never valid
  JSON and is refused, so nothing half-runs. If no: CLI and MCP wait for ever, as today.
- **Q-5. Add the vault-folder owner check (P-2).** Recommended: **yes.** It closes a cross-account swap that doc 28's
  L-1 leaves. Risk: a vault on a shared or group-writable folder stops starting; the message names the fix. If no: L-1
  as written.
- **Q-6. If macOS's `LOCAL_PEERPID` does not report the listener on the client's end.** Recommended: ship the owner check
  alone in 2.0.0 (it still refuses another account's squatter), record the same-account squatter as an accepted risk in
  `05_THREAT_MODEL.md §7` until IPC-9, and design IPC-9 on the audit token. Rejected: asking the server for its pid over
  the socket (it can lie).
- **Q-7. The Mac App Store flavour.** Recommended: MAS builds are always signed, so MAS uses IPC-9 (the signature check)
  from its first release and never IPC-9a; until IPC-9 is built, measure `proc_pidpath` in the sandbox, and if it is
  denied, the MAS client makes the owner check only, with the same accepted risk as Q-6.
- **Q-8. Which brokers may the shell trust?** Recommended: its own sibling, `/Applications/CredMgr.app`, and the one its
  launch agent starts (§4.5.1), not every `daemon_candidates` entry. If the owner mixes installs (a Homebrew `credmgr`
  with an app broker under `~/Applications`), the client refuses with the upgrade-or-restart message; the fix is one
  install. If wider: add the Homebrew and `/usr/local` paths, accepting that a squatter can create them.
- **Q-9. The ADR number.** The register reserves 181–186 for accepting designs 28–35, and decision 29 gives 181 to the
  absorb rule. Recommended: 181 the absorb rule, **182 this design**, 183–187 for designs 29, 30, 33, 34 and 35; the
  register is updated in this commit. If the X01 lane numbers differently, the later of the two branches renumbers.

## 10. Connections

| Document / ADR | Why |
|---|---|
| `28_IPC_AND_PEER_IDENTITY.md` | the contract this builds; §2.6 lists where it no longer holds |
| `30_TOKENS_AND_AGENT_SCOPE.md` | the decisions taken from `PeerIdentity` and `ProcessTable`; K-6 (§3.6) |
| `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | the fail-closed rule (§3.1), the stub check (§3.2), the compile set (§5.2) |
| `05_THREAT_MODEL.md` | adversaries; §6 out of scope; §7 where Q-6 and Q-7's accepted risks would go |
| `10_API_AND_MCP.md` | the wire protocol (§1.1), unchanged |
| `13_TEST_PLAN.md` | the isolation suite (§4) that gains I-33; drift guards (§6) |
| ADR-156 | the 128 MiB cap and the wiped buffer |
| ADR-159 | the diagnostic log carries no paths |
| ADR-174 | K-6 closed; `adr174_k6.rs` must keep passing |
| ADR-176, ADR-177 | the order of work; Windows is compile-only before 2.1 |
| ADR-178 | MSRV 1.89, which gives `File::try_lock` |
| ADR-181 (reserved, written with X01) | the absorb rule: no `windows-sys`, no `interprocess` |
| ADR-182 (accepted 2026-11-30) | this design's decision record |
| Register | X03, X04, X05, X07, X08, X11, X12, S28, M01 |

## 11. Source

Read at `11f4b13`: the three client transports, `crates/brokerd/src/{peer,server,scope,main,lib,auth_backoff,rate_limit}.rs`,
`state/rotate/vault_lock.rs`, `crates/cli/src/main.rs` (restore probe), `crates/store/src/paths.rs`, the shell's
`vault_paths.rs` and `login_agent.rs`, every `Cargo.toml` and both lockfiles, `packaging/`, and the test files named
above. Measured in this session: the Windows cross check of §6.1 (scratch copy, toolchain 1.94.1); `SO_PEERCRED` on
the connecting end on Linux; `File::try_lock` refusing a second open file on Rust 1.89.0 and missing on 1.78.0. Decided
by the owner: the D24 answers and decision 29 of 2026-11-30, recorded outside this repository.
