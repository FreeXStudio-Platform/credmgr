<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-176 and ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# IPC and peer identity — the `credmgr-ipc` contract

## Status

**Built today (macOS, Linux):** one broker listener on a Unix domain socket and three hand-copied client transports
(CLI, MCP server, desktop shell), all speaking newline-delimited JSON. Peer identity is a Unix uid (hard gate), a pid and
a best-effort working directory, read with raw `getsockopt`/`proc_pidinfo`//proc calls in one broker module. The folder
rules that locate the vault, the state directory and the socket exist **four** times in code (§2.5). Nothing compiles
for Windows: the broker binary, its library and two of the three clients use `std::os::unix` without a platform gate,
and since `97ae7d3` the store, keystore, broker and CLI also carry `#[cfg(not(unix))] compile_error!` items.

**This document decides:** a new crate `credmgr-ipc` (no crypto, no vault knowledge, std + `libc` only) owns the
endpoint, the framing, the listener, the client and peer identity, behind an opaque `OwnerId`; a second new crate
`credmgr-paths` owns the folder rules once, including the layout inside the state folder; the wire format does not
change; a platform with no transport follows the one fail-closed rule of `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`
(on Windows a named run-time refusal and a binary that refuses to start; a compile error only on an unknown target);
the Windows named pipe is designed here and **planned for 2.1** (ADR-147 item 3, ADR-176, ADR-177).

**Left open:** whether the Windows module is written (compile-checked) before 2.0.0 or only in 2.1 (§16 Q-1), and
when the client-side check of the server's identity (§9.4) lands: this review recommends its executable-path form in
2.0.0 and its code-signature form after Developer ID signing (§16 Q-2).

Register rows: **M01** (this document), **X03** (the crate), **X04** (the folder rules). X05 (the Windows compile-only
leg) and X02 (fail-closed stubs) consume it.

## 1. Scope and non-goals

In scope: how a client finds and reaches `credmgrd`; how bytes are framed; how the broker learns who connected; who
may connect; the Rust API all four binaries use; the migration from three copies to one; the tests.

Not in scope:

- What a request means, which scope a peer gets, or how an owner login is bound to a process — that is
  `30_TOKENS_AND_AGENT_SCOPE.md`, which consumes the types defined here (`PeerIdentity`, `ProcRef`, `ProcessTable`).
- The CI matrix itself — `32_PLATFORM_SEAMS_AND_CI_MATRIX.md`. §11 states only what this crate needs from it.
- Wire versioning between releases — `31_FORMAT_VERSIONING_AND_UPGRADE.md`. §8 states only the transport's half.
- Any network transport. There is none and there will be none (ADR-019, ADR-025, ADR-153 item 4).
- Server-pushed event frames (`10_API_AND_MCP.md §1.5`, `planned`): the framing below leaves room for them and
  defines none.

## 2. Today in code

Every line number below was read on 2026-11-27 in the worktree of branch `docs/phase2-designs` (base `ab1b878`), and
sampled again by the review at `97ae7d3` (19 citations; the drifts found are corrected in place: `peer.rs` and
`store/src/paths.rs` moved by a few lines).

### 2.1 The listener

| Fact | Where |
|---|---|
| `server.rs` imports `std::os::unix::io::AsRawFd` and `std::os::unix::net::{UnixListener, UnixStream}` at module top, no `cfg` inside the file | `crates/brokerd/src/server.rs:8-9` |
| The module is gated `#[cfg(unix)]` in the library | `crates/brokerd/src/lib.rs:25` (and `peer` at `:20`) |
| `scope.rs` imports `crate::peer::PeerInfo` **ungated**, so the library itself does not compile when `peer` is gated out (by reading; no Windows build was run for this document) | `crates/brokerd/src/scope.rs:9` |
| `main.rs` calls `std::os::unix::net::UnixStream::connect` with no gate, and calls `server::run` unconditionally | `crates/brokerd/src/main.rs:84-86`, `:225` |
| `run`: if the socket path exists and a connect succeeds, refuse to start (`AddrInUse`); otherwise `remove_file`, tighten the folder to `0700`, `bind`, then `chmod 0600` | `server.rs:974-997` |
| `secure_socket_dir` chmods the parent folder `0700` (follows symlinks: `set_permissions`) | `server.rs:961-968` |
| One OS thread per connection; one auto-lock ticker thread every 30 s | `server.rs:1002-1015`, `:956` |
| `serve_connection`: identify the peer, close silently on failure or a non-owner uid, then loop request/response until EOF | `server.rs:421-524` |
| No read timeout on the server side: a peer that connects and sends nothing holds a thread until it closes | `server.rs:443-450` (no `set_read_timeout` anywhere in the file) |
| `interprocess = "2"` is a declared dependency and is used nowhere | `crates/brokerd/Cargo.toml` (`[dependencies]`, comment "not yet built") |

### 2.2 Framing as built

| Fact | Where |
|---|---|
| A request line is read with `take(limit + 1).read_until(b'\n')` into a zeroising buffer | `server.rs:547-563` (`read_request_line`), `:446-451` |
| `REQUEST_LINE_MAX = 128 * 1024 * 1024`, newline included (K-10 (a), ADR-156) | `server.rs:529` |
| Over the cap: one `malformed_request` reply with `id: "?"`, then the connection closes | `server.rs:452-468` |
| Not UTF-8: `malformed_request`, `id: "?"`, connection stays open | `server.rs:471-482` |
| Line trimmed at the end (`trim_end`); an empty line is skipped silently | `server.rs:483-486` |
| Not JSON / not a `Request`: `malformed_request`, `id: "?"`, connection stays open | `server.rs:487-497` |
| `Request { id: String, op: String, token: Option<String> (default), params: Value (default) }` | `crates/brokerd/src/protocol.rs:17-25` |
| Reply: `{"id","ok":true,"value"}` or `{"id","ok":false,"error",…}`; the server adds `"audit"` when it has a record id; one `writeln!` per reply | `protocol.rs:215-217`, `server.rs:498-523` |
| 28 wire error discriminants | `server.rs:157-188` (`error_tag`) |

### 2.3 The three client copies

| | CLI | MCP server | Desktop shell |
|---|---|---|---|
| File | `crates/cli/src/transport.rs` (79 lines) | `crates/mcp/src/transport.rs` (179 lines) | `apps/desktop/src-tauri/src/transport.rs` (278 lines) |
| Socket path | `VaultPaths::default_location().run_socket()` (`:44-46`) | same (`:55-57`) | `vault_paths::resolve_socket_path()` (own copy) |
| Connect | `UnixStream::connect`, ungated (`:63-64`) | ungated (`:130-131`) | `#[cfg(unix)]` (`:67-124`); off Unix `platform_unsupported` at run time (`:126-138`) |
| Request id | constant `"1"`, echo not checked (`:68`) | constant `"1"`, not checked (`:136`) | monotonic counter, echo checked, `"?"` accepted (`:41-48`, `:160-168`) |
| Read timeout | none | none | 30 s (`:39`, `:97-99`) |
| Reply buffer | `String`, uncapped (`:71-72`) | `String`, uncapped (`:139-140`) | `Zeroizing<String>`, uncapped (`:116-117`) |
| Errors | `Connect`, `Io`, `Malformed` (`:15-21`) | the same plus `Config` (`:23-31`) | `BridgeError` codes `broker_unreachable` / `malformed_response` (`error.rs:172-187`) |
| Why a copy | — | "deliberately duplicated": the CLI depends on the MCP crate, so the reverse would be circular (`:6-13`) | ADR-035 (`:3-7`, `:22-27`) |

### 2.4 Peer identity as built

| Fact | Where |
|---|---|
| `PeerInfo { uid: u32, pid: i32, cwd: Option<String> }` | `crates/brokerd/src/peer.rs:16-23` |
| macOS: `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)` → uid, `LOCAL_PEERPID` → pid, `proc_pidinfo(PROC_PIDVNODEPATHINFO)` → cwd (strict UTF-8, `None` otherwise) | `peer.rs:39-133` |
| Linux: `getsockopt(SOL_SOCKET, SO_PEERCRED)` → uid, pid; cwd from `readlink /proc/<pid>/cwd` (lossy UTF-8 — differs from macOS) | `peer.rs:166-207` |
| `name_and_parent(pid)`: macOS `PROC_PIDTBSDINFO`, Linux `/proc/<pid>/comm` + `stat` | `peer.rs:130-164`, `:211-218` |
| `owning_uid()` calls `libc::getuid` with no gate **inside the file**; the whole module is gated at `lib.rs:20` | `peer.rs:223-226` |
| `describe()` walks ancestors up to `MAX_ANCESTORS = 32`, shows 4 names, and names the root by a hard-coded string: `launchd` on macOS, `init` elsewhere | `peer.rs:244-299` (constants `:230-240`) |
| The uid gate is `peer.uid == owning_uid` | `server.rs:413-415`, used at `:434` |
| The backoff and the cross-node rate limiter are keyed by `u32` uid | `auth_backoff.rs:30`, `rate_limit.rs:18`; uses at `server.rs:705`, `:772-799`, `:814` |
| 52 struct literals `PeerInfo { … }` across 21 test files build identities by hand | `grep -rn "PeerInfo {" crates/brokerd/tests` |

### 2.5 The folder rules, four times

> **Resolved by X04 for the store and keystore copies (2026-11-30).** `credmgr-paths` now holds the vault, state and log rules, the Mac App Store flavour and `StatePaths`; the keystore's copy, `state_dir_rules_agree.rs` and the wrong prose in `settings.rs` are gone. The rows below describe the code before that change; the shell's two copies (the third and fourth rows) remain until P-2. `SOCKET_PATH_MAX` and `socket_path_fits` stayed in `credmgr-store`, and `restore.ticket` (the restore's ticket, beside the counter) was missing from the §4.4 table and is now `StatePaths::restore_ticket()`.

| Copy | Covers | Drift guard |
|---|---|---|
| `crates/store/src/paths.rs` | vault dir (`:285-314`), state dir (`:344-374`), log dir (`:382-408`), Mac App Store flavour (`:411-505`), `SOCKET_PATH_MAX = 103` and `socket_path_fits` (`:446`, `:507-510`), `run/broker.sock` (`:269-275`) — line numbers at `97ae7d3` | — (the original) |
| `crates/keystore/src/software.rs:212-252` | state dir and `home_dir`, **without the Mac App Store branch** — a real divergence: in a `mas` build the keystore's own default (`software.rs:115-117`) points outside the group container | since `97ae7d3`, `crates/brokerd/tests/state_dir_rules_agree.rs` ties it to the store's rule — and skips the `mas` flavour, the one case where they differ |
| `apps/desktop/src-tauri/src/vault_paths.rs` | vault dir, socket, log dir, MAS layout | `tests/drift_guards.rs:438`, `:477`, `:503`, `:533` read `paths.rs` from disk |
| `apps/desktop/src-tauri/src/presence.rs:94-113` (`state_dir`) | the state dir, to find `<state>/se/presence.key.json`; macOS only (`None` elsewhere), **without the Mac App Store branch** | none |

A fifth, prose copy is wrong: the LLM knowledge-base table in `crates/core/src/settings.rs:647` says the broker socket
is in the state folder; it is `<vault>/run/broker.sock`. It is corrected when `credmgr-paths` lands (it is data, not
a rule, so it is generated from the crate's constants, not copied).

### 2.6 Where the sun_path limit bites

`sun_path` is 104 bytes on macOS (103 usable) and 108 on Linux. Five places shorten their temporary roots by hand:
`crates/cli/tests/code_not_on_argv.rs:30-33`, `apps/desktop/src-tauri/tests/real_broker.rs:85-88`,
`apps/desktop/src-tauri/tests/backup_restore.rs:161-165`, `scripts/release-app.sh:305`, `scripts/e2e-journey.sh`
(`mktemp -d /tmp/cme2e.XXXXXX`). Nothing in the product checks the length before `bind`/`connect`; an over-long
`CREDMGR_VAULT_DIR` fails with the OS's `InvalidInput`, which the CLI reports as "could not connect … (is it running?)".

### 2.7 Corrections to the facts this document was briefed with

- `owning_uid()` is at `peer.rs:223-226`, and it is not reachable on a non-Unix target: the module is gated at
  `lib.rs:20`. What breaks Windows is the ungated `scope.rs:9` import and `main.rs:84-86`, not `owning_uid`.
- `16_CROSS_PLATFORM.md §5.3` says "a Windows build of `credmgrd` compiles with no listener in it". By reading, it does
  not: see the first two rows of §2.1.
- `10_API_AND_MCP.md §1.3` says 26 `OpError` variants; `error_tag` has 28 (`server.rs:159-186`).
- The desktop shell's local error vocabulary has **25** codes, not 14 (`apps/desktop/src-tauri/src/error.rs`,
  `BRIDGE_LOCAL_CODES`). Three of them are transport codes: `broker_unreachable`, `malformed_response`,
  `platform_unsupported`.
- ADR-035's consequence "the shell cannot link workspace crates" is not true of the code: the shell already links
  `credmgr-core` by path (`apps/desktop/src-tauri/Cargo.toml:43`). See §5.

## 3. The two crates and the dependency graph

```
credmgr-paths   (std only)                      ← store, keystore, ipc, cli, mcp, desktop shell
credmgr-ipc     (std + libc on unix)            ← brokerd, cli, mcp, desktop shell
   └── depends on credmgr-paths (for Endpoint::for_default_vault only)
credmgr-store   re-exports credmgr_paths::* as credmgr_store::paths::* (source compatibility)
```

Rules for both crates (testable by a source-reading test in `crates/ipc/tests/policy.rs`):

- **R-C1.** No dependency on `credmgr-core`, `credmgr-store`, `credmgr-keystore`, any crypto crate, `serde_json` or
  any async runtime. `credmgr-ipc` frames bytes; it does not parse JSON. (JSON stays in each client and in the server,
  where it is today.)
- **R-C2.** `unsafe` is allowed only in `crates/ipc/src/sys/` (one module per OS), each block with a `SAFETY:` comment,
  the crate's lint being `unsafe_code = "deny"` with a module-level `allow` — the mechanism `crates/brokerd/Cargo.toml`
  already uses for `peer.rs`.
- **R-C3.** Both crates build with the security workspace's minimum Rust version (ADR-178, accepted 2026-11-30: 1.89) **and** at the pinned toolchain both workspaces use (ADR-178: 1.94.1).
- **R-C4.** No other crate in the repository contains `std::os::unix::net` or depends on `interprocess` once step 5 of
  §10 lands (drift guard `no_socket_code_outside_ipc`).

## 4. Endpoint naming and discovery

### 4.1 The endpoint type

```rust
/// Where the broker for one vault listens. Not a secret; safe to log by kind, not by path (ADR-159).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    #[cfg(unix)]
    UnixSocket(std::path::PathBuf),
    #[cfg(windows)]
    NamedPipe(String), // `\\.\pipe\credmgr-<32 hex>`
}

impl Endpoint {
    /// The endpoint of the vault in `vault_dir`. Pure apart from, on Windows, reading the current token's SID.
    pub fn for_vault_dir(vault_dir: &std::path::Path) -> Result<Endpoint, IpcError>;
    /// `for_vault_dir(credmgr_paths::default_vault_dir())`.
    pub fn for_default_vault() -> Result<Endpoint, IpcError>;
}

pub const RUN_DIR: &str = "run";
pub const SOCKET_NAME: &str = "broker.sock";
```

### 4.2 Unix rules

1. **E-1.** The socket is `<vault_dir>/run/broker.sock`, exactly as `paths.rs:269-275` builds it today. There is no
   socket-specific override; `CREDMGR_VAULT_DIR` moves vault and socket together (`16_CROSS_PLATFORM.md §6`).
2. **E-2.** `for_vault_dir` measures `path.as_os_str().len()` and returns `IpcError::PathTooLong { len, max }` when
   it exceeds `SOCKET_PATH_MAX`: **103** on macOS (`paths.rs:449-450`, moved here) and **107** on Linux. The check runs
   before `bind` and before `connect`, so the user sees "the vault folder's path is N bytes; a broker socket path may be
   at most 103 — move the vault or set CREDMGR_VAULT_DIR to a shorter folder" instead of "is it running?".
3. **E-3.** The path is used as given: not canonicalised, so a test vault under `/tmp` works and `/tmp` → `/private/tmp`
   does not lengthen it. (Canonicalising would change today's behaviour.)
4. **E-4.** The Mac App Store layout (`<group container>/vault/run/broker.sock`) stays within 103 bytes for a 30-byte
   user name; the existing test `the_mas_socket_fits_the_104_byte_limit_for_a_thirty_character_user_name`
   (`paths.rs:735-754`) moves to `credmgr-ipc` unchanged.

### 4.3 Windows rules — **planned for 2.1**

1. **E-5.** The pipe name is `\\.\pipe\credmgr-` followed by the first 32 lower-case hex digits of
   `SHA-256("credmgr-pipe-v1\0" ‖ owner SID string ‖ "\0" ‖ vault_dir as UTF-16LE)`. Two vaults of one user (a test
   override) get two pipes; two users never share one. SHA-256 here is a name derivation, not a security control.
   **Recommended:** compute it with the OS's `BCryptHash` (`bcrypt.dll`), because R-C1 keeps crypto crates out of
   `credmgr-ipc`. Rejected: adding `sha2` to the crate for one name.
2. **E-6.** The name is predictable by any local user who knows the owner's SID. Squatting is answered by §6.3, not by
   secrecy of the name. Rejected: a random name written to `run/pipe-name` — it hides the name from other users only,
   whom the client's server-SID check (§6.3 rule W-5) already stops, and adds a file that can go stale.

### 4.4 One implementation of the folder rules (X04)

`credmgr-paths` holds, moved verbatim from `paths.rs`: `default_vault_dir`, `default_state_dir`, `default_log_dir`,
`home_dir`, `real_home`, the Mac App Store group functions and `FLAVOUR`. `VaultPaths` (the layout *inside* the vault)
stays in `credmgr-store`: it is vault knowledge. `VaultPaths::run_socket()` is removed; its four callers
(`brokerd/src/main.rs:85`, `:158`, `:225`, the two client transports) use `Endpoint::for_vault_dir`.
`VaultPaths::run_dir()` and `rotation_lock()` stay (the broker creates the folder and holds the lock).

- **P-0. The layout inside the state folder is also one rule** (review 2026-11-27). Today each file of the state
  folder is named where it is used (`generation.rs`, `presence_client.rs`, `machine_lock.rs`, `restore_marker.rs`, the
  shell's `presence.rs`), and three designs add more. `credmgr-paths` gains `StatePaths { root }`, built from
  `default_state_dir()` or an explicit root, with one method per file or folder, every existing path unchanged
  (they are part of the vault format, `31_FORMAT_VERSIONING_AND_UPGRADE.md §3.2`):

  | Method | Path under `<state>` | Owner document |
  |---|---|---|
  | `presence_key()` | `se/presence.key.json` (S3) | built (ADR-098) |
  | `machine_key()`, `machine_provenance()`, `bind_record(vault_id)`, `retired_key(key_id)` | `machine/lock.key`, `machine/lock.key.provenance.json`, `machine/vaults/<vault id>.json`, `machine/retired/<key id>.key` (S4-S7) | built (ADR-165) |
  | `vault_backups(vault_id)` | `backups/<vault id>/` (S8) | built (ADR-165) |
  | `restore_marker()` | `restore-accept.marker` (S2) | built (ADR-148) |
  | `legacy_generation_counter()` | `vaultGeneration.counter` (S1) | built; read for format ≤ 2 only |
  | `vault(vault_id)` → `VaultStatePaths` | `vaults/<vault id>/` | new, `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` R16 |
  | `VaultStatePaths::generation_counter()` | `vaults/<vault id>/vaultGeneration.counter` (S10) | new, 29 R16 |
  | `VaultStatePaths::upgrade_dir(from, to, unix)` | `vaults/<vault id>/upgrade/<from>-to-<to>-<unix>/` (S11) | new, `31_FORMAT_VERSIONING_AND_UPGRADE.md §6.3` |
  | `agent_token(public_id)` | `agents/<public id>.token` | new, `30_TOKENS_AND_AGENT_SCOPE.md` A-6 |
  | `machine_seal_key()` | `machine/seal.key.json` | new, 29 R10 (F03) |
  | `keystore_dir()` | `keystore/` | built; empty once 29 R17 lands |

  `<vault id>` is the 32-hex `vault.id`, validated (`[0-9a-f]{32}`) before it is joined, so a damaged `vault.id`
  cannot name a path outside `vaults/`. The vault folder's own layout stays `credmgr_store::paths::VaultPaths`.
- **P-1.** `credmgr-keystore` deletes `software.rs:212-252` and calls `credmgr_paths::default_state_dir()`. This fixes
  the Mac App Store divergence of §2.5; `SoftwareKeystore::default_state_dir()` keeps returning
  `<state>/keystore` (`software.rs:115-117`). `state_dir_rules_agree.rs` is deleted with the copy it guards, and the
  new keystore test runs **with** `--features mas` (it must not skip the flavour where the copies differed).
- **P-2.** The desktop shell deletes the three copied functions of `vault_paths.rs` **and `presence.rs::state_dir`**
  and takes `credmgr-paths` and `credmgr-ipc` as path dependencies, as it already does `credmgr-core`. The four drift
  guards (`drift_guards.rs:438-560`) are deleted with the copies they guarded; a single test asserts the shell resolves
  the same endpoint and state paths as `credmgr-paths` (`the_shell_uses_credmgr_paths_for_every_folder`, a source scan
  for `CREDMGR_STATE_DIR`, `CREDMGR_VAULT_DIR`, `credmgr-state` and `Group Containers` outside `credmgr-paths`).
- **P-3.** `credmgr-store` keeps `pub use credmgr_paths::*` under `credmgr_store::paths`, so no call site outside this
  change has to move in the same commit.

## 5. What happens to ADR-035's reasoning

ADR-035 put `apps/desktop/src-tauri` in its own Cargo workspace because Tauri's dependency tree needs Cargo's
`edition2024`, which the 1.78 toolchain cannot even parse. Under ADR-178 (accepted) both workspaces build at one pin,
1.94.1, with a floor of 1.89, so that reason disappears; the split stays for the reason ADR-178 item 4 gives
(separate lockfiles keep Tauri's graph out of the security crates' lock and their `cargo deny` result).

What does **not** follow from ADR-035 either way is "the shell cannot link workspace crates". A path dependency is
compiled by the *shell's* toolchain (1.94.1) and resolved in the *shell's* lockfile; a crate written for the
security workspace's floor compiles at the pin. The
shell already does this with `credmgr-core` (`Cargo.toml:43`), whose dependency tree includes `chacha20poly1305`,
`hkdf` and `sha2`. The real costs of a path dependency are (a) its dependencies get a second, independent resolution
in the shell's lockfile and (b) whatever it links becomes part of the shell's attack surface.

**Decision.** The shell links `credmgr-paths` and `credmgr-ipc`: both are std (+ `libc`) only, so (a) is empty and (b)
adds no crypto and no key handling. It still does **not** link `credmgr-store` or `credmgr-keystore` (crypto and key
files have no business in the shell process, ADR-001). The ADR that accepts this document records this as an amendment
to ADR-035's consequence paragraph, not a supersession.

## 6. Peer identity

### 6.1 Types

```rust
/// The account a process runs as, compared for equality only. Unix: the uid. Windows: the user SID from the
/// process token. Never parsed by callers; `Debug` prints `OwnerId(<redacted>)`, `Display` is not implemented.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OwnerId(sys::OwnerRepr);

impl OwnerId {
    /// The owner of the calling process (`getuid()`; `GetTokenInformation(TokenUser)` on the process token).
    pub fn current() -> std::io::Result<OwnerId>;
    #[cfg(unix)]
    pub fn from_uid(uid: u32) -> OwnerId; // tests and the audit actor's numeric field only
}

/// When a process started, as the OS reports it; compared for equality only. Defeats pid reuse.
/// macOS: `proc_bsdinfo.pbi_start_tvsec/_tvusec`. Linux: field 22 of `/proc/<pid>/stat`.
/// Windows: creation `FILETIME` from `GetProcessTimes`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcStart(sys::StartRepr);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcRef { pub pid: u32, pub start: ProcStart }

/// What the broker learns about a connecting process before it reads a byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub owner: OwnerId,
    pub pid: u32,
    /// `None` when the lookup fails or the process has already exited. Required by 30_TOKENS_AND_AGENT_SCOPE.md.
    pub start: Option<ProcStart>,
    /// Best effort, always. `None` on any failure, and **always `None` on Windows**. Never proof of anything.
    pub cwd: Option<String>,
}

impl PeerIdentity {
    pub fn proc_ref(&self) -> Option<ProcRef>;
    /// For tests: an identity owned by `owner` with the given pid and cwd and no start time.
    pub fn for_test(owner: OwnerId, pid: u32, cwd: Option<&str>) -> PeerIdentity;
}

/// Read-only access to the process table, for 30_TOKENS_AND_AGENT_SCOPE.md's binding rules and for `describe`.
/// A trait so the isolation suite can supply a fake table; the production one is `SystemProcessTable`.
pub trait ProcessTable: Send + Sync {
    fn start_of(&self, pid: u32) -> Option<ProcStart>;
    fn parent_of(&self, p: ProcRef) -> Option<ProcRef>;   // None: gone, unreadable, or no parent
    fn owner_of(&self, p: ProcRef) -> Option<OwnerId>;
    /// The executable's full path as the OS records it (`proc_pidpath`, `/proc/<pid>/exe`,
    /// `QueryFullProcessImageNameW`), never `p_comm` or argv[0]. Decisions use this (30 B-5).
    fn exe_path(&self, p: ProcRef) -> Option<std::path::PathBuf>;
    /// `exe_path`'s last component, for display only.
    fn exe_name(&self, p: ProcRef) -> Option<String>;
    /// argv[1] (`KERN_PROCARGS2`, `/proc/<pid>/cmdline`). Read **only** for a process whose `exe_path` is a
    /// trusted `credmgr` executable (30 B-5), to tell a `credmgr run` barrier; `None` when unreadable.
    fn arg1(&self, p: ProcRef) -> Option<String>;
    fn session_leader(&self, p: ProcRef) -> Option<ProcRef>; // Unix `getsid`; Windows: None
}
```

The process-identity split across documents: this crate owns the types and the reads (`ProcStart`, `ProcRef`,
`PeerIdentity`, `ProcessTable`, `SystemProcessTable`, `describe`); `30_TOKENS_AND_AGENT_SCOPE.md` owns every
decision taken from them (the login binding, B-1…B-9); `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §2` lists them as seams
3 and 4 and owns nothing; `33_USE_WITHOUT_REVEAL.md` owns what `credmgr run` puts into a child and uses no type from
here.

Every `ProcessTable` method re-reads the start time of the pid it answers for and returns `None` when it differs from
the `ProcRef` asked about. That makes each answer about *that* process, not a later one that reused the pid.
Resolution is per OS: microseconds on macOS; clock ticks (usually 10 ms) on Linux, where a pid reused within one tick
under a pid-wrapping fork storm would compare equal — a 2.1 residual, closed there by holding a `pidfd` where a
binding needs one (recorded, not designed here); 100 ns on Windows.

### 6.2 Rules on Unix (built today; preserved bit for bit)

1. **I-1.** Every accepted connection is identified before a byte is read. Identification failure (the credential
   `getsockopt` fails) closes the connection with no frame and one diagnostic-log line `peer result=unidentified`
   (`server.rs:423-433`).
2. **I-2.** `peer.owner != OwnerId::current()` closes the connection with no frame and `peer result=not_owner`
   (`server.rs:434-441`). The broker reads `OwnerId::current()` once at start (today: per connection; `getuid` cannot
   change in this process, so the result is identical).
3. **I-3.** The pid comes from the same `getsockopt` call family as the uid (`LOCAL_PEERPID` / `SO_PEERCRED`); `start`
   is read by `proc_pidinfo(PROC_PIDTBSDINFO)` / `/proc/<pid>/stat` immediately after, and `None` on failure.
4. **I-4.** `cwd` keeps today's per-OS reading exactly: macOS strict UTF-8 or `None`, Linux lossy. The difference is
   recorded, not fixed here (fixing it would change which folders match on Linux).
5. **I-5.** The listener's folder is `0700` and the socket `0600` (`server.rs:961-997`). These stop *other* accounts;
   I-2 is the invariant and is enforced in code regardless of modes.
6. **I-6.** The backoff and the rate limiter key on `OwnerId` instead of `u32`. Because I-2 admits only one owner, both
   maps hold one key; the change is a type change with no behavioural effect.

How the broker's existing checks read on the new type:

| Check | Today | On `PeerIdentity` |
|---|---|---|
| Owner gate | `peer_is_owner(peer, owning_uid())` | `peer.owner == broker_owner` |
| Agent recognition (ADR-148 §P1-5, K-21): an agent token, or no token from inside a registered project folder | `state.rs:759-770` via `scope.bound_workdir` (from `peer.cwd`) | unchanged, reads `peer.cwd`; with `cwd == None` (always on Windows) a token-less caller is **not** recognised. `30_TOKENS_AND_AGENT_SCOPE.md` makes agent tokens the scope and binds owner logins to a process, which is what replaces this signal where it is absent |
| Passive poll (ADR-090, ADR-175): no token, op `vault.status` or `vault.approval_get` | `server.rs:653-654` | unchanged; it reads no peer field and is identical on every OS |
| Who-asked text in the Touch ID dialog (ADR-148 §P1-5) | `peer::describe` | `credmgr_ipc::describe(&dyn ProcessTable, &PeerIdentity)`, same output |

### 6.3 Rules on Windows — **planned for 2.1**

1. **W-1.** The pipe is created with `CreateNamedPipeW(PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, …)` — blocking I/O, no overlapped
   mode, as on Unix. `FILE_FLAG_FIRST_PIPE_INSTANCE` makes the first `CreateNamedPipeW` fail if
   any process already owns the name; the broker then refuses to start with the same message as `AddrInUse` today.
2. **W-2.** The security descriptor grants `GENERIC_READ | GENERIC_WRITE` to the owner SID only, is protected
   (no inherited ACEs) and names no `ALL APPLICATION PACKAGES` ACE, so AppContainer processes of the same user cannot
   open it.
3. **W-3.** On connect, the broker reads the client pid with `GetNamedPipeClientProcessId` and the client's SID with
   `ImpersonateNamedPipeClient` → `OpenThreadToken` → `GetTokenInformation(TokenUser)` → `RevertToSelf` (impersonation
   works where `OpenProcess` on a protected process would be denied). A SID that is not the owner's closes the pipe
   instance with no frame — I-2's analogue, enforced in code, not left to the DACL.
4. **W-4.** `cwd` is `None`. Reading another process's working directory needs `ReadProcessMemory` into its PEB, which
   is neither cheap nor reliable; it is not attempted.
5. **W-5.** The **client** checks the server: `GetNamedPipeServerProcessId` → the server's SID by the same token path
   (via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`); a server SID that is not the client's own SID is refused
   before the request is written (`IpcError::ForeignServer`). This is what makes a squatted pipe name harmless across
   accounts.

**Recommended:** implement W-1…W-5 directly over `windows-sys` in `crates/ipc/src/sys/windows.rs`, and remove
`interprocess` from `credmgr-brokerd`. Reason: every rule above needs a specific flag or the raw handle
(`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, an explicit security descriptor,
`GetNamedPipeClientProcessId`, impersonation), the Unix side was written against raw `std` for the same reason
(`Cargo.toml` comment on `interprocess`), and one thin binding crate maintained by the OS vendor keeps the dependency
tree smaller than a portability layer whose defaults we would override everywhere. Rejected: `interprocess` — it would
have to expose and honour each of those flags and the handle, which must be verified per release; its value is the
async and cross-platform abstraction this crate does not want. The `windows-sys` version is chosen under X01's MSRV.

### 6.4 The process-tree root, per OS

`peer.rs:233-238` hard-codes the name shown for the end of the ancestor chain: `launchd` on macOS, `init` elsewhere.
That is display text only, and on most Linux systems it is wrong (pid 1 is `systemd`). The contract:

- **T-1.** `describe` shows the real executable name of pid 1 (`exe_name`), falling back to today's constant only when
  it cannot be read.
- **T-2.** No decision may depend on a process **name** reaching the root. A walk ends at: pid ≤ 1, a `None` from the
  table, a start time that does not match, or a step cap (`MAX_ANCESTORS`, 32 today; `30_TOKENS_AND_AGENT_SCOPE.md`
  uses 64 for its own walk).
- **T-3.** Per OS, what "the root" is: macOS — pid 1 (`launchd`); an orphan is re-parented to it. Linux — pid 1 of the
  peer's pid namespace (`systemd`, `init`, or a container's entry point), **or a subreaper** (`PR_SET_CHILD_SUBREAPER`:
  `systemd --user`, some terminal multiplexers), so an orphan may land on a process that is not pid 1; a walk must not
  treat "reached pid 1" as the only sign of detachment. Windows — there is no root: a parent pid is not maintained
  after the parent exits, so the walk ends when the parent is gone **or its creation time is later than the child's**
  (the pid was reused).
- **T-4.** The broker reads only processes of its own owner (`owner_of`); a step whose owner differs ends the walk.

## 7. Framing (unchanged)

`credmgr-ipc` moves the framing code; it does not change one byte on the wire.

```text
request  := json-object LF            ; UTF-8, at most 128 MiB including the LF (REQUEST_LINE_MAX)
response := json-object LF            ; one per request, same order
```

1. **F-1.** The server keeps reading requests on one connection until EOF (`server.rs:445-524`). Every client in the
   tree today sends one request per connection; that stays the clients' choice.
2. **F-2.** Over-long, non-UTF-8 and non-JSON requests are answered exactly as §2.2 lists, with `id: "?"`. The crate
   provides the byte-level half (`read_line_capped`, returning `Eof | Line | TooLong`); the JSON-level half stays in
   `server.rs`.
3. **F-3.** Clients send a fresh request id per call and refuse a reply whose `id` is neither theirs nor `"?"`. Today
   only the shell does (§2.3); the CLI and MCP switch from the constant `"1"` to the counter when they adopt the crate.
   The broker echoes whatever id it was sent, so this changes nothing for the server. Mixed versions (checked in
   review): an rc.3 client against a 2.0.0 broker sends `"1"` and checks nothing — unchanged; a 2.0.0 client against
   an rc.3 broker gets its id echoed — unchanged. There is no negotiation, so there is nothing to downgrade at this
   layer; what does change between those versions is above it (`30_TOKENS_AND_AGENT_SCOPE.md §4.5` M-4, and the
   `binding` echo of `30_TOKENS_AND_AGENT_SCOPE.md §4.3` B-1).
4. **F-4.** The client caps a reply line at `RESPONSE_LINE_MAX = 256 MiB` (a revealed batch can be large; today
   uncapped). Over the cap: `IpcError::TooLarge`, connection dropped. This is the one client-visible behaviour the crate
   adds; no broker reply in the endpoint matrix approaches it.
5. **F-5.** Buffers that may hold a request (passphrases, values) or a reply (revealed values, a new bearer) are
   `Zeroizing<Vec<u8>>` on both sides; this is today's server behaviour (`server.rs:446-451`, ADR-156) and the shell's
   (`transport.rs:116`), extended to the CLI and MCP. The crate takes `zeroize` as its one non-std dependency besides
   `libc`; `zeroize` is not a crypto crate and is already in every graph.

## 8. The API

### 8.1 Listener (broker)

```rust
pub struct Listener { /* the bound socket or pipe */ }

pub struct ListenerOptions {
    /// Close a connection that sends no complete request for this long. Today: none. See §10 step 6.
    pub idle_timeout: Option<std::time::Duration>,
}

impl Listener {
    /// Unix: refuse if a live broker answers (AddrInUse); remove a dead socket file; check the run folder (§9.2 L-1..L-3);
    /// bind; chmod 0600. Windows: W-1, W-2.
    pub fn bind(endpoint: &Endpoint, opts: ListenerOptions) -> Result<Listener, IpcError>;
    /// Blocking. Each accepted connection is already identified (I-1) and owner-checked (I-2); a connection that fails
    /// either is closed here and never returned.
    pub fn accept(&self, broker_owner: &OwnerId) -> Result<Connection, IpcError>;
}

pub struct Connection { pub peer: PeerIdentity, /* stream */ }
impl Connection {
    pub fn read_request(&mut self, buf: &mut zeroize::Zeroizing<Vec<u8>>) -> std::io::Result<LineRead>;
    pub fn write_reply(&mut self, line: &[u8]) -> std::io::Result<()>; // appends LF
}

/// Whether a broker answers on `endpoint` (a connect that succeeds). `main.rs:84-86` and `credmgr restore` use it.
/// `Err` only for a mechanism this target lacks (§9.1); callers treat `Err` as "refuse", never as "not serving".
pub fn broker_is_serving(endpoint: &Endpoint) -> Result<bool, IpcError>;
```

Threads stay as today: `server::run` spawns one per `Connection`. Blocking I/O everywhere; no async runtime (R-C1).

### 8.2 Client (CLI, MCP, shell)

```rust
pub struct ClientOptions {
    /// None: wait for ever (today's CLI and MCP). The shell passes 30 s (today's READ_TIMEOUT).
    pub read_timeout: Option<std::time::Duration>,
}

/// One round trip: connect, write `request_line` + LF, read one line (≤ RESPONSE_LINE_MAX), close.
/// The caller builds and parses JSON; this function checks nothing about the content.
pub fn round_trip(endpoint: &Endpoint, request_line: &[u8], opts: &ClientOptions)
    -> Result<zeroize::Zeroizing<Vec<u8>>, IpcError>;

/// Request ids for F-3: decimal, monotonic per process, starting at 1.
pub fn next_request_id() -> String;
```

The id echo check (F-3) is a 10-line helper each client calls on the parsed JSON, `credmgr_ipc::check_echo(sent, got)`,
so the crate still does not parse JSON.

### 8.3 Errors

```rust
#[derive(Debug)]
pub enum IpcError {
    NotRunning(std::io::Error),        // ENOENT, ECONNREFUSED; ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY after retry
    Connect(std::io::Error),           // any other connect failure (EACCES, …)
    PathTooLong { len: usize, max: usize },
    AlreadyServing,                    // bind: a live broker answers / first-instance refused
    RunDirUnsafe(&'static str),        // bind: §9.2 L-1..L-3, a static reason, never a path
    ForeignServer,                     // client: W-5 (Windows), or the Unix check of §9.4 when built
    Io(std::io::Error),                // read/write after connect
    TimedOut(std::time::Duration),     // "no answer in time; the broker may still have done it"
    Closed,                            // EOF before any reply byte
    TooLarge { limit: usize },         // F-4
    Unsupported(&'static str),         // §9.1: the Windows arm before 2.1; a static reason, never a path
}
```

**Mapping — no wire code is added.** `IpcError` never reaches the wire: the broker answers only after a connection is
identified, and the 28 wire codes (`server.rs:157-188`) describe decisions about requests. On the client side:

| `IpcError` | CLI / MCP message (as today, or new text) | Shell `BridgeError.code` |
|---|---|---|
| `NotRunning`, `Connect` | "could not connect to credmgrd: … (is it running?)" (today `TransportError::Connect`) | `broker_unreachable` |
| `PathTooLong` | E-2's text (new) | `broker_unreachable`, message E-2 |
| `ForeignServer` | "something other than your own credmgrd is answering on the broker socket; nothing was sent" (new) | `broker_unreachable` |
| `Io`, `Closed`, `TimedOut` | today's `Io` / "closed the connection with no response" | `broker_unreachable` (today's text for timeouts) |
| `TooLarge` | "credmgrd sent a reply larger than 256 MiB" (new) | `malformed_response` |
| reply not JSON / no `ok` / id mismatch (client-side, not `IpcError`) | today's `Malformed` | `malformed_response` |
| `AlreadyServing`, `RunDirUnsafe` | broker start-up only: `main.rs` exit reasons `another_broker_serving` / new `run_dir_unsafe` | — |
| `Unsupported` | not reachable in practice: each binary refuses to start on Windows before any call (§9.1) | `platform_unsupported` (kept) |

The shell's `platform_unsupported` code (`transport.rs:126-138`) **stays**: it is the shell's form of `Unsupported`.

## 9. Rules that hold across platforms

### 9.1 Fail closed (register X02)

The rule is `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`, stated once there; this crate applies it as follows.

- **FC-1.** `credmgr-ipc` provides every type and function on every target. Until `sys/windows.rs` lands (2.1), the
  Windows arms of `Listener::bind`, `Listener::accept`, `round_trip`, `broker_is_serving` (its signature is `Result<bool, IpcError>` so that a missing
  mechanism refuses instead of answering "nothing is serving"), `OwnerId::current` and every `SystemProcessTable`
  method return `IpcError::Unsupported("named-pipe transport: planned for 2.1")` (or `None` from a table method, whose
  callers already refuse on `None`, 30 B-1/B-4). A target that is neither `unix` nor `windows` gets
  `compile_error!`.
- **FC-2.** `credmgrd`, `credmgr` and the shell refuse to start on Windows at the first line of `main`
  (`32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`), so the refusals of FC-1 are a second wall, not the first.
- **FC-3.** No `#[cfg(windows)]` arm anywhere in `credmgr-ipc` returns `Ok`, an empty identity, or a default owner.
  Checked by `ipc_has_no_permissive_windows_arm` (a source scan) and by `tools/check_platform_stubs.py`.

### 9.2 Listener safety on Unix

- **L-1.** Before `bind`, `lstat` the run folder: it must be a directory (not a symlink), owned by the broker's owner.
  Otherwise `RunDirUnsafe("run folder is a symlink" | "run folder belongs to another account")` and the broker exits.
  Today `secure_socket_dir` chmods through a symlink (`server.rs:964`).
- **L-2.** Then `chmod 0700` it (today's behaviour), then re-`lstat` and refuse if it is still not `0700`.
- **L-3.** The socket is never visible at its path with a looser mode than `0600`. *Amended 2026-12-04:* it is bound at a
  temporary name in the `0700` run folder, set `0600`, then renamed into place (a bound socket keeps listening across a
  rename). The first build set the process umask around `bind`; the umask is process-wide, so for that moment every
  other thread's new directories were created `0600` and failed with `EACCES` (seen in parallel tests on the
  self-hosted runner; `sys::unix::tests::binding_never_changes_other_threads_new_directories` reproduces it).
- **L-4.** The stale-socket replacement keeps today's order (connect test, then `remove_file`, then `bind`). It is a
  check-then-act race between two brokers starting at once; the per-vault `flock` (ADR-076) is what stops two brokers
  writing one vault, and the loser of the `bind` exits with `AlreadyServing`. Recorded, not changed.

### 9.3 Timeouts

- **TO-1.** Client: `ClientOptions.read_timeout` as today per client (CLI and MCP none, shell 30 s). A timeout means "I
  did not learn the answer", never "it did not happen" (the shell's wording, `transport.rs:12-16`), and the message
  says so.
- **TO-2.** Server: `ListenerOptions.idle_timeout` defaults to `None` in the extraction step (zero behaviour change) and
  is set to 10 minutes in §10 step 6: a connection that has not delivered a complete line for 10 minutes is closed.
  Long-running ops (a Touch ID unlock waiting on a person) are unaffected: the timer runs only while the server is
  *reading*.

### 9.4 The client does not yet check the server (Unix)

A process running as the owner can bind `run/broker.sock` while no broker runs and receive what clients send —
including the passphrase of `vault.unlock`. Other accounts cannot (the vault folder is `0700`). This is adversary A6 /
an injected agent (A2) acting as the owner, and today nothing stops it. **Recommended (not scheduled here):** the
desktop shell and the CLI read the server's audit token (`getsockopt(LOCAL_PEERTOKEN)` on macOS) and refuse a server
whose executable does not satisfy CredMgr's code-signing requirement (`SecCodeCopyGuestWithAttributes` +
`SecCodeCheckValidity`), answering `IpcError::ForeignServer`. It needs Developer ID signing (register R01) to mean
anything, so it is a 2.0.x item after R01; §15 lists it as `IPC-9`.

**IPC-9a — the executable-path check, buildable for 2.0.0 (review 2026-11-27, recommended in §16 Q-2).** Waiting for
R01 leaves the unlock passphrase collectable by any same-account process for the whole life of 2.0.0, and the
window is real: the broker is down after a crash, during an update and before launchd starts it at login. A
same-account process on macOS cannot read keystrokes without an Input Monitoring grant or another process's memory
without `task_for_pid` rights, so the squatted socket is a genuine shortcut, not one more of many equivalent ones.
A check that needs no signing narrows it:

1. **S-1.** After `connect` and **before writing a byte**, `round_trip` reads the server's credentials from its end
   of the socket (`LOCAL_PEERCRED` + `LOCAL_PEERPID` on macOS, `SO_PEERCRED` on Linux — the calls the broker already
   makes, `peer.rs:41-133`, `:179-207`). The server's uid must equal the client's own. That these options report the
   *listening* process when read on the connecting end (macOS records the credentials at `listen`, Linux at
   `connect`/`listen`) is **unverified — check before building**, with a socketpair-free test against a real listener.
2. **S-2.** The server's `exe_path` (`proc_pidpath`, `/proc/<pid>/exe`) must equal one of: the `credmgrd` in the
   client's own executable directory, or `CredMgr.app/Contents/MacOS/credmgrd` of the bundle the client runs from.
   A debug build also accepts the path in `CREDMGR_BROKER_PATH` (release builds ignore it, the K-23 (a) rule for
   `CREDMGR_PRESENCE_HELPER`), so test harnesses whose broker and client live in different target folders work.
3. **S-3.** Any mismatch, or a credential that cannot be read, is `IpcError::ForeignServer` and nothing is written.

What it does not stop: an attacker who can replace the `credmgrd` file itself (a user-owned install is writable by
the owner) or inject code into the real broker (ad-hoc builds lack the hardened runtime). Those need the signature
form (IPC-9). Cost: S, inside step 6 of §10. Test: `the_client_refuses_a_server_that_is_not_the_sibling_credmgrd`
(a listener started by the test binary itself plays the squatter).

## 10. Migration plan

Each step is one pull request, reviewable alone, and leaves the tree green.

| Step | Change | Proven by | Size |
|---|---|---|---|
| 1 | Create `credmgr-paths` (move from `paths.rs`, re-export from store); keystore uses it (P-1) | `cargo test --workspace`; new `the_keystore_state_dir_is_the_store_state_dir_in_both_flavours` (with `--features mas`) | S |
| 2 | Create `credmgr-ipc` with the types, framing and Unix `sys/` moved from `peer.rs` and `server.rs` (`read_request_line`, `identify_peer`, `name_and_parent`, `describe`, `secure_socket_dir`, the bind sequence) — **zero behaviour change**: `ListenerOptions::idle_timeout = None`, no L-1/L-3 yet. `brokerd` uses it; `PeerInfo` becomes `pub type PeerInfo = PeerIdentity` with a constructor shim so the 52 test literals change mechanically | full workspace suite; `scripts/endpoint-matrix.py` (all 111 ops); `scripts/e2e-journey.sh`; `isolation.rs` I-1…I-32 | M |
| 3 | CLI transport → `round_trip` (and F-3 request ids) | `crates/cli/tests/broker_integration.rs`, `success_criteria.rs`, `vault_init.rs`; e2e journey | S |
| 4 | MCP transport → `round_trip`; `TransportError::Config` stays in `crates/mcp` (it is about the token, not the wire) | `crates/cli/tests/mcp_integration.rs`; `only_an_agent_token_is_ever_presented` | S |
| 5 | Desktop shell → `credmgr-paths` + `credmgr-ipc` (P-2, including `presence.rs::state_dir`); delete the copies and four drift guards; remove `interprocess` from `brokerd/Cargo.toml`; add `no_socket_code_outside_ipc` | `apps/desktop/src-tauri` `cargo test` (incl. `real_broker.rs`, `bridge_ops.rs`); `tests/real/` journeys | S |
| 6 | Behaviour changes, each named: E-2 length check, L-1…L-3, TO-2 idle timeout, F-4 reply cap, IPC-9a server check (if Q-2 is answered yes) | the new tests of §14; endpoint matrix; e2e journey | S |
| 7 | Windows arms of FC-1 (`Unsupported`), the start-up guard (FC-2), and the Windows compile-only leg (X05) as §11 states | the leg itself | S |
| 8 (2.1) | `sys/windows.rs`: W-1…W-5, E-5, T-3 Windows walk; remove the start-up guard | Windows tests of §14 on a Windows runner | M |

Steps 3–5 can land in any order after 2. Step 6 must follow 5 so every client sees E-2's message.

## 11. What this crate needs from the CI matrix

Owned by `32_PLATFORM_SEAMS_AND_CI_MATRIX.md`; the requirements are:

- **CI-1.** `cargo check --target x86_64-pc-windows-msvc -p credmgr-paths -p credmgr-ipc` passes (the platform-neutral
  types compile).
- **CI-2.** `cargo build --target x86_64-pc-windows-msvc -p credmgr-brokerd -p credmgr-cli` **succeeds** (stage 2 of
  `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §5.2`), and the source check of that stage finds the FC-2 start-up guard in each
  binary's `main`. A Windows arm that returns `Ok` is caught by FC-3's scan, not by a failing compile.
- **CI-3.** `cargo check --target aarch64-unknown-linux-gnu --workspace` and the Linux test job run the `credmgr-ipc`
  tests over a real socket (Linux `SO_PEERCRED` and `/proc` paths).

## 12. Per-OS status

| Capability | macOS | Linux | Windows |
|---|---|---|---|
| Listener and clients (Unix socket) | `built` (three copies) | `built`, exercised once on a self-hosted runner (`peer.rs:170-176`) | — |
| Named pipe listener and client | — | — | `planned` (2.1) |
| Owner gate | `built` (uid) | `built` (uid) | `planned` (SID, W-3) |
| Peer pid | `built` | `built` | `planned` |
| Peer start time (`ProcStart`) | `planned` (2.0.0) | `planned` (2.0.0, compiled and tested) | `planned` (2.1) |
| Peer cwd | `built`, best effort | `built`, best effort | never (W-4) |
| Process table walk | `partial` (`name_and_parent`, display only) | `partial` (same) | `planned` (2.1) |
| `credmgr-ipc` crate | `planned` (2.0.0) | `planned` (2.0.0) | compiles in 2.0.0, every transport call refuses (CI-1, CI-2, FC-1); transport `planned` (2.1) |
| One folder-rules crate | `planned` (2.0.0) | `planned` (2.0.0) | compiled in 2.0.0 (CI-1) |
| Client verifies server | executable path `planned` (2.0.0 if Q-2 = yes, IPC-9a); code signature `planned` (2.0.x, after R01, IPC-9) | executable path with IPC-9a's code (2.1) | `planned` (2.1, W-5) |

Nothing in this table promises Windows or Linux for 2.0.0; 2.0.0 is macOS on Apple Silicon (ADR-147 item 3).

## 13. Security analysis

What an attacker can and cannot do **at this layer**. Scope decisions are in `30_TOKENS_AND_AGENT_SCOPE.md`.

| Attacker | Can | Cannot | Covered by |
|---|---|---|---|
| Another local account (Unix) | see that the vault folder exists | traverse the `0700` vault or run folder; connect (folder mode); pass the uid gate if it somehow connects | I-2, I-5; `server.rs:1144` `peer_uid_gate_rejects_any_non_owning_uid`; new I-33 |
| Another local account (Windows, 2.1) | create a pipe with the predictable name before the broker starts | be served by the broker (W-1 refuses to start, so the owner sees an error); fool a client (W-5); open the owner's pipe (W-2, W-3) | new Windows tests below |
| Same account, ordinary process (A6, an injected agent A2) | connect and pass the owner gate — the uid is its own; read the environment of other same-account processes (`KERN_PROCARGS2` on macOS, `/proc/<pid>/environ` on Linux), so any bearer in an environment variable; squat the socket while no broker runs (§9.4) | nothing more *at this layer*: what it gets after connecting is the scope decision of doc 30 | accepted at this layer (`05_THREAT_MODEL.md §6` puts code execution as the owner out of reach of any user-space vault); §9.4 narrows squatting |
| Same account, races on the run folder | replace `run/` by a symlink before the broker starts | make the broker chmod or bind through it once L-1 lands | new `a_symlinked_run_folder_is_refused_before_bind` |
| Same account, hardlinks | hardlink the socket inode elsewhere | gain anything: the gate is on the peer, not on the path | — |
| Pid reuse | have a new process get an old pid | be taken for the old process by any `ProcessTable` answer (start time compared on every read) | new `a_reused_pid_is_not_the_process_it_replaced` |
| Lying in the process table | name an executable `zsh`, `chdir` anywhere, double-fork | change its uid, its start time or its parent links | `describe` is display only (T-2); doc 30 states what it decides from the table |
| Resource exhaustion (same account) | open many idle connections, each holding a thread | — today; after TO-2, hold a thread longer than 10 minutes without sending | new `an_idle_connection_is_closed_after_the_idle_timeout` |

Existing tests that cover this layer: `peer_uid_gate_rejects_any_non_owning_uid` (`server.rs:1144`),
`a_pre_existing_loose_run_folder_is_made_owner_only_before_the_bind` (`server.rs:1158`), the K-10 line-cap tests
beside `read_request_line`, `crates/cli/tests/broker_integration.rs` (real socket, real peer lookup), and the isolation
suite I-11/I-12 (scope from cwd, token over cwd), which build `PeerInfo` by hand and do not reach `peer.rs`.

## 14. Test plan

| Test | Where | Gate |
|---|---|---|
| `the_request_cap_is_128_mib_newline_included` (moved), `an_over_long_line_answers_once_and_closes`, `non_utf8_and_non_json_answer_with_question_mark_and_keep_the_connection` | `crates/ipc/src/framing.rs` + `crates/brokerd/tests/frames.rs` | workspace suite |
| `the_unix_endpoint_is_vault_run_broker_sock`, `a_socket_path_over_the_limit_is_refused_before_bind_and_connect`, MAS fit test (moved) | `crates/ipc/src/endpoint.rs` | workspace suite |
| `bind_refuses_when_a_live_broker_answers`, `bind_replaces_a_dead_socket_file`, `run_folder_0700_and_socket_0600_after_bind`, `a_symlinked_run_folder_is_refused_before_bind`, `the_socket_is_never_looser_than_0600` (bind, `0600`, rename), `binding_never_changes_other_threads_new_directories` (unit tests in `sys/unix.rs`) | `crates/ipc/tests/listener.rs` | workspace suite |
| `identifies_its_own_peer_owner_pid_start_and_cwd` (socketpair), `cwd_and_start_are_none_for_an_exited_peer`, `a_reused_pid_is_not_the_process_it_replaced` (fake table) | `crates/ipc/tests/peer.rs` | workspace suite; Linux job |
| `describe_names_the_real_root_or_falls_back` (T-1) | `crates/ipc/src/describe.rs` | workspace suite |
| `round_trip_times_out_when_asked_and_says_the_op_may_have_run`, `a_reply_over_256_mib_is_refused`, `check_echo_refuses_a_foreign_id_and_accepts_question_mark` | `crates/ipc/tests/client.rs` | workspace suite |
| `an_idle_connection_is_closed_after_the_idle_timeout` | `crates/ipc/tests/listener.rs` | workspace suite |
| `no_socket_code_outside_ipc`, `ipc_has_no_permissive_windows_arm`, `ipc_depends_on_no_crypto_and_no_json` (R-C1, R-C4, FC-3); `the_client_refuses_a_server_that_is_not_the_sibling_credmgrd` (IPC-9a) | `crates/ipc/tests/policy.rs` | workspace suite (drift guards, `13_TEST_PLAN.md §6`) |
| `the_keystore_state_dir_is_the_store_state_dir_in_both_flavours` | `crates/keystore/tests/paths.rs` | workspace suite, plus `--features mas` |
| `the_shell_uses_credmgr_ipc_for_its_endpoint` | `apps/desktop/src-tauri/tests/drift_guards.rs` | shell suite |
| **I-33** — a connection whose owner is not the broker's is closed before the first frame, over a real `Listener`, with the owner comparison driven through an injected `OwnerId` (a second account cannot be created in CI); and an identification failure closes the same way | `crates/brokerd/tests/isolation.rs` | isolation suite (every push, `13_TEST_PLAN.md §10`) |
| Windows (2.1): `the_pipe_is_first_instance_only`, `the_pipe_dacl_names_only_the_owner`, `the_broker_refuses_a_client_of_another_sid`, `the_client_refuses_a_server_of_another_sid`, `remote_clients_are_rejected` | `crates/ipc/tests/windows.rs` | Windows job (2.1) |
| Unchanged and re-run at step 2: the endpoint matrix (`scripts/endpoint-matrix.py`, every op), `scripts/e2e-journey.sh`, the desktop real-daemon journeys | — | release gate (`docs/history/finish-plan/gates.sh all`) |

## 15. Work breakdown

| Item | Register | Size | Blocks |
|---|---|---|---|
| `credmgr-paths` and the keystore fix (step 1) | X04 | S | X03 step 5 |
| `credmgr-ipc` extraction, zero change (step 2) | X03 | M | X07, X08 (they need `ProcStart` and `ProcessTable`), X05 |
| CLI, MCP, shell on the crate (steps 3–5) | X03, X04 | S each | X05 |
| Named behaviour changes (step 6) | X03 | S | — |
| Windows compile-only leg (step 7) | X05 | S | X12 |
| Client verifies server by executable path (`IPC-9a`, §9.4) | X03 step 6 | S | — |
| Client verifies server by code signature, macOS (`IPC-9`, §9.4) | new row | S–M | needs R01 |
| Windows transport (step 8) | X12 | M | Windows port |

## 16. Open questions for the operator

- **Q-1. Write the real Windows pipe code before 2.0.0, compiled but never run?** Recommended: **no** — before 2.0.0
  the Windows side of the crate only refuses (FC-1) and is compile-checked; the real named-pipe code is written in 2.1
  with a Windows machine to test it. Code that is compiled but never run is the "declared, never run" state
  `16_CROSS_PLATFORM.md §8.2` warns about. If answered yes: step 8 (size M) moves before 2.0.0, untested, and the
  per-OS table marks the transport `partial`.
- **Q-2. Should command-line tools and the app check that the program answering on the broker socket really is
  CredMgr's broker, before sending the unlock passphrase?** Today any program running as you could pretend to be
  the broker while it is stopped and collect the passphrase. Recommended: **yes, in two steps** — in 2.0.0, check the
  answering program's file location against the installed `credmgrd` (IPC-9a, size S; stops an impostor running from
  anywhere else); after Developer ID signing (R01), check its signature (IPC-9, S–M; also stops a replaced file). If
  answered "only after R01": until then the risk is accepted with an ID in `05_THREAT_MODEL.md §7`. If answered "no":
  the same, with no end date.
- **Q-3. Accept the four behaviour changes of step 6** (decided by the author, unowned until now): a 10-minute idle
  timeout on connections that send nothing; a 256 MiB cap on a reply the client will read; refusing a run folder that
  is a symlink or belongs to another account; refusing a vault folder whose socket path is too long, with a clear
  message. Recommended: **yes**, each with its own test. If any is answered no, that change is dropped from step 6
  and today's behaviour stays.

## 17. Connections

| Document / ADR | Why it matters here |
|---|---|
| ADR-001, ADR-019, ADR-025 | one enforcement point; no network; no listening port — the crate is local IPC only |
| ADR-035 | the shell's own workspace; §5 corrects its consequence, keeps its decision |
| ADR-076 | the per-vault `flock` that makes L-4's race harmless |
| ADR-090, ADR-175 | the passive-poll rule, unchanged and peer-independent (§6.2) |
| ADR-147, ADR-176, ADR-177 | Windows is 2.1; the foundation is 2.0.0 |
| ADR-148 §P1-5, K-21 | agent recognition and the who-asked text, now on `PeerIdentity` / `ProcessTable` |
| ADR-156 (K-10 (a)) | the 128 MiB request cap |
| ADR-159 | no paths in the daemon's own output — `IpcError` reasons are static |
| `02_ARCHITECTURE.md §2.2`, `§3` | the transport and peer identity as currently described; both change when this is built |
| `10_API_AND_MCP.md §1.1`, `§1.4` | the framing and the transport invariants |
| `16_CROSS_PLATFORM.md §5`, `§6` | the earlier cross-platform intent this document replaces for transport and paths |
| `05_THREAT_MODEL.md §3.2`, `§6` | the broker's ingress; what same-account code is out of scope |
| `30_TOKENS_AND_AGENT_SCOPE.md` | consumes `PeerIdentity.start`, `ProcRef` and `ProcessTable` |
| `31_FORMAT_VERSIONING_AND_UPGRADE.md` | versioning above the framing |
| `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | owns the CI legs §11 requires |

Corpus sections that become wrong when this is built: `02_ARCHITECTURE.md §2.2` (the `interprocess` sentence and the
drift-guarded duplication), `§3` (`PeerInfo`, the Linux status), `§9` (the crate graph gains two crates);
`10_API_AND_MCP.md §1.1` (evidence paths), `§1.3` (already stale: 28 variants); `16_CROSS_PLATFORM.md §5.1`–`§5.3`
(named-pipe design, `interprocess`, the "compiles with no listener" claim), `§6` (the pinned duplication),
`§8.2` (the compile-only leg exists); `05_THREAT_MODEL.md §3.2` (ingress description); `13_TEST_PLAN.md §4` (I-33)
and `§6` (new drift guards); ADR-035's consequence paragraph (§5).

## 18. Source

Read for this document: `crates/brokerd/src/{server.rs, peer.rs, main.rs, lib.rs, scope.rs, protocol.rs, state.rs,
auth_backoff.rs, rate_limit.rs}`, `crates/brokerd/Cargo.toml`; `crates/cli/src/transport.rs`;
`crates/mcp/src/transport.rs`; `apps/desktop/src-tauri/src/{transport.rs, vault_paths.rs, error.rs}`,
`apps/desktop/src-tauri/Cargo.toml`, `apps/desktop/src-tauri/rust-toolchain.toml`,
`apps/desktop/src-tauri/tests/drift_guards.rs` (test names); `crates/store/src/paths.rs`;
`crates/keystore/src/software.rs`, `crates/keystore/Cargo.toml`; `crates/core/Cargo.toml`; `crates/cli/tests/
{broker_integration.rs, code_not_on_argv.rs}`; `scripts/{endpoint-matrix.py, e2e-journey.sh}` (headers);
`docs/{02_ARCHITECTURE.md §2–§3, 05_THREAT_MODEL.md §1–§7, 06_ACCESS_GRAPH.md §4, 10_API_AND_MCP.md §1 and §3.4,
13_TEST_PLAN.md §4, 16_CROSS_PLATFORM.md §5–§8}`; `14_DECISIONS.md` ADR-020, ADR-035, ADR-057, ADR-090, ADR-147,
ADR-153, ADR-155, ADR-164, ADR-174, ADR-175, ADR-176 and ADR-177; `OPEN_WORK_REGISTER.md` (repository root) rows
X01–X09, M01, M07 and section B. No code was built or run for this document.

## Review record (2026-11-27)

| Challenged | Found | Changed |
|---|---|---|
| Citations (19 sampled at `97ae7d3`: `server.rs:8-9`, `:157` (28 codes, listed), `:413`, `:421`, `:529`, `:545`, `:961`, `:974`, no `set_read_timeout`; `lib.rs:20`, `:25`; `scope.rs:9`; `main.rs:84-86`, `:225`; `protocol.rs:17-25`; `peer.rs:16`, `:41`, `:130`, `:179`, `:223`, `:230-240`; `software.rs:115`, `:212`, `:241`; `paths.rs:269`, `:446`; `brokerd/Cargo.toml:55`; shell `Cargo.toml:43`) | All facts hold; `peer.rs` and `paths.rs` line numbers drifted; the `PeerInfo` literals are in 21 files, not 22 | Line numbers and the file count corrected |
| Fail-closed form on Windows (FC-1/FC-2/CI-2 against `32` §3.1 and the code's `compile_error!`) | Contradiction; a `credmgrd` that must fail to compile makes the Windows leg prove almost nothing | One rule, stated in `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`; FC-1…FC-3 now apply it (Windows arms return `IpcError::Unsupported`, binaries refuse at start); `IpcError::Unsupported` added; `broker_is_serving` returns `Result`; CI-2 inverted to "must compile, guard present"; `platform_unsupported` kept |
| Folder rules "three times" | Four code copies (the shell's `presence.rs::state_dir` was missing; it also lacks the App Store branch) plus a wrong prose copy in `core/src/settings.rs`; the new `state_dir_rules_agree.rs` skips the App Store flavour | §2.5 rewritten; P-1, P-2 extended; new P-0: `credmgr-paths` owns the state-folder layout (`StatePaths`), including the per-vault `vaults/<id>/` paths of 29 and 31 and the agent-token files of 30, with `vault.id` validated before it is joined |
| ADR-035 "that reason stands" against ADR-178 | Under ADR-178 both workspaces build at 1.94.1 with a 1.89 floor, so the `edition2024` reason is gone; the split stays for ADR-178 item 4's reason | §5 corrected; R-C3 names ADR-178 instead of 1.78 |
| Process identity shared with 30, 32, 33 | Names agree (`ProcStart`, `ProcRef`, `ProcessTable`); but 30's allow-list by executable **basename** is defeated by renaming, and `credmgr run` could not be told apart from other `credmgr` processes | `ProcessTable` gains `exe_path` (decisions) and `arg1` (only for trusted `credmgr`); `exe_name` is display only; the ownership split across 28/30/32/33 is stated in §6.1 |
| Pid reuse | Sound on macOS (µs start times); on Linux the start time has tick resolution | Recorded as a 2.1 residual with its remedy (`pidfd`) |
| Socket squatting while the broker is down (the author's own Q-2) | Deferring every check to after R01 leaves the passphrase collectable for all of 2.0.0; a same-account process cannot otherwise read keystrokes or memory without TCC or `task_for_pid` rights, so this is a real shortcut | IPC-9a: an executable-path check of the server before the first byte, buildable without signing (S); the client-side meaning of `LOCAL_PEERCRED` marked unverified; Q-2 rewritten with costs |
| Request-id echo and reply cap across rc.3 / 2.0.0 | No negotiation exists, so nothing to downgrade at this layer; the real mixed-version hazards are above it (30 M-4, B-1 binding echo) | F-3 says so and points there |
| Open questions | Q-1 and Q-2 stand, sharpened; four behaviour changes of step 6 were decided without an owner | Q-1, Q-2 rewritten for a non-specialist with costs; Q-3 added |
| Sizes (X03 M, X04 S in the register) | Step 2 M plus five S steps (one more with IPC-9a) — the upper end of M | Stated; no change to the register needed beyond IPC-9a's S |
