<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-176 and ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Platform seams and the CI matrix

`CredMgr V2` · every place the code depends on the operating system, the rule that keeps a missing implementation
from passing as a working one, lock-on-sleep owned by the broker, and the build and test matrix that proves each
claim · `2026-11-27`

> **Status.** A design, not a description of built work, except where a row says `built`. It answers register rows
> M05 (this document), X02 (fail-closed stubs), X05 (Windows compile-only leg), X09 (session-lock observers in the
> broker), X13 (conformance suite, cross-OS journey, split suite), X14 (macOS-only calls outside the keystore), T07
> (missing CI coverage) and T18 (one run per commit), and it carries the CI leg of X01 (minimum Rust version, decided
> in its own ADR). `2.0.0` is macOS on Apple Silicon only (ADR-147 item 3, ADR-176 item 3, ADR-177 item 7): every
> Windows and Linux statement below is `planned` and is foundation work for the `2.1` ports, not a promise for
> `2.0.0`. The inventory in §2 was read from the code on 2026-11-27 (branch point `ab1b878`): **36 seams, 20 silent
> fallbacks, 9 macOS-only behaviours outside the keystore.** Two corrections to the register come out of it: the
> vault lock is `crates/brokerd/src/state/rotate/vault_lock.rs`, not `store/src/vault_lock.rs`; and the folder rules
> exist **four** times, not three (§2, row 15).
>
> **Changed in code since the inventory was read (commit `97ae7d3`, review 2026-11-27).** The non-Unix bodies of
> rows 7, 8, 9, 10, 11 (`lock_page`), two of row 17's four (`key_file_health`, `sync_dir`) and the CLI half of row 30
> are now `#[cfg(not(unix))] compile_error!(…)` — eleven `compile_error!` items in five files: `store/src/atomic.rs`
> (four), `brokerd/src/state/rotate/vault_lock.rs` (one), `brokerd/src/locked_key.rs` (one),
> `keystore/src/machine_lock.rs` (two) and `cli/src/agent.rs` (three). Seven of the 20 silent fallbacks are therefore
> gone; **13 remain** (row 11 at the report level, row 17's directory mode and check-then-open, rows 18, 19, 22, 26,
> 29, the shell half of row 30, 31, 32 and row 33 twice). The line numbers in the table are those of `ab1b878`;
> `97ae7d3` shifted `store/src/paths.rs` by up to four lines (`VaultPaths::nodes_dir` deleted) and the five files
> above around their non-Unix arms. §3.1 now decides what those eleven items become.

---

## 1. Scope and non-goals

**In scope.** The operating-system boundary of the security workspace (`v2/crates/*`) and of the desktop shell
(`v2/apps/desktop/src-tauri`); the rule for code that has no implementation on a target; the broker's own observers
for sleep, screen lock and user switch; the CI targets, jobs, triggers and evidence rules; the order in which the
remaining macOS-only calls move behind neutral interfaces.

**Owned by sibling documents and only listed here.** Transport, framing, the opaque owner identity and peer identity
(`28_IPC_AND_PEER_IDENTITY.md`). Device key, counter anchor, the keystore backend contract and the Secure Enclave
helper's call sites (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`). Agent tokens and the owner-token binding
(`30_TOKENS_AND_AGENT_SCOPE.md`). Code signing, self-integrity and the updater (`34_UPDATE_AND_SELF_INTEGRITY.md`).
The minimum Rust version itself (its ADR; this document carries only the CI leg that proves it).

**Non-goals.** No Windows or Linux port is designed here beyond the interface each seam must sit behind and its
`planned` mapping (`16_CROSS_PLATFORM.md §4` and §5 keep the port designs, register rows M03 and M04 extend them). No
packaging. No change to the wire protocol (`10_API_AND_MCP.md §1`) other than two additive `vault.status` fields in
§4. No setting that turns lock-on-sleep off.

**Vocabulary.** `built` / `partial` / `planned`, as in ADR-059. "Silent fallback": code compiled for a target where
the real mechanism does not exist, which returns success or a neutral value for a safety-relevant operation and tells
nobody. "Fail closed": the same situation answered by a compile error or a returned error that names the missing
mechanism.

---

## 2. Platform seams — the inventory

Columns: **macOS today** is the shipping platform. **Linux today**: the security workspace compiles and its whole
suite passes on Linux x86_64 on the self-hosted runner (1462 tests, 94 binaries, 2026-11-27 on `0f1139a`); the
desktop shell's Rust suite last ran on a hosted Linux runner before the hosted runners became unavailable on the
private repository. **Windows today** is read from the code: nothing has been compiled for Windows since
`build.yml`'s one run (`build.yml:27-31` records that the workspace did not compile and the leg was removed). "Fails to
compile" means an ungated `std::os::unix` use — loud, not silent. Register rows in the last column.

| # | Seam | Where (file:line) | macOS today | Linux today | Windows today | Abstraction it belongs behind | Row |
|---|---|---|---|---|---|---|---|
| 1 | Broker listener | `brokerd/src/server.rs:8-9`, `:961-1013`; `brokerd/src/lib.rs:20-26` (`peer`, `server` are `#[cfg(unix)]`) | `built`, UDS `0600` in a `0700` dir | compiles, works | lib compiles without a listener; the binary fails (`brokerd/src/main.rs:85`) | `credmgr-ipc` `Listener` → `28_IPC_AND_PEER_IDENTITY.md` | X03 |
| 2 | Client transports (three copies) and "is a broker serving" probes | `cli/src/transport.rs:64`; `mcp/src/transport.rs:131`; `src-tauri/src/transport.rs:67-138`; `brokerd/src/main.rs:85`; `cli/src/main.rs:2722` | `built` | works | CLI and MCP fail to compile; the shell has a fail-closed stub (`transport.rs:126-138`, `platform_unsupported`) | `credmgr-ipc` `Endpoint::connect` → 28 | X03 |
| 3 | Peer identity (uid, pid, cwd) | `brokerd/src/peer.rs:32-163` (macOS `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `proc_pidinfo`), `:165-218` (`SO_PEERCRED`, `/proc/<pid>/cwd`), `:219-224` (`getuid`); since X03 PR-1 in `ipc/src/sys/` | `built` | `built`, exercised | absent | opaque `OwnerId` → 28 | X03 |
| 4 | Process inspection for the presence dialog | `brokerd/src/peer.rs:130`, `:211` (`name_and_parent`), `:236-240` (`ROOT_NAME` launchd/init), `:253` (`describe`); since X03 PR-1 `ipc/src/sys/` and `ipc/src/describe.rs` | `built` | `built` (`/proc`) | absent | `credmgr-ipc` peer description → 28 | X03 |
| 5 | Socket directory and file modes | `brokerd/src/server.rs:961-969` (`secure_socket_dir`), `:992-997`; since X03 PR-1 `ipc/src/sys/unix.rs` (`bind_listener`); since X03 PR-6 the folder checks are `open_broker_lock` (P-1…P-3) and the bind runs under umask `0177` (L-3) | `built` | works | absent | `Listener` owns its own access control (DACL on Windows) → 28 | X03 |
| 6 | Socket path length | `store/src/paths.rs:446` (`SOCKET_PATH_MAX = 103`), `:507-510` | `built` | limit is 107 on Linux; the macOS value is used everywhere (stricter, harmless) | n/a for a pipe name | `Endpoint` validation → 28 | X03 |
| 7 | File and directory permission bits | `store/src/atomic.rs:43-63` | `built` (`0700`/`0600`) | works | was a silent fallback (`Ok(())`); **since `97ae7d3` a compile error** (`atomic.rs:49-50`, `:59-60`) | `store::platform::restrict_dir/restrict_file` (ACL on Windows) | X02 |
| 8 | Durable rename (directory fsync) | `store/src/atomic.rs:162-177` (`fsync_dir`, public `sync_dir`) | `built` | works | was a silent fallback; **since `97ae7d3` a compile error** (`atomic.rs:164-167`) | `store::platform::sync_dir` (`FlushFileBuffers` on a directory handle) | X02 |
| 9 | Cross-device rename detection | `store/src/atomic.rs:228-235` | `built` (`EXDEV`) | works | returned `false` (failed closed: the rename error was returned); **since `97ae7d3` a compile error** (`atomic.rs:229-230`) | `store::platform::is_cross_device` | X02 |
| 10 | Exclusive vault lock (one broker per vault) | `brokerd/src/state/rotate/vault_lock.rs:105-131` (`O_NOFOLLOW`, `flock`), `:137-149` | `built` | works | was a silent fallback (no-follow skipped; `try_lock_exclusive` returned `Ok(())`); **since `97ae7d3` a compile error** for the whole non-Unix side (`vault_lock.rs:135-138`) | `std::fs::File::try_lock` (Rust 1.89; `flock` / `LockFileEx`) | X02, X01 |
| 11 | Memory locking of key pages | `brokerd/src/locked_key.rs:32-42`, `:98-119`, `:151-164` | `built` (`mlock`) | `built` (`mlock` + `MADV_DONTDUMP`) | was counted as a failure; **since `97ae7d3` `lock_page` is a compile error** (`locked_key.rs:115-118`) | `LockedKey` stays; the count must reach `vault.status` and the doctor — today `lock_failures()` (`:28`) has **no caller** outside its own module, so a refusal is reported once on stderr and then nowhere (**silent fallback** at the report level, every OS) | X02 |
| 12 | Core-dump and debugger hardening | none (`MADV_DONTDUMP` on Linux only, `locked_key.rs:100-104`) | `planned` (no `PT_DENY_ATTACH`, no `RLIMIT_CORE`) | `partial` (`MADV_DONTDUMP`; no `PR_SET_DUMPABLE`) | `planned` | `brokerd::harden::at_start()`, reported in `vault.status` | X02 (follow-on) |
| 13 | Secure Enclave helper, presence and device wrap | `keystore/src/secure_enclave.rs:103-133`; `keystore/src/presence_client.rs`; call sites `brokerd/src/state/presence.rs:362`, `brokerd/src/state/rotate.rs:865`, `cli/src/main.rs:772`, `:807`, `:1121`; shell `src-tauri/src/presence.rs:55-115` | `built` (ADR-098) | refuses (`PresenceRequired`, fails closed) | refuses | `DeviceKey` / presence traits → `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` | X06 |
| 14 | Counter anchor | `store/src/generation.rs`; `keystore/src/software.rs:212-238` | file outside the vault (`built`) | same | same | `CounterAnchor` → 29 | X06 |
| 15 | Folder rules (vault, state, log, socket) — **four copies** | `store/src/paths.rs:285-410` (the original, with the App Store branch); `keystore/src/software.rs:212-238` (state only, **no App Store branch**); `src-tauri/src/vault_paths.rs` (vault, socket, log, with the App Store branch, drift-guarded); `src-tauri/src/presence.rs:94-113` (`state_dir`, macOS only, **no App Store branch**, returns `None` elsewhere). Plus a prose copy that is wrong: `core/src/settings.rs:647` says the broker socket is in the state folder (it is `<vault>/run/broker.sock`). Since `97ae7d3`, `brokerd/tests/state_dir_rules_agree.rs` ties the store and keystore copies, and **skips** the App Store flavour — exactly where they differ | `built` | `built` (XDG) | branch written, never executed | `credmgr-paths`, one crate both workspaces link (`28_IPC_AND_PEER_IDENTITY.md §4.4`; ADR-178 lets the shell link it) | X04 |
| 16 | Home directory | `store/src/paths.rs:516-529`; `keystore/src/software.rs:240-252` (`expect` on a missing `HOME`/`USERPROFILE`) | `built` | `built` | written, never executed; panics rather than guesses (fails closed) | part of X04 | X04 |
| 17 | Machine-lock device key file: modes, no-follow, health, directory fsync | `keystore/src/machine_lock.rs:209`, `:266`, `:315-336` (`key_file_health`), `:347-372`, `:393-436` | `built` (ADR-165) | works | **since `97ae7d3`** `key_file_health` (`:332-333`) and `sync_dir` (`:431-434`) are compile errors; **two silent fallbacks remain**: the key directory is made without a mode on non-Unix (the `#[cfg(unix)]` blocks of `create_private_dir` have no other arm), and no-follow is a check-then-open (`open_no_follow`, `:354-360`, a race the Unix path does not have) | `store::platform` primitives (shared with rows 7-8) | X02 |
| 18 | Time Machine exclusion of the device key | `keystore/src/machine_lock.rs:491-651` (`/usr/bin/xattr`, `:503`, `:559-566`) | `built` (ADR-174 O-2) | `exclude_from_backups` returns `Ok(false)` (`:644-649`), "nothing to do" — **silent fallback** (no backup tool is asked) | same | `BackupExclusion` trait (macOS xattr; Linux and Windows `planned`: report "not supported" instead of `false`) | X14 |
| 19 | Synced-folder detection (iCloud, CloudStorage, Dropbox, File Provider) | `keystore/src/machine_lock.rs:740-870` (`synced_folder` `:831`, `xattr_names` `:804-825`) | `built` (ADR-174 O-3) | macOS paths only; `.dropbox` marker works; `xattr_names` empty — "not synced" answered without looking (**silent fallback**) | same | `SyncedFolderProbe` with per-OS provider tables | X14 |
| 20 | CLI clipboard copy and clear | `cli/src/clip.rs` (`select`: macOS to `pbcopy`/`pbpaste`, every other OS to `ClipError::PlatformUnsupported`; the clearer's process group gated `cfg(unix)`) | `built` (rc.2), unchanged by X14 | refuses with `platform_unsupported` before anything runs (X14, 2026-12-04; fails closed) | same refusal; compiles (X14, checked for `x86_64-pc-windows-msvc`) | `Clipboard` trait shared by CLI and shell, with concealed marking and history exclusion (still `planned`) | X14 |
| 21 | Desktop concealed clipboard | `src-tauri/src/clipboard.rs:144-170`, `:430` | `built` (`NSPasteboard`, concealed and transient markers) | `Unsupported` error (fails closed) | same | `Clipboard` trait (Windows: clipboard-history exclusion, S12; Linux: Wayland/X11) | X14 |
| 22 | Desktop auto-lock observers | `src-tauri/src/autolock.rs:272-357` (NSWorkspace sleep, screens sleep, session resign; distributed `com.apple.screenIsLocked`), `:359-364` | `built` | `observers::install` is empty (**silent fallback**; only the broker's idle timer runs) | same | superseded by row 23 (§4), which is built for macOS (2026-12-04, ADR-188); the app keeps its observer for the clipboard clear and the webview reload (§4.5) | X09 |
| 23 | Broker session-lock signal | `brokerd/src/session_watch.rs` (`SessionObserver`, the supervised helper `credmgr-session-watch`, SL-1 to SL-3); `external_lock_signal` in `brokerd/src/state.rs` is its one lock path; `brokerd/src/server.rs` (the 30-second tick runs SL-3, then the idle timer) | `built` 2026-12-04 (ADR-188; the Swift helper is written but not yet compiled or pressed on a Mac) | `source_unavailable` reported (no `zbus`); idle timer and SL-3 lock | `source_unavailable` reported (no `windows-sys`); idle timer and SL-3 lock | `SessionObserver` (§4); Linux logind and Windows observers remain (X11, X12) | X09 |
| 24 | Idle auto-lock | `brokerd/src/state.rs:2206` (`tick_autolock`), `brokerd/src/server.rs:956`, `:1002-1006` | `built` | `built` | portable, not built (no listener) | none needed | — |
| 25 | Start at login, daemon lifecycle | `src-tauri/src/login_agent.rs:155`, `:321-560` (launchd via `/bin/launchctl`, SMAppService under `mas`), `:567-611`; `v2/packaging/com.credmgr.brokerd.plist` | `built` (ADR-156, ADR-162) | `platform_unsupported` (fails closed) | same | `LoginAgent` trait (systemd user unit; Task Scheduler) | X11, X12 |
| 26 | Notifications | `src-tauri/src/approval_notify.rs:240-330`, `:363-368` (`UNUserNotificationCenter`) | `built` (ADR-173) | no notification; window attention only (**silent fallback** for a waiting approval) | same | `Notifier` trait (Tauri notification plugin or per-OS) | X14 |
| 27 | Tray / menu bar | `src-tauri/src/tray.rs:89`; `src-tauri/src/lib.rs:106-107` | `built` (Tauri) | Tauri, needs `libappindicator` (job installs it) | Tauri | Tauri already is the abstraction | — |
| 28 | Dock icon, window icon, reopen | `src-tauri/src/icon.rs:63-90`; `src-tauri/src/shell.rs:208-209` | `built` | window icon instead (reported in the receipt) | same | cosmetic; allowed difference (§3.3) | — |
| 29 | AI-client config locations | `core/src/agentcfg.rs:75-84` (macOS paths; used by `cli/src/agent.rs` and `src-tauri/src/agents.rs`) | `built` (ADR-141) | **silent fallback**: the macOS relative paths are joined to `$HOME`, so Claude Desktop and VS Code configs are looked for under `~/Library/...` on Linux | same | `ClientPaths::for_os` table in `core` (pure data, still I/O-free) | X14 |
| 30 | Agent config and `CREDMGR.md` writes: modes, no-follow | `cli/src/agent.rs:97-195`; `src-tauri/src/agents.rs:128-153` | `built` (ADR-148) | works | CLI: **since `97ae7d3` compile errors** (`agent.rs:104-105`, `:117-118`, `:186-189`); the shell's copy is **still a silent fallback** (`agents.rs:135-139`, `:151-152`, cited at `ab1b878`) | `store::platform` primitives | X02 |
| 31 | CLI editor scratch files | `cli/src/edit_cmd.rs:328-380` (`vi` default, `0700` dir and `0600` file on Unix only) | `built` | works | **silent fallback**: scratch file with inherited permissions | `store::platform` primitives | X02 |
| 32 | Presence key file | `keystore/src/presence_client.rs:49-58`, `:77-95` | `built` | not reached (no helper) | same; mode unix-only (**silent fallback** if ever reached) | `store::platform` primitives | X02 |
| 33 | Diagnostic logs: location and modes | `store/src/paths.rs:386-410`; `brokerd/src/diag_log.rs:85-97`; `src-tauri/src/diag_log.rs:47`, `:74` | `built` (ADR-159) | `built` | location written; files created with inherited permissions (**silent fallback**) | `store::platform` + X04 | X02, X04 |
| 34 | Code signing, self-integrity | none at run time (`21_RELEASE_AND_INTEGRITY.md §3`); `scripts/release-app.sh` signs ad hoc at build time | `planned` | `planned` | `planned` | → `34_UPDATE_AND_SELF_INTEGRITY.md` | R20 |
| 35 | Updater | none (`21_RELEASE_AND_INTEGRITY.md §4`) | `planned` | `planned` | `planned` | → 34 | R20 |
| 36 | Mac App Store containers | `store/src/paths.rs:442-480` (`mas` feature) | `built`, feature-gated | n/a | n/a | stays macOS-only by design | — |

**Headline numbers.** 36 seams. 20 silent fallbacks at `ab1b878`: rows 7, 8, 10 (two), 11, 17 (four), 18, 19, 22,
26, 29, 30 (two: CLI and shell), 31, 32, 33 (two: broker and shell) — counting each independent code path once; 13
at `97ae7d3` (see the status note). 9 macOS-only
behaviours outside the keystore abstraction (§6). Separately, several ungated Unix uses make the CLI, the MCP crate
and the broker binary fail to compile on Windows (rows 1-2, 20, `cli/src/stable.rs:333`, `cli/src/main.rs:2722`).
That failure is loud by construction and therefore correct; it ends with X03 and §6 order 4.

**Read with this table.** `16_CROSS_PLATFORM.md §2.2` still says no `mlock` exists; row 11 shows it does (ADR-156).
`16_CROSS_PLATFORM.md §6` says the folder rule "is duplicated once"; row 15 counts four places.
`02_ARCHITECTURE.md §2.4` says the sleep observer "does not exist"; the app has had one since C1 (row 22), and the
broker still has none (row 23).

---

## 3. The fail-closed rule (X02)

### 3.1 The rule — normative

1. **In the security workspace (`core`, `store`, `keystore`, `brokerd`, `cli`, `mcp`, and the planned `credmgr-ipc`)
   and in the desktop shell, no code compiled for a target may answer a safety-relevant operation with success or a
   neutral value when the mechanism it stands for does not exist on that target.** Safety-relevant means: access
   control on a file, directory, socket or pipe; durability (fsync of a file or directory); exclusion between
   processes; refusing to follow links; memory locking and dump exclusion; key-file health; backup exclusion and
   synced-folder detection; the location of a vault, state, log or AI-client config file; locking the vault on a
   session event; delivering a request that waits for the person.
2. Each such operation takes exactly one of three forms per target. **This is the one rule for every document of the
   foundation**; `28_IPC_AND_PEER_IDENTITY.md`, `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` and
   `31_FORMAT_VERSIONING_AND_UPGRADE.md` point here and do not restate it.
   - **implemented** — the real mechanism;
   - **refused at run time, on Windows only** — an explicit `#[cfg(windows)]` arm that returns `Err` of a dedicated
     kind (`io::ErrorKind::Unsupported` wrapped in the crate's error type with a stable code, e.g.
     `StoreError::PlatformUnsupported { what: "directory permissions" }`; `IpcError::Unsupported` in `credmgr-ipc`),
     so the caller stops. A primitive that returns a plain value today (`cli/src/agent.rs::original_mode -> u32`)
     becomes a `Result` so it can refuse. Every caller propagates the error; `let _ =` or `.ok()` on a refusal is
     the silent fallback this rule forbids, and the check of §3.2 looks for it;
   - **not compilable** — `compile_error!` for every target that is neither `unix` nor `windows`:
     `#[cfg(not(any(unix, windows)))] compile_error!("credmgr-store: no file-permission implementation for this target");`
     placed once per platform module, so an unknown target never gets a default.
   - **Belt and braces: the binaries refuse to start on Windows before 2.1.** `credmgrd`, `credmgr` (including
     `credmgr mcp`) and the desktop shell each carry, as the first statement of `main`, a `#[cfg(windows)]` block that
     prints `"<binary> does not run on Windows before CredMgr 2.1 (docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1)"`
     and exits with status 78, before any file, socket, environment variable or argument beyond `--version` is read.
     A run-time refusal in a library is only as strong as every caller's propagation; with this guard no Windows
     process ever reaches one. No Windows binary is distributed before 2.1: the compile leg (§5.2) uploads no
     artefact. Removed per binary in the 2.1 port, once its arms are implemented.
   - **The eleven `compile_error!` items that exist since `97ae7d3`** (status note) are already fail-closed and stay
     as they are until X05 stage 1. In that stage each `#[cfg(not(unix))] compile_error!` becomes
     `#[cfg(not(any(unix, windows)))] compile_error!` plus a `#[cfg(windows)]` arm returning the named refusal, with
     three exceptions: `vault_lock.rs` becomes `std::fs::File::try_lock` on every target (ADR-178; real
     `LockFileEx` exclusion on Windows, no arms, no `unsafe`); `locked_key.rs::lock_page`'s Windows arm returns
     `false` and counts, a **reported degradation** under item 3 (allowed only once row 11's count reaches
     `vault.status`); `machine_lock.rs::open_no_follow`'s run-time check-then-open arm becomes a refusal.
3. **A reported degradation is the only other form, and it is listed.** A mechanism that may legitimately be refused
   by the OS at run time (an `mlock` over `RLIMIT_MEMLOCK`, an observer that cannot register, a missing Secure Enclave)
   may degrade only if the degradation is (a) counted, (b) exposed in `vault.status` or `maintenance.doctor`, and (c)
   entered in the allowlist of §3.2 with the field that reports it. Row 11 is a degradation that fails (b) today.
4. **Cosmetic differences** (Dock versus window icon, row 28) are not safety-relevant and need no entry.
5. `#[cfg(not(unix))]` and `cfg!(not(target_os = …))` as the only guard of a safety-relevant body are forbidden in
   the crates above; the `windows` arm is written explicitly (`#[cfg(windows)]`), so the three forms are visible.

**Decided (review, 2026-11-27):** `Err` at run time on Windows plus the start-up guard, `compile_error!` on unknown
targets. Reason: what X05 has to prove before 2.0.0 is that **every** crate of the security workspace and the shell
type-checks and links for Windows, so that new ungated Unix code is caught on the pull request that adds it rather
than piling up for the 2.1 port. With `compile_error!` on Windows the leg could compile only `credmgr-core`,
`credmgr-paths` and the platform-neutral half of `credmgr-ipc` — almost nothing. Safety is unchanged: the start-up
guard means no Windows process runs, the library refusals mean that even code past the guard cannot create or open
a vault with open permissions or without exclusion, and no binary is shipped. Rework at 2.1 is the same either way
(each refusal arm or each `compile_error!` is replaced by the implementation). Rejected: `compile_error!` on Windows
(it would make X05 nearly empty until 2.1); keeping `Ok(())` with a comment (the state X02 removed).

**What becomes real rather than refused, at no port cost.** Row 10: with the 1.89 floor, `File::try_lock` gives the
vault lock a real `LockFileEx` on Windows and removes the `flock` `unsafe` block. Row 9 already fails closed.

### 3.2 The CI check — `tools/check_platform_stubs.py`

A stdlib-Python check beside `tools/corpus_check.py`, run in the Linux security job, in the self-hosted job and by
`gates.sh repo`.

- **Input.** Every `*.rs` file under `v2/crates/*/src` and `v2/apps/desktop/src-tauri/src` (test modules included —
  a test that only runs on Unix is fine; a test helper that fakes success is not).
- **What it finds.** Every item or block whose attribute is `#[cfg(not(unix))]`, `#[cfg(windows)]`,
  `#[cfg(not(target_os = "…"))]`, `#[cfg(not(any(…)))]` or `#[cfg(all(…, not(…)))]`, and every `if !cfg!(…)`
  branch. It extracts the body by brace matching (the files are rustfmt-formatted, so a line-and-brace scanner is
  sufficient; no Rust parser is needed).
- **Fails when** the body, after removing `let _ = <ident>;` lines and comments, is one of: `Ok(())`, `Ok(true)`,
  `Ok(false)`, `true`, `false`, `None`, `Some(Default::default())`, `Default::default()`, `Vec::new()`, `{}`, an
  integer literal, `Some(<Type>::default())`, or a function body that is empty — **unless** the block is preceded
  within three lines by a marker `// platform-degradation: <ID>` and `<ID>` exists in
  `tools/platform_degradations.json` with the fields `id`, `file`, `item`, `kind` (`degradation` — reported, §3.1
  item 3 — or `refusal` — the neutral value makes the caller refuse, as the three `return None` helper-locate
  branches do: `keystore/src/secure_enclave.rs:109`, `src-tauri/src/presence.rs:63`, and the test-only
  `presence_client.rs:257`, whose `None` ends in `PresenceRequired`), `why`, `reported_by` (the `vault.status` or
  doctor field, for a degradation), `row`. An entry whose `file`/`item` no longer exists also fails, so the list
  cannot rot.
- **Also fails when** a `#[cfg(unix)]` block calls `mode(`, `set_permissions(`, `from_mode(` or `custom_flags(` and
  the same function has no `#[cfg(windows)]` or `#[cfg(not(unix))]` arm — the missing-arm shape of rows 17, 30-33,
  where Windows silently gets default permissions because nothing is written for it.
- **Also fails when** a file under those roots uses `std::os::unix` or `libc::` outside any `cfg` that names `unix`
  or a Unix `target_os` **and** the crate is in the Windows compile set (§5.2) — the X05 leg would catch it later;
  the script catches it in seconds.
- **Self-test.** `python3 tools/check_platform_stubs.py --self-test` runs it over `tools/tests/platform_stubs/`
  fixtures (one of each failing shape, one marked degradation, one stale allowlist entry) and must report exactly the
  expected findings; the CI step runs the self-test first, so a check that cannot fail does not pass.
- **Also fails when** a call to a function that can return a `PlatformUnsupported` / `Unsupported` refusal has its
  result discarded (`let _ =`, `.ok();`, `.unwrap_or_default()`) — the caller-side silent fallback of §3.1 item 2.
- **Today (`97ae7d3`) it would report** 11 of the 13 remaining fallbacks (row 22 is an empty function; row 26 leaves
  only `let _ = notice;`, which is stripped). The two it cannot see by shape are row 11 (the refusal is counted but
  never reported — caught instead by a test that `vault.status` carries the count, §7) and row 29 (a data table that
  is wrong off macOS — caught by the per-OS table tests of §6 order 1). It reports none of the eleven `compile_error!`
  items: they are the third form.

**Recommended:** the script. Reason: no Clippy lint expresses "a cfg-gated body that returns success", and the shapes
are few and textual. Rejected: a custom `dylint` lint (needs a nightly toolchain and a driver build per run, for a
check that is a page of Python); `cargo deny` (sees dependencies, not code); relying on X05 alone (a Windows compile
proves the stub compiles, which is the problem, not the test).

---

## 4. Session-lock observers in the broker (X09)

### 4.1 Ownership — normative

The broker owns lock-on-sleep, lock-on-screen-lock and lock-on-user-switch. A vault unlocked by the CLI, by an agent
session or by the app must lock on those events **whether or not the app is running**. Today it does not: the only
observer is in the app (§2 row 22), the broker's `external_lock_signal` (`brokerd/src/state.rs:2249`) has no caller
outside tests, and the product's own disclosure says so ("a daemon running without the app does not",
`16_CROSS_PLATFORM.md §3`; the same sentence in `04_CRYPTO_AND_KEYS.md §2.4`).

### 4.2 The trait

In `crates/brokerd/src/session_watch.rs` (new; the security workspace, so it is under the fail-closed rule):

```rust
pub enum SessionEvent { WillSleep { ack: Option<SleepAck> }, ScreenLocked, LeftConsole }

pub enum WatchState {
    Active { mechanism: &'static str },                       // every event above is observed
    Degraded { mechanism: &'static str, missing: Vec<&'static str>, reason: &'static str },
    Unavailable { reason: &'static str },                     // nothing is observed; idle timer only
}

pub trait SessionObserver: Send {
    /// Start delivering events to `sink`. Never blocks; returns the state actually reached.
    fn start(&mut self, sink: Arc<dyn Fn(SessionEvent) + Send + Sync>) -> WatchState;
    fn state(&self) -> WatchState;          // re-read by vault.status; may change (helper died)
}
```

`SleepAck` is a one-shot the broker completes after `state.lock()` returns, so an observer that can hold sleep (§4.3)
releases it only once the keys are gone. The sink calls `BrokerState::external_lock_signal(reason)` with a fixed word
per event (`sleep`, `screen_locked`, `left_console`). Screen **unlock** and console **return** are not events: nothing
ever unlocks by itself.

### 4.3 macOS — what a launchd user agent can receive, and the choice

`credmgrd` runs as a per-user launchd agent bootstrapped into the GUI domain (`launchctl bootstrap gui/<uid>`,
`v2/packaging/com.credmgr.brokerd.plist`; the app writes its own copy, `src-tauri/src/login_agent.rs:155`), with no
window and no `NSApplication`. It may also be started by hand from a terminal, including over SSH, outside any GUI
session.

| Candidate | Event | Works without a window? | Documented? | Cost |
|---|---|---|---|---|
| `IORegisterForSystemPower` (IOKit) | will-sleep, can-sleep | yes — any process with a run loop; this is what Apple's power-management guidance points daemons to | yes | IOKit FFI; and it can **hold** sleep until `IOAllowPowerChange`, which makes lock-before-sleep a barrier rather than a race |
| `NSWorkspace` notifications (what the app uses) | sleep, screens sleep, session resign | delivered to apps; in a windowless agent it needs AppKit linked and a run loop, and delivery is not documented — unconfirmed | for apps | AppKit in a daemon |
| `com.apple.screenIsLocked` on the distributed notification center | screen lock | yes, for a process in the same login session with a run loop (`CFNotificationCenterGetDistributedCenter`) | **no** (the name is undocumented; the app already depends on it, `autolock.rs:56-63`) | CoreFoundation FFI |
| `CGSessionCopyCurrentDictionary`, polled | `kCGSessionOnConsoleKey` (documented) → user switch; `CGSSessionScreenIsLocked` (undocumented) → screen lock | yes, inside a GUI session; returns nothing outside one | partly | a poll (2 s) |
| A small helper process | any of the above | — | — | one more binary, the ADR-098 precedent |

**Recommended: a separate Swift helper, `credmgr-session-watch`** (`v2/native/macos/session-watch`, built and shipped
exactly like `credmgr-presence`: beside `credmgr`/`credmgrd` and in `CredMgr.app/Contents/MacOS`), long-running,
spawned and supervised by `credmgrd`. It uses `IORegisterForSystemPower` for sleep, the distributed center for
`com.apple.screenIsLocked`, and a 2-second `CGSessionCopyCurrentDictionary` poll as the backstop for both the screen
lock and leaving the console (fast user switch). It speaks one JSON object per line: events on stdout
(`{"event":"will_sleep","seq":7}`), acknowledgements on stdin (`{"ack":7}`); it calls `IOAllowPowerChange` on the ack
or after 2 seconds, whichever is first, and answers `kIOMessageCanSystemSleep` at once (it never vetoes sleep). On
start it prints `{"ready":{"power":true,"screen_lock":true,"console":true}}`, or `false` for what it could not
register — outside a GUI session the screen and console sources report `false`.

Reasons: the broker keeps its `deny(unsafe_code)` surface to the three justified modules it has
(`peer.rs`, `locked_key.rs`, `vault_lock.rs` — and `vault_lock.rs` loses its block with X01/X02); IOKit, CoreFoundation
and the CGSession API are native in Swift; the helper holds no secret and cannot unlock anything, so its compromise
can at worst fail to lock — which the broker sees (below). Rejected: **objc2 bindings inside `credmgrd`** (adds Apple
framework bindings and new `unsafe` blocks to the enforcement point's crate, and AppKit to a daemon); **folding the
watcher into `credmgr-presence`** (that helper is stateless, one request per process, and carries a production/test
variant probe that release builds trust — a long-running mode would change both contracts); **polling only** (misses
sleep: the machine is asleep before the next poll).

**Fallback.** If the helper is missing, will not start, or omits a source in `ready`, the broker starts in `Degraded`
or `Unavailable` with the reason (`helper_missing`, `no_gui_session`, `source_unavailable`) and keeps the idle timer.
If the helper exits, the broker marks `Unavailable { reason: "helper_exited" }`, restarts it with back-off (1, 2, 4 …
60 s), counts restarts, and returns to `Active` on the next `ready`. The broker never treats an absent observer as
"no events happened".

**Losing the observer while the vault is unlocked — normative (review 2026-11-27).** A same-user process can kill or
`SIGSTOP` the helper so that the next sleep goes unobserved. Three rules make that fail closed:

- **SL-1. Heartbeat.** The helper prints `{"alive":<seq>}` every 10 seconds. Two missed heartbeats (by the broker's
  monotonic clock) count as an exit, which also catches a stopped helper that never closes its pipe.
- **SL-2. Loss locks.** If the state goes from `Active` (or `Degraded`) to `Unavailable` for any reason other than a
  clean broker shutdown **while the vault is unlocked**, the broker locks the vault at once with reason
  `session_watch_lost` (audited, shown by `lastLock`), then restarts the helper. A helper that never reached
  `ready` (an SSH session, no GUI) does not lock anything: the broker starts `Unavailable` and says so (§4.6).
- **SL-3. Slept-through backstop, in the broker, no helper needed.** On every 30-second auto-lock tick the broker
  compares how far the wall clock (`SystemTime`) and its monotonic clock advanced since the previous tick. If the wall
  clock advanced more than 90 seconds beyond the monotonic clock and no `will_sleep` was received, the machine slept
  unobserved: the vault is locked with reason `slept_unobserved`. This locks **on wake** rather than before sleep
  (keys stayed in memory while the machine slept), so it is a backstop, not a substitute for SL-1/SL-2. It rests on
  `std::time::Instant` not advancing during sleep on macOS (Rust documents `Instant` as platform-dependent on this
  point) — **unverified — check before building** with a by-hand sleep test; a wall-clock change by the user (a
  manual clock set, NTP correction over 90 s) also locks, which is accepted.

The owner finds out: `lastLock.reason` on the Lock screen and in `credmgr status`, the doctor finding of §4.6, and an
audit record per loss.

**Starting the helper.** The broker starts `credmgr-session-watch` only from its own directory (the directory of
`credmgrd`'s executable: beside it in a plain install, `CredMgr.app/Contents/MacOS` in the bundle), never from `PATH`
or an environment variable in a release build (the ADR-148 rule for `credmgr-presence`), and checks its code
signature against the broker's own team identifier before each spawn, the check `34_UPDATE_AND_SELF_INTEGRITY.md §2`
specifies for `credmgr-presence`. A helper that fails the check is not started and the state is
`Unavailable { reason: "helper_untrusted" }`. A forged helper could at worst fail to report events, which SL-1 to
SL-3 already turn into a lock.

### 4.4 Linux and Windows — `planned`

| Event | Linux (systemd-logind over D-Bus, `zbus`) | Windows |
|---|---|---|
| will sleep | `org.freedesktop.login1.Manager.PrepareForSleep(true)`, with a `delay` inhibitor taken through `Manager.Inhibit("sleep", …, "delay")` and released after the lock — the same barrier as `IOAllowPowerChange` | `RegisterSuspendResumeNotification` / `WM_POWERBROADCAST` `PBT_APMSUSPEND` on a message-only window |
| screen lock | `org.freedesktop.login1.Session.Lock` signal and the `LockedHint` property of the caller's session | `WTSRegisterSessionNotification` → `WM_WTSSESSION_CHANGE` `WTS_SESSION_LOCK` |
| left console / user switch | the session's `Active` property becomes false | `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT` |
| no session bus / no interactive session | `Unavailable { reason: "no_session_bus" }` | `Unavailable { reason: "no_interactive_session" }` |

Both run inside `credmgrd` (no helper is needed: `zbus` is safe Rust; the Windows calls go through `windows-sys`
behind the fail-closed rule). Both are part of the ports (X11, X12), not of 2.0.0.

### 4.5 The app's observer and the broker's, together

- **The broker locks the vault.** The app keeps its observer for what only it can do: clear a secret it put on the
  pasteboard before sleep (`autolock.rs:44-52`) and reload the webview (ADR-091). It **keeps sending `vault.lock`**
  after its own clear: that is a no-op on a locked vault (`ops.rs:3631-3634` calls `state.lock()`, which zeroises an
  empty set) and covers a broker whose observer is `Degraded` or `Unavailable`, or an older broker. So the vault is
  not left unlocked when either side is missing, and locking twice changes nothing but one extra audit record.
  **Recommended:** accept that record. Rejected: suppressing a `vault.lock` audit record when the vault is already
  locked (a rule about what is not recorded deserves its own ADR, as ADR-175 was; the volume — one record per sleep —
  does not justify one).
- **The reason reaches the Lock screen.** `vault.status` gains `lastLock: { reason, at }` (additive), so the app,
  opened after the broker locked on sleep, says why instead of guessing.
- **When the app is closed**, the broker alone locks; nothing else changes.
- **When the broker is not running**, there is nothing to lock; the app's clipboard clear still runs.

### 4.6 Failure behaviour and reporting — normative

`vault.status` gains `sessionLock: { state: "active" | "degraded" | "unavailable", mechanism, missing: [...], reason,
restarts }` (additive; answered on the tokenless passive path like the rest of `vault.status`, carries no vault data).
`maintenance.doctor` reports `degraded` and `unavailable` as findings with the sentence the person reads: *"The vault
will lock after N minutes of inactivity, but not when this Mac sleeps or its screen locks, because <reason>."* The
desktop Security settings show the same sentence. A broker that cannot observe session events never implies that it
does. `lastLock.reason` takes the words `sleep`, `screen_locked`, `left_console`, `idle`, `session_watch_lost`,
`slept_unobserved`, `owner` (an explicit `vault.lock`) and `shutdown`.

### 4.7 The helper binaries of the foundation and product set

One inventory, so the bundle layout, the launcher and the check agree across documents:

| Helper | Language | Purposes | Started by | Lifetime | Located | Checked before start |
|---|---|---|---|---|---|---|
| `credmgr-presence` (built, ADR-098) | Swift | `presence`, `wrap`, and the new `seal` purpose (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` R7) | `credmgrd` (wrap, seal, probe), `credmgr` (presence signing), the shell (its own client) | one request per process | beside `credmgrd` / `credmgr`; `CredMgr.app/Contents/MacOS` | release builds: the production `variant` (today) and, after R01, the caller's team identifier (`34_UPDATE_AND_SELF_INTEGRITY.md §2.1`) |
| `credmgr-session-watch` (built 2026-12-04, ADR-188; not yet compiled on a Mac) | Swift | session events | `credmgrd` only | long-running, supervised | the directory of `credmgrd` | location and file permissions today (release builds ignore the environment override); the team-identifier check after R01, as for `credmgr-presence` |
| `credmgr-update` (planned, `34_UPDATE_AND_SELF_INTEGRITY.md §3.1`) | Swift | fetch, verify, swap | the desktop shell only | per request | `CredMgr.app/Contents/MacOS` | the same team-identifier check |

All three are signed inside-out with the app (`34_UPDATE_AND_SELF_INTEGRITY.md §1.1`'s list must name
`credmgr-session-watch`), covered by the airlock scan (no network code except in `credmgr-update`), and none holds a
key the broker does not hand it for one request.

### 4.8 Tests

**Automated, every run (Linux and macOS):** a fake `SessionObserver` drives each event through the real dispatch path
and asserts the vault is locked, hot keys are zeroised and the elevation is dropped (extending
`brokerd/tests/phase3_exit_gate.rs:485` and `phase5_gate.rs:456`); `SleepAck` completes only after `lock()` returns;
the helper protocol parser (ready, event, malformed line, EOF) as unit tests; EOF moves the state to `unavailable` and
a fake restart back to `active`; `vault.status` carries `sessionLock` and `lastLock` (endpoint matrix rows);
`losing_an_active_observer_while_unlocked_locks_the_vault` and `two_missed_heartbeats_count_as_an_exit` (SL-1,
SL-2); `a_never_ready_observer_locks_nothing` (an SSH start); `a_wall_clock_jump_without_will_sleep_locks_on_the_next_tick`
(SL-3, with injected clocks). **On a
Mac, local or on the macOS leg:** the built helper started with a debug-only `--emit <event>` flag (compiled out of
the production variant, the same rule as the presence test helper) proves the broker locks from a real helper
process. **By hand (release checklist rows):** real sleep from the Apple menu and by closing the lid, screen lock
(Control-Command-Q), fast user switch, each with the app closed and with it open, and once with the broker started
from an SSH session to see `unavailable` reported. Optional semi-automation on a dedicated Mac: `pmset sleepnow`
with a scheduled wake; not a CI gate.

---

## 5. The CI and build matrix (M05, X05, X13, T07, T18)

### 5.1 Rules this design keeps

Nothing GitHub-hosted triggers on `push`. Pull-request gates carry the draft guard (`types` including
`ready_for_review` and `if: … draft == false`); the secret guards are exempt and run on drafts. Deploys do not exist
(the product is installed, not deployed). Every job has `timeout-minutes`, every workflow `concurrency`; actions
pinned to a commit SHA; `permissions: contents: read`. One commit runs on one lane. Big jobs go self-hosted; a
self-hosted job is evidence, never a required check, and never runs fork or Dependabot pull requests. A gate that
has never run has not passed.

**Two constraints specific to this repository.** (1) `build.yml` and `security.yml` are exported to the public mirror
(`tools/public-export/manifest/allowlist.txt:27-28`), whose branch protection requires nine checks by **job name**.
Existing job names in those files are therefore frozen; new jobs get new names, and renaming a job — including T07's
rename of `v2 — isolation suite (I-1..I-25)` — needs the operator to change the public required-check list in the same
change. The `selfhosted-*.yml` workflows are deny-listed from export (`denylist.txt:45-46`). (2) At the time of writing
the hosted runners are unavailable on the private repository; §5.6 covers that period.

### 5.2 Targets

| Target | 2.0.0 role | What runs | Status |
|---|---|---|---|
| macOS arm64 (`aarch64-apple-darwin`) | the product | everything: workspace, shell, front end, real-daemon UI suite, endpoint matrix, journey, airlock | `built` locally (`gates.sh all`, last full record rc.2); in CI only through `build.yml`'s dispatch |
| macOS x86_64 | later (X15) | `cargo check --target x86_64-apple-darwin` on the arm64 leg; nothing else | `planned` |
| Linux x86_64 | foundation evidence; port in 2.1 | security workspace build + tests + endpoint matrix + airlock + journey; shell Rust tests; front end | `built` on the self-hosted runner for the workspace; shell and front end not running |
| Linux arm64 | 2.1 | `cargo check --workspace --target aarch64-unknown-linux-gnu` (no link); a native test leg where a hosted arm64 runner is available to the plan | `planned` |
| Windows x86_64 | **compile-only**, foundation | `cargo build` of the crates in the compile set (below); nothing executes | `planned` (X05) |

**Windows compile set, by stage.** Stage 1 (with X02): `credmgr-core`, `credmgr-store`, `credmgr-keystore`, and
`credmgr-brokerd --lib`. Stage 2 (with X03): `credmgr-ipc`, the `credmgrd`, `credmgr` binaries and `credmgr-mcp`.
Stage 3 (with X04, X14): the desktop shell `cargo build` (no bundle). Each stage's set is listed in the workflow, and
the leg becomes required only after it has run green on three consecutive pull requests (a gate that never ran has not
passed). "Compiles for Windows" proves type-checking and linking against the Windows standard library; it proves
nothing about behaviour, and §3.1 guarantees that the binaries refuse to start and the libraries refuse to create a
vault. Stage 2 asserts, besides the compile, that the built `credmgrd.exe` source contains the start-up guard of
§3.1 (a source check, since nothing executes); the 2.1 Windows test leg replaces it with a run.

### 5.3 Jobs — target state, once hosted runners are available

| Job (new names) | Runner | Trigger | Proves | Does not prove | Required? |
|---|---|---|---|---|---|
| `v2 — fmt, clippy (pin)` | hosted Linux | PR, draft-guarded | formatting; lints with `-D warnings` on the pinned toolchain for both workspaces | behaviour | yes (private `main`, R15) |
| `v2 — build + test archive` | hosted Linux | PR, draft-guarded | the workspace builds `--locked`; produces a `cargo nextest archive` | — | yes |
| `v2 — workspace tests (shard 1/3 … 3/3)` | hosted Linux ×3 | after the archive | the workspace suite, partitioned `--partition hash:k/3` from the archive (no rebuild per shard) | macOS-only code paths (peer `LOCAL_PEERCRED`, Secure Enclave tests that skip off macOS) | yes |
| `v2 — msrv (1.89.0)` | hosted Linux | PR: `cargo check --workspace --all-targets`; weekly: full test | the floor in the MSRV ADR builds | behaviour at the pin | yes (check); weekly evidence |
| `v2 — platform stubs` | hosted Linux | PR (incl. drafts: a security check) | §3.2's rule, with its self-test | that an implementation is correct | yes |
| `v2 — corpus check` | hosted Linux | PR (incl. drafts) | cross-references, stamps, endpoint index (`13_TEST_PLAN.md §10` names this as `planned`) | document truth | yes |
| existing `security.yml` jobs, names unchanged | hosted Linux | as today | secrets, deny, audit, isolation, airlock, endpoint matrix, shell bridge, semgrep, V1 | — | as today (public: nine) |
| `v2 — journey (cross-OS harness)` | hosted Linux | PR, draft-guarded | the real CLI against a real broker (X13 port, below) | the desktop app | yes |
| `v2 — windows compile (stage N)` | hosted Windows | PR, draft-guarded, path filter on `v2/crates/**`, `v2/apps/desktop/src-tauri/**`, `Cargo.lock`, with a fast-path success for other changes | the compile set compiles and links on `x86_64-pc-windows-msvc` | any behaviour | after three green runs |
| `v2 — linux arm64 check` | hosted Linux | PR, draft-guarded | type-checks for `aarch64-unknown-linux-gnu` | linking, behaviour | no (evidence) until X11 |
| `desktop — front end` | hosted Linux | PR, draft-guarded, path filter `v2/apps/desktop/**` + fast path | `npm ci`, `npm run check`, `npm test` (Vitest), `npm run test:csp`, `npm run test:e2e` (Playwright, fixture broker), `npm audit` | the real Tauri window; WKWebView | yes |
| `desktop — real daemon UI` | hosted Linux | PR, draft-guarded, same filter | `npm run test:real` against a built `credmgrd` through the Node shim, plus `test:real:drift` | the composed app (T13) | yes |
| `v2 — macOS arm64 full` | hosted macOS 15 (arm64) | `workflow_dispatch`, weekly schedule, and the release gate (R22) | the workspace suite, endpoint matrix, journey and airlock on the shipping platform; the shell's `cargo test` including the AppKit-gated tests (`tests/macos_pasteboard.rs`, the `autolock` macOS tests) that never compile on Linux | Secure Enclave and Touch ID (a hosted VM is not expected to expose an Enclave — unconfirmed); real sleep | release gate only, not branch protection |
| `v2 — matrix report` | hosted Linux | after all of the above, `if: always()` | writes one table to the run summary: each leg `PASS` / `FAIL` / `NOT RUN (<reason>)` | — | no |

**Splitting the 25-minute suite (X13).** One build job produces a `cargo nextest archive`; three shards run
`cargo nextest run --archive-file … --partition hash:k/3`, so the suite compiles once and runs in parallel. The
isolation suite keeps its own existing job (a security gate with a frozen name). Recommended over a per-crate split:
`credmgr-brokerd`'s integration binaries dominate the time, so a crate split is unbalanced. Rejected: a matrix of
named test binaries (rots every time a binary is added). Risk to check on the first run: nextest runs each test in its
own process, so a test that relied on process-global state shared with another test will surface; none is known (the
audit append lock of ADR-175 is per process and safer per test).

**The keystore conformance suite (X13).** One generic test module in `crates/keystore` (`conformance::run`) takes a
constructor for any backend of the traits in `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` and asserts the same behaviour:
round trip, wrong-key refusal, honest capability report, counter monotonicity, refusal rather than fake presence. It
runs against a software fake on every leg (inside the workspace shards), against the Secure Enclave backend through
the unattended test helper on a Mac with the helper built (local `gates.sh` and the macOS leg if the VM exposes an
Enclave), and against TPM (`swtpm`) and Windows backends with the ports. A backend that is skipped prints `SKIPPED
(<reason>)` and the matrix report lists it as `NOT RUN`, never as a pass (S26).

**The cross-OS journey harness (X13).** `v2/scripts/e2e-journey.sh` is bash. Port it to
`v2/scripts/e2e_journey.py` (stdlib only, like `endpoint-matrix.py`, with the same checks: 74 counted in the bash script on 2026-12-04, not the 61 first written here), keep the bash script as
a one-line wrapper until the port has passed the same run twice, then delete it. Recommended over a Rust integration
test: the harness drives released binaries the way a person does and must run where no Rust toolchain exists (a
packaged build on a test machine). The Python port also runs on Windows once stage 2 links, as the first behaviour
test there (2.1).

**The desktop app's missing coverage (T07).** The shell's Rust suite (`v2-desktop-bridge`) exists in `security.yml`
but has not run since hosted runners stopped; Vitest, Playwright and the real-daemon suite run in no workflow at all
(`gates.sh desktop` only). The two `desktop —` jobs above add them; the macOS leg adds the AppKit-gated Rust tests.

**Caching.** `Swatinem/rust-cache` (pinned SHA) keyed on toolchain, `Cargo.lock` and job name; `setup-node` npm cache
on `package-lock.json`; the Playwright browser cache keyed on the Playwright version. On the self-hosted runner, a
fixed `CARGO_TARGET_DIR` inside the runner user's own directory, outside the checkout (`actions/checkout` cleans the
working tree, which today discards `target/` every run).

### 5.4 Minutes per pull request — estimate, not measured

Per push to a ready pull request, warm caches, from the job lengths `build.yml:20` records (whole suite 20-25 minutes
on one hosted Linux runner) and the existing jobs' timeouts: Linux ≈ 75-85 runner-minutes (fmt/clippy 4, build and
archive 8, three shards 24, isolation 6, endpoint matrix + airlock 10, journey 4, stubs + corpus + guards 2, deny +
audit 4, semgrep 3, V1 3, shell bridge 12, front end 10 when touched, real-daemon UI 8 when touched); Windows ≈ 10-15
(compile only). macOS: **0 per pull request**; about 35-45 macOS runner-minutes per dispatched or weekly run. A draft
push costs the secret guards and the stubs and corpus checks only (≈ 3). A cold cache adds about half. The first real
runs replace these numbers.

### 5.5 Self-hosted lane, one run per commit (T18)

`selfhosted-gates.yml` triggers on `push` to `feat/**` and `fix/**` **and** on `pull_request` (`:16-19`); a branch
with an open pull request therefore runs the same commit twice under two concurrency groups (`refs/heads/…` and
`refs/pull/…`). **Recommended:** drop the `push` trigger and keep `pull_request` (draft-guarded) plus
`workflow_dispatch` for checking a branch before a pull request exists. Rejected: keeping `push` and dropping
`pull_request` (the lane would then never report on the pull request itself). Once hosted runners are back, the
self-hosted lane stops running jobs the hosted lane runs on the same commit and keeps only what hosted cannot run
(§5.6), on dispatch and a weekly schedule.

### 5.6 While the hosted runners are unavailable

**Hosted minutes budget (2026-12-04).** Hosted runners came back on the private repository when the organisation's
monthly included compute reset; they stop again whenever that allowance is spent and the card on file declines. So on
the private repository `security.yml` now runs only `v2-desktop-bridge` on hosted Linux (pull requests, schedule,
dispatch; not push), the one leg the self-hosted runner cannot run; every other `security.yml` job is skipped there by
`!github.event.repository.private` and covered by `selfhosted-gates.yml` and `selfhosted-security.yml`. The public
mirror runs every job unchanged (hosted minutes are free on public repositories, and its required checks use these job
names). The rest of this section still describes what the self-hosted runner can and cannot run.

The self-hosted Linux job is the only live CI. It is evidence, not authority, and its run summary must show every leg
it did not run.

| Leg | During the period | Notes |
|---|---|---|
| fmt, clippy, workspace tests, endpoint matrix, airlock, journey, corpus, guards | **runs** (today) | — |
| platform stubs (§3.2), MSRV `cargo check` on 1.89.0 | **can run** | rustup installs the extra toolchain into the runner user's own toolchain directory |
| Windows `cargo check --target x86_64-pc-windows-msvc` | **can run, check only** | `cargo check` does not link, so no Windows linker is needed; needs the target's standard library added to the runner user's toolchain (`rustup target add`, or `targets` in `rust-toolchain.toml`). Proves type-checking, **not** linking: the hosted Windows leg is still required before X05 closes |
| Linux arm64 `cargo check` | **can run, check only** | same mechanism |
| `cargo deny`, `cargo audit` | **can run** if the two tools are installed into the runner user's own Cargo directory | no system install |
| Vitest, `npm run check`, CSP check | **can run** (Node is present) | — |
| shell Rust tests (`src-tauri cargo test`) | **cannot run** without the WebKitGTK development packages on the runner | a system install on shared infrastructure — operator only |
| Playwright e2e, real-daemon UI | **cannot run** without browser system libraries on the runner | operator only |
| semgrep | **cannot run** as today's container job (the runner user is not in the docker group, by design) | a user-level install would work; or wait for hosted |
| macOS legs (workspace on macOS, AppKit-gated shell tests, Enclave conformance) | **cannot run** — no macOS runner | the evidence is a recorded local `gates.sh all` on the developer's Mac, cited by commit |
| Windows build, link, any execution | **cannot run** | — |

**The rule that prevents an absent leg from reading as a pass:** the self-hosted job ends with the same matrix-report
step as §5.3, listing every leg of the target matrix as `PASS`, `FAIL` or `NOT RUN (no macOS runner | no Windows
runner | hosted runners unavailable | missing system package)`; a pull-request description that claims a platform
cites a `PASS` row or a recorded local run by commit, never the absence of a red.

---

## 6. Remaining macOS-only behaviour outside the keystore (X14)

Nine behaviours, in the order to move them. Each lands behind the named interface with the macOS implementation
unchanged and a Linux/Windows arm that follows §3 (refuses or reports) until the ports fill it.

| Order | Behaviour | Where | Neutral interface | Linux / Windows arm until the port | Why this order |
|---|---|---|---|---|---|
| 1 | AI-client config paths | `core/src/agentcfg.rs:75-84` | `Client::config_rel_path(os: Os)` from a per-OS table in `core` (pure data); `Os` passed by the caller | Linux: `~/.config/Claude/…`, `~/.config/Code/User/mcp.json`; Windows: `%APPDATA%\Claude\…`, `%APPDATA%\Code\User\mcp.json` — **written but marked `planned`, unverified** until X11/X12 test them; until then `agent connect` refuses with `platform_unsupported` off macOS | it is a silent fallback that writes to the wrong place, and it is the smallest change (pure data, ties into X07's per-project MCP config) |
| 2 | Time Machine exclusion | `keystore/src/machine_lock.rs:589-651` | `BackupExclusion { fn exclude(&Path) -> Result<Excluded, Unsupported> }` | returns `Unsupported`, and the machine-lock status says "backup exclusion: not supported on this system" instead of `false` | a silent fallback on a key file |
| 3 | Synced-folder detection | `keystore/src/machine_lock.rs:740-870` | `SyncedFolderProbe { fn probe(&Path, home) -> Probe::{Synced(Provider), NotSynced, Unknown} }` | `.dropbox` marker kept; other providers `Unknown`, reported as "could not tell" | a silent fallback; `Unknown` is new and changes two callers |
| 4 | CLI clipboard | `cli/src/clip.rs` | `Clipboard { replace(text, concealed) ; change_count ; clear }` — the trait the shell already has (`src-tauri/src/clipboard.rs:126-141`), moved to a crate both workspaces link | **built 2026-12-04:** refuses (`platform_unsupported`) before anything runs; the shared crate with concealed marking and clipboard-history exclusion (S12) is still planned | done: the CLI's clipboard compiles on Windows (the `CommandExt` use is gated) |
| 5 | Desktop concealed clipboard | `src-tauri/src/clipboard.rs:430` | same trait | already refuses | shares order 4's crate |
| 6 | Notifications | `src-tauri/src/approval_notify.rs:240-368` | `Notifier { deliver(&Notice) -> Delivered | Unsupported }` | `Unsupported` surfaces in Settings ("approval requests will not appear as notifications"), and window attention stays | a silent fallback for a waiting approval |
| 7 | Start at login | `src-tauri/src/login_agent.rs` | `LoginAgent { status ; install ; uninstall }` | already refuses (`platform_unsupported`) | already fails closed; only the trait shape is new |
| 8 | Session observers in the app | `src-tauri/src/autolock.rs` | reduced to clipboard clear + webview reload once §4 lands | none needed after §4 | depends on X09 |
| 9 | Dock icon and reopen | `src-tauri/src/icon.rs:84`, `src-tauri/src/shell.rs:208` | none (cosmetic, §3.1 item 4) | window icon | no safety content |

Peer identity's `LOCAL_PEERCRED`/`proc_pidinfo` and the Secure Enclave helper are also macOS-only; they belong to
`28_IPC_AND_PEER_IDENTITY.md` and `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` and are not counted here.

---

## 7. Test plan

| What | Test | Where it runs | Kind |
|---|---|---|---|
| Fail-closed rule | `tools/check_platform_stubs.py` and its `--self-test` | every PR (hosted and self-hosted), `gates.sh repo` | automated |
| Run-time refusals on Windows | unit tests compiled under `#[cfg(windows)]` asserting `PlatformUnsupported` from each refused primitive | Windows compile leg compiles them; they execute only when a Windows test leg exists (2.1) | compile now, run later |
| Vault lock through `File::try_lock` | the existing exclusion tests (`brokerd/tests/rotate_root.rs` from `:2663`, `brokerd/tests/startup_output.rs:98`) unchanged | every leg | automated |
| `mlock` refusal reported | `vault.status` carries the refusal count; a test forces the counter | every leg | automated |
| Session lock | §4.8 | Linux + macOS automated; real events by hand | mixed |
| Conformance | `crates/keystore` `conformance::run` per backend | software fake everywhere; Enclave on a Mac with the helper | automated / local |
| Journey | `scripts/e2e_journey.py` | Linux PR, macOS leg, Windows from 2.1 | automated |
| Windows compile set | `v2 — windows compile (stage N)` | hosted Windows | automated |
| Matrix honesty | the matrix-report step lists every target leg | every CI run | automated |
| Toolchain pins agree | guard that both `rust-toolchain.toml` files name one channel and `rust-version` exists | every PR | automated |
| AI-client paths | table tests per OS (pure, in `core`) | every leg | automated; real client files by hand per OS at port time |

What stays by hand: real sleep, lid close, screen lock, fast user switch; Touch ID; notifications as seen; the
clipboard as seen; start at login. These rows live in the release checklist, not in CI.

---

## 8. Work breakdown

| Step | Row | Size | Blocks | Needs |
|---|---|---|---|---|
| Accept the MSRV ADR; move both pins; fix new lints | X01 | S | X02 (row 10), X03, X04, X06 | operator acceptance |
| Write `check_platform_stubs.py` + fixtures + allowlist; wire into `gates.sh` and the self-hosted job | X02 | S | X05 | — |
| Replace the 13 remaining fallbacks: `store::platform` primitives (rows 17, 30 shell, 31-33), surface `lock_failures` (row 11), the X14 interfaces for rows 18, 19, 26, 29 | X02 | S–M | X05 stage 1 | — |
| Turn the eleven `compile_error!` items into Windows refusal arms (§3.1), `File::try_lock` (row 10), the start-up guard in the three binaries | X02, X05 | S | X05 stage 1 | X01 for row 10 |
| Windows compile leg stage 1; self-hosted `cargo check` for Windows and Linux arm64 as evidence | X05 | S | X11, X12 | X02; hosted runners (R04) for the real leg |
| Stage 2 and 3 of the compile set | X05 | S each | — | X03, X04, X14 order 4 |
| `SessionObserver` trait, fake, `vault.status` fields, doctor finding — **built 2026-12-04** | X09 | S | X11 | — |
| `credmgr-session-watch` helper, supervision (SL-1, SL-2), the SL-3 backstop, release packaging — **built 2026-12-04** (the helper not yet compiled on a Mac; the App Store edition does not carry it) | X09 | M | — | the trait |
| AI-client path table; backup exclusion and synced-folder interfaces | X14 orders 1-3 | S | X11 | — |
| Shared `Clipboard` crate; notifier, login-agent traits | X14 orders 4-7 | M | X05 stage 2/3 | X04 (a crate both workspaces link) |
| nextest archive + 3 shards; matrix report; MSRV leg — **the suite split is not built** (2026-12-04): `cargo-nextest` is an outside tool no ADR covers and the owner wants no new outside dependency, so it waits on that decision | X13, M05 | S | — | hosted runners for the hosted half; a decision on nextest |
| `e2e_journey.py` port, then delete the bash copy — **port built 2026-12-04**: the same 74 checks, run twice green on Linux; `e2e-journey.sh` is a one-line wrapper, deleted after X11; the self-hosted job `v2 — journey (cross-OS harness)`, reported, not required | X13 | M | X11 | — |
| Keystore conformance module — **built 2026-12-04**: `conformance::run` over a harness per backend; the software fakes run every check on every leg; the Secure Enclave harness is macOS-only and opt-in (`-- --ignored`, from `gates.sh` on a Mac), not yet run; TPM and Windows backends run with their ports | X13 | M | X11, X12 | X06 |
| Desktop jobs (front end, real-daemon UI, macOS leg with AppKit tests) | T07 | S with hosted runners, else M | R15, R22 | R04, or operator-installed packages on the self-hosted runner |
| Self-hosted trigger fix | T18 | S | — | — |

---

## 9. Open questions for the operator

1. **May the self-hosted Linux runner get the WebKitGTK development packages and Playwright's browser libraries?**
   Without them the shell's Rust tests and the Playwright suites cannot run anywhere while hosted runners are
   unavailable. Recommended: yes — they are build dependencies only, installed once by the operator; the alternative
   is no desktop CI until hosted runners return.
2. **Is a macOS self-hosted runner acceptable (for example the developer Mac, registered for this repository only)?**
   It would make the Enclave conformance, AppKit-gated tests and macOS workspace suite CI evidence instead of a
   recorded local run. Recommended: not now — a recorded `gates.sh all` per release candidate is enough for 2.0.0,
   and a personal machine as a runner widens what CI code can reach.
3. **The public mirror's required checks.** T07 wants the `v2 — isolation suite (I-1..I-25)` job renamed; the name is
   one of the public required checks. Recommended: keep the name until a release, then rename and update the public
   branch protection in one operator action.
4. **Adding Windows and Linux arm64 standard libraries to the runner user's toolchain** (a download into the runner's
   own directory, no system change). Recommended: yes, via `targets` in a CI-only step rather than in
   `rust-toolchain.toml`, so contributors do not download them.
5. **macOS in branch protection.** Recommended: the macOS full leg gates the release (R22), not every merge, because
   macOS minutes are the scarce kind and every pull request is already gated by the Linux suite plus the developer's
   local run. If answered "every merge": about 35-45 macOS runner-minutes per ready pull-request push (§5.4).
6. **How a missing Windows mechanism fails (decided in this review, confirm).** Recommended: on Windows, a library
   primitive with no implementation returns a named "not supported on this platform" error and each program refuses
   to start at its first line; only an unknown operating system gets a compile error (§3.1). This lets the Windows
   compile check cover the whole workspace before 2.0.0 while nothing can run on Windows. If answered "compile errors
   on Windows too" (today's code): the Windows check can cover only three small crates until 2.1, and drift toward
   Unix-only code goes unseen until the port.
7. **Lock the vault when the sleep watcher is lost (decided in this review, confirm).** Recommended: yes — if the
   helper that watches for sleep stops while the vault is unlocked, the vault locks at once and says why (§4.3
   SL-2). Cost: an unexpected helper crash costs the owner one unlock. If answered no: a killed helper silently
   leaves the vault unlocked across the next sleep, noticed only in the doctor and Settings.

---

## 10. Connections

| Direction | Document | What flows across |
|---|---|---|
| depends on | `28_IPC_AND_PEER_IDENTITY.md` | rows 1-6: the listener, endpoint, peer identity and process description the Windows compile set waits for |
| depends on | `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` | rows 13-14: the traits the conformance suite runs against |
| depends on | `30_TOKENS_AND_AGENT_SCOPE.md` | per-project MCP config, which uses §6 order 1's client paths |
| depends on | `34_UPDATE_AND_SELF_INTEGRITY.md` | rows 34-35 |
| depends on | `16_CROSS_PLATFORM.md §4` | the Windows and Linux keystore targets this document's arms defer to |
| amends | `16_CROSS_PLATFORM.md §2` | the mlock statement (row 11) and the MSRV figure |
| amends | `16_CROSS_PLATFORM.md §6` | the folder rule exists four times (row 15) |
| amends | `16_CROSS_PLATFORM.md §8` | the CI matrix in §8.2 is replaced by §5 here |
| amends | `13_TEST_PLAN.md §10` | CI coverage, the corpus check in CI, the conformance suite (`13_TEST_PLAN.md §2`) |
| amends | `02_ARCHITECTURE.md §2` | §2.4 auto-lock: the broker owns session events |
| amends | `04_CRYPTO_AND_KEYS.md §2` | the K-5 disclosure sentence about a daemon without the app, once X09 is built |
| depends on | `10_API_AND_MCP.md §4` | `vault.status` gains `sessionLock` and `lastLock` (additive) |
| depends on | `17_AIRLOCK_AND_LLM.md §1` | A-1: the session helper links no network code; the airlock scan extends to it |
| depends on | `21_RELEASE_AND_INTEGRITY.md §8` | the helper ships and is signed like `credmgr-presence` |
| decisions | `14_DECISIONS.md` | ADR-176, ADR-177, ADR-147, ADR-153 item 4, ADR-090, ADR-173, ADR-159, ADR-165, ADR-046, ADR-035, ADR-036, ADR-043, ADR-098, ADR-175, and the MSRV ADR drafted with this document |

## 11. Source

**Read for this document (worktree at `ab1b878`, 2026-11-27).** `v2/docs/16_CROSS_PLATFORM.md` (whole),
`13_TEST_PLAN.md` §2 and §10-11, `21_RELEASE_AND_INTEGRITY.md` §3-4, `02_ARCHITECTURE.md` §2.4,
`14_DECISIONS.md` ADR-035, ADR-036, ADR-175, ADR-176, and ADR-177 (from the main working tree, not yet on this
branch); `OPEN_WORK_REGISTER.md` section B and rows X01, X02, X05, X09, X13, X14, T07, T18, M05;
`.github/workflows/build.yml`, `security.yml`, `selfhosted-gates.yml`; `docs/history/finish-plan/gates.sh`;
`v2/rust-toolchain.toml`, `v2/apps/desktop/src-tauri/rust-toolchain.toml`; every `Cargo.toml` in `v2/` and both
`Cargo.lock` files; `tools/corpus_check.py`; `tools/public-export/manifest/allowlist.txt` and `denylist.txt`;
`v2/packaging/com.credmgr.brokerd.plist`. Code: every file returned by `grep -rn` for `cfg(target_os`, `cfg(unix)`,
`cfg(windows)`, `cfg!(`, `std::os::`, `libc::` and `Command::new(` under `v2/crates` and
`v2/apps/desktop/src-tauri/src`, read at the lines cited in §2.

**Web sources (read 2026-11-27).** Rust standard library, `std::fs::File` —
https://doc.rust-lang.org/std/fs/struct.File.html (`lock`, `try_lock`, `unlock` since 1.89.0; `flock` on Unix,
`LockFileEx` on Windows). crates.io API for `interprocess`, `windows-sys`, `windows`, `tss-esapi`, `zbus`,
`secret-service`, `oo7`, `keyring`, `nix` — `https://crates.io/api/v1/crates/<name>` (figures in the MSRV ADR draft;
read through a summarising fetch, to be re-read from each crate's manifest when it is added).

**Not verified.** That a hosted macOS arm64 VM exposes a Secure Enclave; that a windowless launchd agent receives
`NSWorkspace` notifications; the minutes in §5.4; whether the desktop shell compiled in `build.yml`'s single Windows
run.
That `std::time::Instant` excludes time asleep on macOS (SL-3).

**Re-read in review (2026-11-27, worktree at `97ae7d3`).** The eleven `compile_error!` items and their lines; rows
6, 7, 8, 9, 10, 11, 15, 17, 30 at their files; `keystore/src/software.rs:212-252`; `src-tauri/src/presence.rs:94-113`;
`core/src/settings.rs:647`; `brokerd/tests/state_dir_rules_agree.rs`; `security.yml:91`, `:156`, `:164`; the Rust
1.89.0 release announcement (blog.rust-lang.org, 2025-08-07: `File::lock`, `lock_shared`, `try_lock`,
`try_lock_shared`, `unlock` stabilised) and the `std::fs::File` and `TryLockError` pages (`try_lock` is
`flock(LOCK_EX|LOCK_NB)` on Unix and `LockFileEx` on Windows, "may change in the future"; `TryLockError` since 1.89.0).

## Review record (2026-11-27)

| Challenged | Found | Changed |
|---|---|---|
| The fail-closed form on Windows (28 said `compile_error!` + a CI leg that asserts failure; 32 said run-time `Err`; the code has `compile_error!` under `cfg(not(unix))` in five files) | Three incompatible answers. With `compile_error!` on Windows, the X05 leg could compile only `core`, `paths` and half of `ipc`, so the leg would prove almost nothing before 2.0.0 | §3.1 is now the single normative rule: Windows arms refuse at run time, unknown targets get `compile_error!`, and the three binaries refuse to start on Windows at their first line (new, belt and braces); exactly what happens to each of the eleven items is stated; 28, 29, 31 point here. Operator question 6 |
| "20 silent fallbacks" and the Windows column of rows 7-11, 17, 30 | Stale after `97ae7d3`: seven fallbacks became compile errors; 13 remain; row 17's directory mode and check-then-open and the shell half of row 30 were not fixed | Status note, rows and headline updated; the X02 breakdown re-split into "13 fallbacks" and "11 compile errors → refusal arms" |
| Row 15, the four folder-rule copies | Confirmed four; the shell's `presence.rs::state_dir` also lacks the App Store branch (not only the keystore's); a fifth, prose copy in `core/src/settings.rs:647` says the socket is in the state folder (wrong); the new `state_dir_rules_agree.rs` skips the App Store flavour | Row 15 rewritten; the fix is `28_IPC_AND_PEER_IDENTITY.md §4.4` |
| Row 6, row 15 line numbers in `paths.rs` | Shifted by up to −4 at `97ae7d3` | Corrected |
| The session-lock helper killed, stopped or never started (security probe v) | A `SIGSTOP`ped helper never closes its pipe, so "EOF → unavailable" never fires; a killed helper left the vault unlocked across the next sleep and only the doctor said so | SL-1 heartbeat, SL-2 lock on loss while unlocked, SL-3 slept-through backstop in the broker (unverified clock assumption marked); helper started only from the broker's own directory and identity-checked; `lastLock` reasons listed; tests added; operator question 7 |
| Helpers across 29, 32, 34 | 34's signing list and per-spawn check name `credmgr-presence` and `credmgr-update` but not `credmgr-session-watch`; 29 adds a purpose to `credmgr-presence` (no conflict) | §4.7 inventory of all three helpers (launcher, location, check); 34 must add the session watcher to §1.1 and §2.1 |
| `File::try_lock` in 1.89 (row 10, §3.1) | Confirmed against the 1.89.0 release announcement and the std docs; the OS mapping is documented as subject to change | Source list extended; nothing else changes |
| CI stage 2 when binaries compile on Windows | Nothing executes on the compile leg, so the start-up guard cannot be observed there | Stage 2 adds a source check for the guard; the 2.1 test leg runs it |
| Open questions | Q-1…Q-5 stand as decisions only the operator can make; two decisions this review made were unowned | Q-5 states its cost; Q-6 and Q-7 added |
| Sizes (X09 S–M in the register) | Helper M + trait S + SL-1…3 ≈ M | Stated in §8; within the register's upper bound |
