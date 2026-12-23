<!-- artifact-hardened: NEEDS RE-HARDENING — the ADR-167/ADR-168 entries (feat/rc2-v1-gaps, 2026-11-20), the rc.2 entries (feat/rc2-section1, 2026-11-20), the ADR-162 to ADR-165 entries (feat/rc2-21-branches, 2026-11-20) and the ADR-174 entries under [Unreleased] (feat/adr174-d1 and feat/adr174-d3, 2026-11-20) were added after the last pass; that pass was Approved With Known Risks @ 3ba7435 on 2026-11-14 (its full evidence and the K-A..K-F risks are in git: `git show 3ba7435:v2/CHANGELOG.md`). Re-harden before rc.2 is published. -->

# Changelog — CredMgr V2 "Vault Next"

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) ·
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html)

> **Corrected 2026-08-17:** this file's own top note used to say "V2 is not built" long after
> it was — the code-history section below was never added when Phase 1 landed, an omission
> found during a full-sweep verification pass. **V2's backend is now built, audited, and
> finished**: Phases 0–5 and 7 closed, Phase 8's adversarial audit closed Approved With Known
> Risks (2026-08-16), and Backend-finish closed all three of its named gaps (2026-08-17,
> concluding with the session/login mechanism, ADR-047 → ADR-056). No named backend item
> remains unbuilt. Phase 6 (the UI) was being designed externally via Claude Design — see
> `docs/00_README_START_HERE.md` for the current full
> picture. V1's own history is in `../v1/CHANGELOG.md`.
>
> **Updated 2026-10-31:** the UI is built, hosted in the desktop app and wired to the broker (see
> `[2.0.0-beta.1]`); the backend gained ops, policy enforcement and a field model after the closure described above.

---

## Timeline — what was added when, and what is coming

The table is newest first (the version sections below run oldest first, with `[Unreleased]` on top). Dates are when the work landed; no date after today is a promise. Each row links to the version section below.

| When | Version | What landed |
|---|---|---|
| 2026-12-24 | `2.12.0` (this tree, unsigned) | One Check-up instead of Verify, Doctor and Tidy up (ADR-194); a description, address, note and star on every credential (ADR-193); a backup can be tested; the remaining V1 features (ADR-195); a crash in the middle of a large save no longer locks the vault (ADR-196). |
| 2026-12-23 | `2.11.0` (published as a GitHub pre-release, unsigned) | Everything that can be turned on can be turned off or put back (ADR-192): a lost Touch ID key can be removed, project options change after creation, dismissed Tidy up suggestions stay away and can return, the doctor names missing secrets, and an update restarts the background service. |
| 2026-12-23 | `2.10.0` (published as a GitHub pre-release, unsigned) | Two-factor login can be turned off (ADR-191). Settings has six sections instead of thirteen, one "More options" button in each and no Lite or Pro mode; the integrity check runs by itself. Long project names work. Rotating an agent token keeps its agent connected. |
| 2026-12-15 | `2.9.1` (published as a GitHub pre-release, unsigned) | A dependency patch to the desktop app: two advisories fixed (cookie, url) and a yanked crate replaced; the desktop app's dependencies are now checked in CI like the rest. No change to the vault, the broker or any file format. |
| 2026-12-04 | `2.9.0` (published 2026-12-15 as a GitHub pre-release, unsigned) | One minor version per feature batch (ADR-189, ADR-190). `credmgr unlock` stops printing a login: `credmgr session -- <command>` or `unlock --export`, bound to this terminal (X08, ADR-184); agent tokens can be kept on disk once format 3 lands (X07, ADR-184); a locked Mac screen locks the vault (X09, ADR-188, macOS helper); the IPC crate, one folder-rules crate, per-OS clipboard and machine-lock seams, a Windows and Linux arm64 compile check, older-vault upgrade fixtures and a cross-OS journey harness (X03, X04, X05, X06, X13, X14, T12). |
| 2026-11-21 | `2.8.0` (was `2.0.0-rc.3`; never published) | The wiring and isolation audit (no serious finding; a project-existence leak in search, the socket folder mode and the MCP forbidden list fixed, agents limited to their own project's settings); the operator's thirty decisions (ADR-174): sharing needs the authenticator code and single-entry shares expire within 90 days, rotating the root key re-keys every project, machine-lock rules (backups open anywhere, no Time Machine, no synced folders, Touch ID or code to lock), agents see tags in lists, read-only notes for agents, project logins bound to their folder. |
| 2026-11-20 | `2.7.0` (was `2.0.0-rc.2`; never published) | Forgot your passphrase? Open the vault with the recovery code, from the Lock screen or `credmgr recover` (ADR-163); the machine lock, which ties the passphrase to this Mac (ADR-165); node-scoped agent tokens for AI assistants, the secret shown once (ADR-164); the Mac App Store edition behind a build feature, not submitted (ADR-162); restore from a backup in the app (ADR-166) and the rc.2 app controls. |
| 2026-11-20 | `2.6.0` (was `2.0.0-rc.2`; never published) | Tags on entries (ADR-167) and merging duplicates inside one project, with suggestions, dismissals and undo (ADR-168). Broker operations 93 → 102, commands +2 (`tag`, `merge`); MCP tools 21 and error codes 27 unchanged. |
| 2026-11-14 | `2.5.0` (was `2.0.0-rc.2`; never published) | Move an entry to another project, sealed again with that project's key in one crash-safe step, from the entry detail or `credmgr move` (ADR-158); Tidy up, the doctor's scan of your entries (shared values, near-identical names, misfiled, weak, mistyped, expired, expiring and stale), never showing a value, its "Move to <project>" applied one entry at a time through Move (ADR-161); a diagnostic log with no names or values, off unless you turn it on (ADR-159); reading an authenticator QR-code image in Add entry (ADR-160). Broker operations 91 → 93, commands 45 → 46; MCP tools 21 and error codes 27 unchanged. |
| 2026-11-12 | `2.4.0` (was `2.0.0-rc.2`; never published) | The quick wins left for the app: the expiry chip and Set expiry dialog on an entry, the entry's History tab, and the broker carried inside `CredMgr.app` so Start at login starts it (ADR-157). Notes as MCP tools still waits on a decision. |
| 2026-11-09 | `2.3.0` (was `2.0.0-rc.2`; never published) | The switchboard: every setting readable and changeable by you and by AI assistants, weakening changes waiting for your approval (ADR-155). The post-launch quick wins: change the passphrase, expiry dates, entry history, search within a project, lookup by reference, the anomaly notice, start at login, the airlock check in CI, the I-10 isolation test and five hardening items (ADR-156; 84 → 91 broker operations). |
| 2026-11-08 | `2.2.0` (was `2.0.0-rc.2`; never published) | The 2.x plan (ADR-153) and the licence core, not wired (ADR-154); F01 recorded as known risk K-25. Confirm before showing secrets, a vault setting off by default, with the new `session.confirm` operation (75 → 76) and `confirmation_required` error (ADR-150); a Touch ID prompt no longer makes the app drop the seed it asked for (ADR-149); About shows the build commit; the design drop of 2026-11-08 merged (Settings › Security grouped, "hide seed"; ADR-151). |
| 2026-11-07 | `2.1.0` (was `2.0.0-rc.2`; never published) | Touch ID on the Mac: a Secure Enclave key proves presence for the gated operations, sealed entries open in the app, and the vault can be unlocked with Touch ID (ADR-098); agent security levels and client wiring (ADR-140 to ADR-143); twelve broker operations (63 → 75); `credmgr restore` and the rc.1 backend batch (ADR-110 to ADR-115); pre-stable security fixes (ADR-148); scope (ADR-147). |
| 2026-11-01 | `2.0.0-beta.1` (public repository; the `2.0.0` feature set) | The repository is public as a single neutral commit; first release built from it. Source-available licence (ADR-096). First hosted CI and CodeQL runs: the workspace on macOS 15 and Ubuntu 22.04, the desktop app also on Windows. |
| 2026-10-31 | `2.0.0-beta.1` | Screen-capture protection switch in Settings; searchable in-app Help; `HELP.md`; the LLM capabilities manifest; V1 copy tool and the hygiene design. |
| 2026-10 | `2.0.0-beta.1` | The desktop app wired to the real broker (zero mock screens); multi-field entries; sealing and restore; agent approvals, including while locked; two-factor with recovery; concealed clipboard; names and second factor per node; the final adversarial audit (one P0 and two P1 fixed). |
| 2026-09-24 | `2.0.0-alpha.6` | The first packaged release: the daemon opens its own vault; command line, broker and MCP server in one tarball. |
| 2026-08-17 | `2.0.0-alpha.3` to `alpha.5` | Maintenance operations and undo; the session and login mechanism (ADR-056); the documentation pipeline. |
| 2026-08-16 | `2.0.0-alpha.2` | Phase 8 adversarial audit. |
| 2026-08-05 to 08-10 | `2.0.0-alpha.1` | The Rust backend: core, keystore, store, broker, CLI, MCP (Phases 0 to 5 and 7). |

**Coming next, in order and without dates.** `2.11.0` is this tree (unsigned, not notarised; `2.10.0` is published): a signed and notarised build waits on the Apple Developer ID (Touch ID and presence checks are already built and wait in the tree, ADR-098). Every feature batch that lands is the next minor version and a fix-only release the next patch (ADR-189, ADR-190), so the plans below are milestones, not version numbers. Next, in this order: what ADR-177 planned for the first stable release and is not built yet (use without reveal, `credmgr run`: a credential reaches a program without reaching the model; import from other password managers; a signed, opt-in updater in the app; vault format 3 with agent tokens that survive a restart), macOS on Apple Silicon only (no Windows or Linux support is promised yet). Already built: the machine lock in its file-key form (ADR-165), merging duplicates (ADR-168) and applying a whole Tidy up plan in one step (ADR-169). `2.1`: the rest of the doctor (wallet bundling, and an inverse undo plan for an applied plan; `docs/25_VAULT_HYGIENE.md`), the machine-lock key sealed in the Secure Enclave, the V1 copy folded into the app, the Windows and Linux ports (keystores and the named pipe), the org vault, sync and licensing (the operator's scope decision of 2026-11-07, ADR-147); `2.1.0` also brings cross-device sync as ciphertext. `2.2`: a signed, machine-bound, expiring licence (a failed licence never locks your vault). `2.3`: the first paid tier. **Future versions, platforms and devices may not be free; releases already published keep the licence they came with.** If CredMgr is useful to you, please keep using it, tell us what breaks, and consider a donation (`DONATE.md`): it is what lets us keep building it.

---

## [Unreleased]

Nothing yet since `2.11.0`.

## [2.12.0] — 2026-12-24 (unsigned, not notarised)

One Check-up for the whole vault, the things from V1 that were still missing, and a repair for a fault that could lock you out (ADR-193 to
ADR-196).

### Fixed

- **A crash or power cut in the middle of a large save could leave a vault that no longer opened.** It needed a save of several entries at once
  (an import, a merge) or a save after one that had failed. The vault now opens again with nothing lost but the unfinished change, and the
  doctor, Verify and the backup complete what was interrupted. Earlier versions have this fault: update before importing many entries.

### Added

- **Details on every credential:** a description, a web address, a private note and a favourite star. They are encrypted with the project. An
  agent that can read a project can read the description and the address; only you can read the note. Command: `credmgr about`. Older 2.x
  versions keep these texts untouched but do not show them.
- **Check-up** replaces Verify integrity, Doctor and Tidy up. It looks at three things: this installation (two versions installed, a stopped or
  outdated background service, leftover files, wrong permissions, low disk space, the age of the last backup), the vault's integrity, and your
  entries (never used, no description, incomplete wallets, empty or placeholder values, notes that look like secrets, the same recovery phrase in
  several entries). Moves it makes can be undone. Command: `credmgr doctor --check`.
- **"Never used" is claimed only when the activity log is whole.** If a month is missing or was cut, CredMgr says it does not know.
- **Test a backup** without restoring it: `credmgr backup --check`, or "Test a backup…" in Check-up.
- **Search** finds descriptions, addresses, notes and tags, and filters by favourites, expiring, unused, `tag:` and `type:`. ⌘K opens it, and it
  also lists commands.
- **Generate** when adding an entry, up to 1,024 characters, with a letters, digits, `-` and `_` choice.
- **Move several entries at once**, and see how often and when a credential was last used (counted on this Mac, never sent).
- **Import can update existing entries**, after a preview; drop a `.env` file on the window to start.
- **The clipboard timer can be changed:** 10 to 90 seconds.
- Work folders, parent project, a project's own second factor and a new key for a project are in Project options → More options; a changed
  setting can be put back from its history.

### Changed

- The scan compares values before names, has a time limit for each part, and skips projects that did not change.
- Copying a V1 vault now brings descriptions, addresses and notes along. An address or description that looks like it holds a secret goes into the
  private note instead.
- 115 broker operations (`entry.about_set` and `maintenance.backup_check` are new); an AI agent can use neither. The vault format number is unchanged.

## [2.11.0] — 2026-12-23 (unsigned, not notarised)

Everything that can be turned on can now be turned off or put back (ADR-192).

### Added

- **A lost Touch ID key can be removed.** When a vault asks for the Touch ID key of a Mac you no longer have, Settings → Security
  → Touch ID → "Lost the key?" or `credmgr presence recover` removes it with your passphrase and your recovery code. Before, grants,
  moves, export and key rotation stayed blocked for good. New broker operation `presence.recover` (113 operations); an AI agent can
  never use it.
- **Project options after creation.** "Project options…" in a project's panel changes agent access, the hidden name, the second factor and
  sharing. If undoing a choice will need Touch ID, the app says so before you save.
- **Tidy up can show dismissed suggestions and put them back** (also `credmgr doctor --scan --dismissed`).

### Changed

- Raising a project's security level now says first what lowering it again will need, and asks you to confirm.
- When a code is needed, the app asks for it on the spot instead of telling you to lock and unlock.

### Fixed

- **A project with its own second factor could not be opened in the app**: it sent your code to the vault's factor. It now asks for,
  and checks, the project's code.
- **A dismissed Tidy up suggestion came back after the next scan.** It stays away until you put it back.
- **The doctor could say "nothing needs fixing" while a secret was missing or altered.** It now reads every entry and
  every sealed project's retained originals, as Verify does, and names what it cannot repair.
- **An update left the old background service running.** When its version differs, the app reloads it while the vault is locked
  (otherwise Settings offers Update), and says so only when the new one answers.
- Settings told the wrong state in four places: Touch ID read "off" while the vault still asked for it; "Start at login" and the machine
  lock could lose their off button; screen-capture protection read "off" when turning it off had failed.
- Two-factor login can be turned off with a backup code.

## [2.10.0] — 2026-12-23 (unsigned, not notarised)

### Added

- **Two-factor login can be turned off** (ADR-191): Settings → Security → Two-factor login → Turn off, or `credmgr gate remove`.
  It asks for a current code, and for Touch ID where that is set up; an AI agent can never do it. A project's own second factor
  stays on. New broker operation `vault.gate_remove` (112 operations).

### Changed

- **Settings is much shorter.** Thirteen sections became six: Security, Agents, Projects, Appearance, Backup and Activity. Each
  shows what you use every day and keeps the rest under one "More options" button. Anything that needs your attention is always
  shown.
- **No more Lite and Pro.** Everyone has every control. The setting `app.mode` is still accepted and does nothing.
- **The integrity check runs by itself** the first time you open Backup after unlocking. Hardware acceleration and the
  greyscale proof appear only if they were changed.
- The Two-factor row says plainly whether it is on or off.

### Fixed

- **A project with a long name could not be created.** The app built an id longer than the 16 characters the vault accepts. The
  id is now shortened (the name is kept in full), and numbered when two names shorten to the same id.
- **The V1 copy could fail on, or merge, projects with long names.** It now gives every V1 project its own V2 project,
  the same one on every run, and a second run no longer tries to create the projects of the first.
- **Rotating an agent token cut its agent off**: the token file the agent reads kept the old secret. The app and the CLI now write
  the new one to that file, and say so when they cannot.
- **Connecting Codex could add CredMgr twice** when its `config.toml` already named the server in another valid TOML spelling
  (quoted or spaced keys). The entry is now recognised.
- **Removing a second factor that could not be saved left it off until the next restart.** If the vault cannot be written, the
  second factor now stays in force (a project's own one too).
- **Release builds compile again on macOS 27.3 with Xcode 27.3**: the build-time compiler plug-ins are no longer stripped.
- The tests of the socket layer pass on macOS; the broker itself was not at fault.

### Security

- **vite 8.3.5 → 8.4.5** (desktop build tool; a critical advisory), **parse5 8.0.1 → 8.1.1** (desktop build and tests; high) and
  **hono 4.13.19 → 4.13.28** (documentation tool). None of them is part of the shipped app.

### Not in this release

Signing and notarisation (needs the Apple Developer ID), vault format 3 with agent tokens that survive a restart, use without
reveal, import from other password managers, the in-app updater, the V1 copy inside the app, and the Windows and Linux ports.

## [2.9.1] — 2026-12-15 (unsigned, not notarised)

A fix-only release (ADR-190: a fix moves the patch version). Only third-party crates inside the desktop app change; the
command line, the broker, the MCP server, the vault and every file and wire format are as in `2.9.0`.

### Security

- **cookie 0.18.2 → 0.18.4** in the desktop app (RUSTSEC-2026-0594: private cookie nonces could repeat in a process
  that forks). The app does not use private cookies itself; the crate comes with the desktop framework.
- **url 2.5.8 → 2.5.9** in the desktop app (RUSTSEC-2026-0592: a stack overflow in `Url::origin()` on nested `blob:`
  URLs), with `form_urlencoded` 1.2.3 that ships alongside it.
- **pin-project-lite 0.2.17 → 0.2.19** in the desktop app: 0.2.17 was yanked upstream.
- The desktop app's own dependency check (`v2/apps/desktop/src-tauri/deny.toml`) now runs in CI next to the main
  one, on the self-hosted runner and in the public repository's checks. It carries the same two documented
  exceptions as the main workspace (RUSTSEC-2026-0620, curve25519-dalek's AVX-512 backend; RUSTSEC-2026-0387,
  crypto-bigint timing), with the same end conditions, because the app links the same crypto crates.

### Changed

- Version `2.9.0` → `2.9.1` in the workspace, crates, desktop manifests and lockfiles (`v2/Cargo.lock` stays lockfile
  version 3), the pinned app-version tests, and the documents that name the current tree.

## [2.9.0] — 2026-12-14 (unsigned, not notarised)

Everything below, built since `2.8.0` (the build that was `2.0.0-rc.3`), plus the fixes found while it was checked.

**Version numbers (ADR-190, the owner's decision of 2026-12-14).** Every feature batch that landed since the public
beta has its own minor version: `2.0.0` is the `2.0.0-beta.1` feature set, `2.1.0` to `2.7.0` are the seven batches the
`2.0.0-rc.2` build carried, `2.8.0` is the build that was `2.0.0-rc.3`, and this release is `2.9.0`. Only `2.0.0-beta.1`
and `2.9.0` are published releases; the numbers between them name builds that were never published. A fix-only release
after this one is `2.9.1`; the next feature batch is `2.10.0`.

### Fixed
- **A race when the broker opens its socket** (found 2026-12-04 on the self-hosted CI runner). Opening the socket briefly
  changed the file-creation mode of the whole broker process, so a folder another thread created at that moment could
  not be opened. The socket is now made private under a temporary name and moved into place; the mode is never changed.
- **The Touch ID helper build stopped under the bash 3.2 that macOS ships** (found 2026-12-14 by the first release build
  on a hosted Mac), and so did the session-lock helper build. An empty option list tripped `set -u`; it now expands to
  nothing in both.
- **The fresh-install check could not mint a terminal login under a CI runner** (found the same day). `credmgr unlock
  --export` binds to the session leader, which must be a shell; the check now runs as its own shell-led session, as a
  person running it from Terminal would. The login rule itself is unchanged.
- **`CREDMGR_LEGACY_UNLOCK=1` said it is removed in 2.1.0.** Under ADR-189 rule 4 it holds through every 2.x release;
  the warning, `credmgr --help`, Help and docs 10 and 30 now say it is removed in 3.0.0.

### Security
- **`serde_json` 1.0.151 → 1.0.157 and `serde` 1.0.229 → 1.0.230** in both lockfiles, for RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (published 2026-12-06) and the yanked `serde` release. No code changed.

### Changed
- **`credmgr unlock` no longer prints a login (X08, ADR-184).** It unlocks the vault and says how to go on. To run
  owner commands, use `credmgr session -- <command>` (or `credmgr session` for a shell): the login lives only in that
  command's environment and ends when it exits. To keep the old `eval "$(credmgr unlock)"` habit, use
  `eval "$(credmgr unlock --export)"`: that login works only in this terminal, for at most 8 hours, and any program
  other than a shell that tries to use it (an AI agent started in that terminal included) needs your Touch ID first.
  `CREDMGR_LEGACY_UNLOCK=1` keeps the old output through 2.0.x, bound the same way, and is removed in 2.1.0. An older
  `credmgr` on your `PATH` gets a login that works only for the command that asked for it: replace it with the one
  the app bundles. `credmgr gate verify` and `credmgr recover` follow the same rule.
- **The owner's login is bound to the process that asked for it (X08).** The broker honours a login only from that
  process (the app, `credmgr` itself), or from below a `credmgr session` or a terminal's shell when every program on
  the way is a shell from `/etc/shells` or `credmgr`. From anywhere else it answers `session_expired`
  (`anomaly.login_outside_its_process`); through another program it answers `presence_required` until you approve
  that program once with Touch ID (`anomaly.login_through_unapproved_program`, `session.program_allowed`).
  `vault.unlock`, `vault.gate_verify` and `vault.recover` take `bind` and `login: false` and answer `binding`
  (additive). Enforced on macOS and Linux; the broker does not run on Windows before 2.1.
- **Agent tokens last 30 days by default and up to 180 (X07).** At most 256 are live. Before the first unlock after a
  restart, an agent token answers `vault_locked` instead of `session_expired`, so a client keeps it. An agent token
  used from a folder registered to another project is refused with `node_access_denied` (A-15).
- **Until the next vault format, a broker restart revokes agent tokens** (X07): connect again after one. The CLI and
  Settings → Agents say so in one sentence; agent token rows carry `durable: false`.
- **The machine lock refuses at run time on Windows instead of failing to compile there** (X05 stage 1): the key-file owner and mode check reports the file as failing both checks, and the key directory and directory fsync refuse before anything is written, until the Windows port (register row X12). macOS and Linux are unchanged. With this, `cargo check --workspace --target x86_64-pc-windows-msvc` passes.

### Fixed
- **An entry's short ref could be reused after a restart.** Refs continued past the highest one still in use, so
  after a broker restart a removed entry's ref went to the next new entry, and restoring the removed one left two
  entries with the same ref. The vault now records the highest ref ever issued in its signed registry (P-12,
  ADR-048 amended); a vault written before this reads its removed and sealed entries once to find it.

### Added
- **The broker locks the vault on sleep, screen lock and leaving the console, with or without the app (X09,
  ADR-188).** `credmgrd` starts and supervises a small Swift helper, `credmgr-session-watch`, from its own folder
  only (release builds ignore the environment override). A helper that stops answering for two heartbeats, or exits,
  locks an unlocked vault (`session_watch_lost`) and is restarted with a back-off; a sleep the broker did not see
  coming (the wall clock jumped past the monotonic one) locks on the next 30-second tick (`slept_unobserved`). Each
  such lock writes one `vault.lock` audit record with its reason. `vault.status` gains `sessionLock` (whether the
  broker can observe the session, and if not why) and `lastLock` (why the vault last locked); `credmgr status`
  prints the last lock's reason, and `maintenance.doctor` / `credmgr doctor` name a broker that cannot observe the
  session. On Linux and Windows the broker reports `source_unavailable` and the idle timer and the slept-through
  check still lock. The helper is written but has not yet been compiled or pressed on a Mac; the Mac App Store
  edition does not carry it yet.
- **One agent token per project (X07, ADR-184).** `credmgr agent connect <client> --project <node>` issues a token
  for that project (list, read and reveal, 30 days), keeps it in `<state>/agents/<public id>.token` (owner-only,
  never inside the vault folder or a git working tree), and writes a client entry that names only the public id:
  `.cursor/mcp.json` or `.vscode/mcp.json` in the project folder, a printed `claude mcp add --scope local` command
  for Claude Code, a user-level `credmgr-<node>` entry for Claude Desktop and Windsurf. `credmgr mcp --agent <public
  id>` reads that file. Settings → Agents has the same flow. Revoking a token removes its file.
- **The folder-scope fallback warns (X07).** A token-less agent in a registered folder still gets that project; its
  `whoami` carries `folder_scope_deprecated` with the way to connect the project with a token, and `credmgr mcp`
  without a token says it once on stderr.
- **`credmgr session [--touch-id] [--] [command …]` (X08).** Unlocks if needed, runs the command (default `$SHELL`)
  with a login bound to itself, forwards SIGINT, SIGTERM and SIGHUP, and exits with the command's status.
- **`keystore.status` says what protects the vault on this machine (X06, ADR-183).** New members, all additive:
  `machineLock` (backend, tier, key id), `deviceWrap` (the device key the Touch ID unlock wraps to), `rollback` (no
  counter anchor in 2.0.0; an older copy of the vault folder is refused, a restored whole-disk backup is not),
  `probe` (the start-up probe's `ok`, `failed` or `unavailable` per kind of backend), `downgraded` and `words`, from
  one table of plain words in `crates/core`. `credmgrd` probes its backends once before it listens, without a
  prompt; a device key that answers but fails its self-test is reported and not used.
- **Keystore conformance suite (X06, X13).** `crates/keystore/tests/conformance` runs one set of checks per trait
  (`DeviceKey`, `MachineSeal`, `CounterAnchor`) against every backend through one entry, `conformance::run`, which
  takes a harness for any backend and reports `PASS`, `FAIL` or `SKIPPED (<reason>)` per backend and per check, with
  software test backends behind the `test-utils` feature that must run every check, and holds the broker's and the
  desktop shell's helper clients to the same recorded replies. The X13 pass added an honest capability report for
  the machine seal and the counter anchor, refusal by an absent device key (`dk_absent_backend_refuses`, with the
  test backend's new `TestSoftwareDeviceKey::unavailable()`) and by a counter anchor asked for a handle it never
  made; a check a backend cannot exercise is now listed as skipped instead of passing. The Secure Enclave run is
  macOS-only and opt-in (`-- --ignored`, which `scripts/gates.sh` passes on a Mac after building the test helper);
  elsewhere the test runner reports it ignored with `SKIPPED (no Secure Enclave: this is not macOS)`, never as a
  pass (S26).
- **The real-binary journey runs in Python (X13).** `scripts/e2e_journey.py` is the standard-library port of
  `scripts/e2e-journey.sh`, with the same 74 checks in the same order under the same names, a count check (a run
  that makes fewer or more checks fails) and exit 2 when the binaries are missing, so it can run where neither
  bash nor a Rust toolchain exists. `e2e-journey.sh` is a one-line wrapper that runs it until X11. The self-hosted
  workflow gains a `v2 — journey (cross-OS harness)` job, reported, not required.
- **Upgrade fixtures from the released vault formats (T12).** `v2/fixtures/vaults/` holds four small vaults made by
  the real `2.0.0-beta.1`, `2.0.0-rc.1` (commit `07fe3d0f9c2c`, never tagged), `2.0.0-rc.2` and `2.0.0-rc.3` brokers
  with synthetic values, and `scripts/make-vault-fixture.py` regenerates them from those commits with their own
  toolchain (1.78.0). `crates/brokerd/tests/upgrade_fixtures.rs` proves this build opens each one, reads every entry
  and field back byte for byte, brings back the note, tags, aliases, a removed entry and a sealed node, verifies
  every audit month and serves the vault over a real socket; and that a registry re-signed as format 3 is refused
  without writing a byte and never as a wrong passphrase. `crates/core/tests/golden_formats.rs` pins a version-2
  envelope sealed by the rc.3 code (`v2/fixtures/golden/rc3-v2-envelope.cmv2`) and checks every fixture's recovery
  wrap and node key files byte for byte. No behaviour changes.
- **Gate runner reports a locked Mac screen as NOT RUN (T23).** `scripts/gates.sh` checks the console session before the
  backend gates; if it is locked the Secure Enclave gates are recorded `NOTRUN` with the reason (macOS refuses key
  generation, -25308) and the run ends INCOMPLETE (exit 3), never green and never a false red. Test: `scripts/tests/gate-lib-test.sh`.
- **Wire-level tests (T17):** `archive_expired`, `entry_removal_expired`, `vault_inside_git_working_tree`, the positive halves of
  I-20, I-21 and I-23, and P-12 within a broker's life, over a real socket (`crates/brokerd/tests/t17_wire.rs`).
- **Robustness harnesses for parsers of untrusted bytes (T01):** a seeded in-repo mutator (no new dependency) checks the bulk
  parser, field document, `.env`, otpauth/base32/recovery-code readers, cold header, backup bundle reader, restore and restore
  ticket for no panic and no hang, in about four seconds per target; `CREDMGR_ROBUST_LONG=1` runs them long.
- **The MCP server speaks four revisions (2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25).** `initialize` echoes a
  revision it supports and otherwise answers the latest (2025-11-25); a client that names none gets 2024-11-05 as
  before. From 2025-03-26 each tool carries `annotations` (read-only, destructive, idempotent hints; open-world is
  always false; `credmgr_get` and `credmgr_totp_code` are never marked read-only, so a client that runs read-only
  tools unasked still asks before a reveal); from 2025-06-18 also a `title`, and a successful call also returns `structuredContent` beside the
  same JSON text. A 2024-11-05 client sees exactly the answers it saw before. `server/discover` and requests that
  name a revision in `_meta` work without `initialize` (the 2026-07-28 stateless subset; its exact wire shape is
  assumed, not read from the spec). `ping` is answered. Tools stay at 22.
- **More clients for `credmgr agent detect|connect` and `credmgr mcp --print-config`:** Codex CLI (TOML), Gemini CLI,
  Zed (print-only: its settings file allows comments), Cline, Continue and LM Studio, each with its macOS, Linux and
  Windows location (`--os` on `--print-config` names another OS's path). VS Code and Claude Desktop now look in the
  right place on Linux. ChatGPT desktop is recorded as unsupported: it has no documented file for a local server.
- **`credmgr agent connect <client> --skill-pack [--dir <folder>]`** also writes a short Claude Code skill and a
  CredMgr block in `AGENTS.md` (use the MCP tools, refer to secrets by name, never ask for a pasted secret). Diff first,
  backup before any change, idempotent.
- **Help: local language models** (Ollama through an MCP front end such as Open WebUI with mcpo; LM Studio's `mcp.json`).
  CredMgr opens no port.
- A scripted MCP host test drives the real `credmgr mcp` end to end (create, get, update, remove) at two revisions.
- **Test runs use test-strength Argon2id.** `credmgr-keystore`'s new `test-fast-kdf` feature (m = 8 MiB, t = 1,
  p = 1) is turned on only through dev-dependencies, so `cargo test --workspace` stops spending most of its time in the
  KDF (5.2 min instead of 23.1 min on 4 cores). Shipped builds keep 16 §4.4's 256 MiB, t = 3, p = 4: the feature does
  not compile without debug assertions, and a gate checks the default parameters with the feature off.
- **Tag filter in the entry list.** Pick a tag to show only the entries on that node that carry exactly it; clear it to
  see them all. It filters what the list already holds, so no value is read and no broker call is made.
- **Command-comma (⌘,) opens Settings** from the signed-in app. It does nothing on the Lock screen or behind a dialog.
- **The licence texts of the bundled fonts** (Inter, Inter Tight, JetBrains Mono; SIL OFL) ship inside the app bundle
  and are readable offline in About › Licences.
- **First run says what it is doing while the vault is created.** "Create vault" takes up to a minute (the passphrase
  is turned into the vault key, slowly on purpose) and the screen used to stand still; it now shows "Creating your
  vault…" with a progress bar and a line of explanation, and "Skip for now" is off until it finishes.

### Changed
- **`--copy` refuses off macOS, plainly, and the CLI's clipboard compiles for Windows (X14).** `credmgr generate`,
  `get` and `totp --copy` keep `pbcopy` and `pbpaste` on macOS exactly as before. On Linux, BSD and Windows they now
  stop with `platform_unsupported` before anything runs: the system clipboard tools there cannot keep a value
  concealed or out of clipboard history and its sync, so nothing is copied, printed or started. A clipboard that
  can is planned (doc 32 §6). The machine lock's Time Machine and extended-attribute calls stay macOS-only, now
  stated and tested as no-ops that never fail on Linux and Windows.
- **The keystore crate's backends sit behind three traits (X06, ADR-183, design 29 steps 1–5).** Presence and the
  Touch ID wrap go through `DeviceKey`, the machine lock through `MachineSeal`, and rollback anchors will go through
  `CounterAnchor`. The unused `PlatformKeystore` counters, `SecureEnclaveKeystore` and the empty-passphrase keystore
  built at broker start are removed; helper requests and every on-disk format are unchanged.
- **The security workspace's minimum Rust is now 1.89, and both workspaces build with one pinned toolchain, 1.94.1**
  (ADR-178; it was 1.78 and 1.94.1). The lints the newer compiler raises are fixed in the code. No dependency changed;
  `RUSTSEC-2026-0387` stays ignored because its fix needs the `p256` 0.14 generation, not a newer compiler.
- **The broker's local transport now lives in one crate, `credmgr-ipc`** (ADR-182, X03 PR-1): the socket endpoint, the
  request-line framing with its 128 MiB cap, the listener with its owner check, the "is a broker serving?" probe and
  the identity of a connected process. The broker moved onto it with no change in behaviour; the CLI, the MCP server
  and the desktop app move in later pull requests. The broker library's server no longer sits behind a Unix-only gate;
  on Windows the new crate compiles and refuses every call (the named-pipe transport is planned for 2.1), and the
  broker's Windows compile still stops at the fail-closed storage and key-file stubs of row X02.
- **The broker now knows when a connected process started, and the Touch ID dialog names the real root process**
  (X03 PR-2): `credmgr-ipc` gains the process table (`ProcessTable`, `SystemProcessTable`, `ProcStart`, `ProcRef`).
  If the process now at a peer's pid started after the connection was accepted, the pid was reused, and its working
  folder is no longer taken for the peer's (I-3a; such a peer is treated as outside any project folder). The "who
  asked" line ends in pid 1's real program name (`launchd`, `systemd`, …), falling back to `launchd` or `init` only
  when it cannot be read (T-1); every other name in the line is unchanged.
- **The CLI checks that each reply from the broker answers its own request** (X03 PR-3): the CLI now talks to
  the broker through `credmgr-ipc`'s client (`round_trip`). Each request carries an id that counts up from 1 in
  each process, and a reply carrying another request's id is refused (`response id … does not match request id`);
  the broker's `"?"` answer to a line it could not read is still accepted. `credmgr restore` asks the same client
  whether a broker is serving the vault it would replace.
- **The MCP server checks that each reply from the broker answers its own request** (X03 PR-4): `credmgr mcp`
  talks to the broker through the same `credmgr-ipc` client as the CLI, with the same counting request ids and the
  same refusal of a reply carrying another request's id. The agent-token check (`CREDMGR_AGENT_TOKEN` must hold a
  `cma_` token) is unchanged.
- **The desktop app talks to the broker through the shared client** (X03 PR-5): the shell sends its requests
  through `credmgr-ipc` with its 30-second read timeout and request-id check unchanged, and has no socket code of its
  own. A request that times out now says the broker may still have done what was asked. The unused `interprocess`
  dependency is gone from the broker (and with it `recvmsg`, `widestring` and `doctest-file` from the lock), and a
  test fails if any crate other than `credmgr-ipc`, or the desktop shell, names socket or peer-credential code.
- **The broker's start-up, listener and clients follow X03 PR-6's rules** (ADR-182, `docs/36_IPC_CRATE.md §7.7`):
  - `credmgrd` takes the new file `<vault>/run/broker.lock` before rotation recovery and holds it while it runs. A
    second `credmgrd` for the same vault waits up to 2 s, then exits `another_broker_serving` ("another credmgrd is
    already serving this vault — stop it first") without touching the vault, whichever of the two started first.
    This holds for a vault that does not exist yet too: before, the second broker could instead exit `run_dir` ("could
    not create the vault's run folder") when both created the vault folder at the same moment.
  - `credmgrd` refuses to start (exit reason `run_dir_unsafe`) when the vault folder belongs to another account or
    is writable by group or others, when `run/` is a symbolic link, not a folder or another account's, or when a
    symbolic link sits at `run/broker.lock`. The message names the reason, not the path, and says to make both folders
    yours and `chmod 700`. A missing `run/` is created `0700`; a looser one is set to `0700`.
  - A socket path longer than the system allows (103 bytes on macOS) is refused with a message suggesting a shorter
    vault folder (`CREDMGR_VAULT_DIR`), before the broker binds or a client connects.
  - The socket is created owner-only (`0600`) from the start. A dead socket, a file or a link at its path is replaced;
    a folder there refuses.
  - `credmgr restore` also counts a broker that holds the lock but is not listening yet (or is in rotation recovery)
    as serving the vault.
  - The broker closes a connection that has not sent a whole request line within 10 minutes of the broker starting to
    wait for it, however slowly bytes trickle in; it is not timed while it works on a request (a Touch ID prompt). A
    reply not written within 60 s is dropped, wiped, and the connection closed (the operation itself has run and is
    audited). At most 128 connections are served at once; more wait their turn instead of failing. Running out of file
    descriptors or memory while accepting no longer ends the broker: it waits 100 ms and tries again.
  - The CLI, the MCP server and the desktop app give the broker 30 s to take a request, refuse a reply larger than
    256 MiB ("credmgrd sent a reply larger than 256 MiB"), and, before sending anything, check that the program
    answering on the socket runs as you from a `credmgrd` they trust: the one beside them, the app bundle's on macOS,
    and for the desktop app the one its login agent starts. Otherwise: "the program answering on the broker socket is
    not a credmgrd this credmgr trusts; nothing was sent. If you have just upgraded, restart the broker." A debug build
    also trusts the path in `CREDMGR_BROKER_PATH`; a release build ignores it.
- **On Windows the workspace now compiles and refuses, instead of failing to compile** (X03 PR-7, X05; ADR-182,
  `docs/36_IPC_CRATE.md §7.8`, `docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`). Windows is not supported before 2.1,
  and nothing here makes it run: `credmgrd` and `credmgr` (`credmgr mcp` included) refuse to start on Windows as their
  very first step ("credmgrd does not run on Windows before CredMgr 2.1 (…)", exit status 78). Behind that guard,
  owner-only folders and files, directory fsync and the vault's rotation lock in the storage and broker crates, and
  the CLI's owner-only files (agent config backups, `credmgr export`, the `credmgr edit` scratch folder) refuse at run
  time on Windows instead of being compile errors; a move across volumes is recognised by Windows' own error code; a
  key page that cannot be locked in memory is counted, as a refused `mlock` already is. Every other non-Unix target
  still fails to compile. `credmgr-ipc`'s Windows side refuses every transport call, and a test fails if one of its
  arms ever answers success (FC-3) or if either binary loses its start-up guard (FC-2). A new self-hosted CI job runs
  `cargo check` for Windows (`x86_64-pc-windows-msvc`) and Linux arm64 (`aarch64-unknown-linux-gnu`); it is reported,
  not required. The Windows check stays red until the keystore's machine-lock file and the CLI's clipboard clearer
  gain their Windows arms (X14). macOS and Linux behaviour is unchanged.
- **The Create grant dialog says what is still missing** (a reason of at least 8 characters, two different nodes, or
  something ticked) instead of only dimming its button.
- **Help no longer says the read-only notes tool for agents is "not registered".** `credmgr_notes_read` exists; a tool
  that writes notes does not and will not (ADR-072, ADR-174).

### Security
- **A process of your own account can no longer pose as the broker unnoticed, unless it is a trusted `credmgrd`**
  (X03 PR-6, IPC-9a): before this, anything that bound `run/broker.sock` while no broker ran received the next
  request, passphrases included. A replaced `credmgrd` executable is still trusted until signature checks land
  (IPC-9). On macOS this relies on the listener's pid being reported on the client's end, which is not yet measured
  there.
- **Two brokers can no longer serve one vault, and the socket folder can no longer be swapped through a symbolic link or
  a folder another account can write** (X03 PR-6, P-1…P-3, `BrokerLock`).
- **A release build of the broker no longer contains the hook that lets a test substitute a fake Touch ID helper**
  (`set_presence_helper_for_test` is now behind the `test-utils` feature, like every other test hook).
- **A build for a platform without Unix file permissions, directory fsync, exclusive vault locking or memory page
  locking now fails to compile** instead of silently skipping those protections (store, keystore, broker, CLI).
  macOS and Linux are unchanged. On Windows these became run-time refusals behind a start-up guard (X05; see
  Changed), except in the keystore's machine-lock file, which still fails to compile there.

### Fixed
- **The Mac App Store edition's software keystore now keeps its counters inside the app-group container**, beside the
  rest of the state folder. It used to resolve the state folder by its own copy of the rule, which had no App Store
  branch, so that edition's keystore default pointed outside the container.
- **The language-model knowledge base no longer says the broker socket is in the state folder.** It is
  `<vault>/run/broker.sock`; `docs/LLM_KB.md` is regenerated and a test holds the line to the shared constants.

### Internal
- **New crate `credmgr-paths` (register X04): one implementation of the folder rules.** The default vault, state and log
  folders, the Mac App Store flavour and a `StatePaths` type that names every file and folder in the state folder move
  out of `credmgr-store` (still re-exported as `credmgr_store::paths`); the keystore copy and the test that tied it to the
  store are deleted. A vault id is checked as 32 lower-case hex digits before it is joined into a path. No existing path
  changes. The desktop shell's two copies move in a later change (step P-2).
- The gate runner moved to `v2/scripts/gates.sh` and gained the checks no gate ran before (help coverage, the tools,
  docgen and migrator tests, V1's tests and guard, the presence journey) plus a `release` group; with
  `CREDMGR_STRICT_SKIPS=1` a test that needs a missing tool fails instead of passing. `corpus_check` has a fourth check,
  `counts`. The self-hosted workflow runs once per commit. The unused licence module drops the Solo tier (ADR-174).
- The Mac App Store flavour compiles again (`login_agent.rs`, a reference to a retained object) and the gate runner
  checks it (`BRIDGE_MAS`). The release verifier refuses an app bundle, of either edition, that lacks any of the three
  font licence texts or carries an empty one; the self-test proves both refusals.
- A second correction pass over the specifications: stale operation, tool, command and test counts replaced by checked
  count blocks or pointers; audit retention stated as decided (none in 2.x, ADR-174 item 13); the size of a private
  vault no longer quoted; the Windows and Linux text aligned with ADR-176 and ADR-177; `PUBLISHING.md` names the
  workflow that exists.
- A third correction pass: the "813 tests" paragraphs, the 53-, 54- and 55-operation and 24-command figures, the
  12-month audit retention, the per-binary test counts, the "zero runs" claim about `build.yml`, the "inert passphrase"
  note in the shell README and `PUBLISHING.md` step 5(b) now say what the code and the recorded runs say, or point to the
  register's counts block and `BUILD_LOG.md`; doc 09 §6 states that content search is built (ADR-132) and marks what
  §1 and §13 to §15 were not verified against.
- **An ADR index.** `v2/docs/14a_ADR_INDEX.md` lists every ADR with its title, status, date and what supersedes it, generated
  from `14_DECISIONS.md` by `tools/gen_adr_index.py`; `corpus_check` has a fifth check, `adr_index`, that fails when the
  index is stale.

### Fixed
- `doctor::is_otpauth_uri` could panic on a value with a multi-byte character at byte 10; `totp::parse_gate_recovery_code`
  could panic on a non-ASCII code of the right length (found by the T01 harnesses). Both now answer "no" / `InvalidGateRecoveryCode`.
- **An agent was told the vault was locked when it was not.** When a value waited for the operator's approval on an
  unlocked vault, the `approval_pending` message still said "The vault is locked", so agents asked the operator to
  unlock. The message now names the vault's real state, and on an unlocked vault tells the agent not to ask for an
  unlock (L1).
- **A long node id broke its node.** `node.create` took ids up to 64 characters, but an entry's envelope holds at most
  16 bytes of node id, so the first entry written to such a node failed with "failed to seal the entry". New ids are now
  capped at 16 characters; existing ids are untouched (S29).
- **`maintenance.verify` answered agents.** Its help and the MCP already treated it as human-only, but the broker
  served it to any caller holding `list`. It now refuses agent callers like `doctor` and `backup` do (S10, ADR-054
  amended).
- **"Save and add another" could put the next entry's text in the wrong box.** After it saves, the dialog returns the
  keyboard to the entry name 30 ms later; if you (or a fast paste) had already started typing in another box, that late
  move pulled the keyboard back and the next text landed in the name. The move is now skipped when a text box already
  has the keyboard. The same guard is on the two other delayed focus moves, the first control of the second-factor,
  recovery-code and machine-lock dialogs and the first item of a field's menu (register rows T25, T26).
- **Typing could land in the wrong field of a dialog that had just opened.** A dialog moves the keyboard to its first
  field a moment after it opens; if you had already clicked or tabbed to another field, that late move pulled the
  keyboard back, so the next keys went to the first field (seen in Restore: the folder path appended to the archive
  path). The move is now skipped when the keyboard is already inside the dialog.
- **Audit records could be lost and the audit trail could stop verifying for good** (found in the rc.3 built-app press,
  2026-11-27, ADR-175). The broker serves every connection on its own thread and an audit append read, rewrote and re-signed
  the month's log with no lock, so two at once chained to the same line: one record was overwritten and the signed tip named
  a line the log no longer held, so Settings › Audit report said "did not verify" from then on. Appends are now serialised
  (`credmgr_store::audit::append`; test `concurrent_appends_keep_every_record_and_a_verifying_tip`, 8 threads × 25 appends).
- **The audit trail was mostly status polls labelled `Agent`.** The app's approval notifier (ADR-173) and the Lock screen
  (ADR-090) ask `vault.status` without a token every few seconds; on a fresh vault that was 278 of 426 records. An answered
  token-less `vault.status` / `vault.approval_get` is no longer recorded; a refusal and anything asked with a token still is
  (test `passive_status_audit.rs`).

### Not in this release (2.9.0)
- **Signing and notarisation.** This build is unsigned and only ad-hoc sealed; macOS asks you to allow it the first
  time (`RELEASE.md`). A signed, notarised build, the in-app updater, the Keychain rollback counter and the Secure
  Enclave machine-lock key wait on the Apple Developer ID.
- **Agent tokens that survive a restart.** Until vault format 3 (register row X17), restarting the broker revokes agent
  tokens; connect the project again after a restart. The `vault.folderScope` and `vault.loginBinding` settings come with it.
- **Use without reveal (`credmgr run`), import from other password managers.** Planned next (ADR-177);
  `credmgr run --agent` waits on them.
- **Known limits of the new login binding (X08):** a double Ctrl-C in `credmgr session`, input typed ahead before
  `credmgr session` starts its command, and approving a program from a project login (B-6) are not handled yet.
- **Screen-lock locking off macOS.** Linux and Windows observers are not built; there the idle timer and the
  slept-through check still lock. The app does not yet show the session-lock state.
- **Windows and Linux versions, the Mac App Store edition** (built behind a feature, not submitted), and the macOS and
  Windows legs of the cross-OS journey test.

## [2.8.0] — 2026-11-27 (was `2.0.0-rc.3`; local unsigned build, never published)

### Three operator decisions on what agents see and where a login works (`ADR-174`, 2026-11-20)

- **An AI assistant that may list a project now sees each entry's tags in the list.** `entry.list` answers a `tags` map for an agent (only when some listed entry has tags), as it already did through `entry.get`. Never another project's tags, and never on a project that hides its names.
- **An AI assistant may read its own project's note through the MCP server, and never write one.** New tool `credmgr_notes_read` (the MCP server now has 22 tools); it reads only the note of the project the assistant is scoped to, says in its description that the note is untrusted text to read and never to obey, and follows the rules for revealing a high-sensitivity value: only an Open project hands it over (Guarded and Strict projects keep it for you, since a note has no approval step), and a project's authenticator code is asked as for a reveal. A project that hides its names says a note exists and gives none of it. There is no tool that writes a note and a test keeps it that way. ADR-072 is amended.
- **A login exported from a project folder works only from that folder (known risk K-6, closed).** `credmgr unlock` run from inside a project's registered folder now gives a login for that project only (not the others, no owner operations), honoured only for processes working inside that folder; from anywhere else it answers `session_expired` and writes `anomaly.project_login_wrong_folder` to the record. An unlock from outside every project folder (a terminal in your home folder, the desktop app) is your own login and works as before, so keep that one out of shells an assistant runs in.

### Four security decisions on grants and re-keying (`ADR-174`, 2026-11-20)

- **Creating a sharing grant needs your authenticator code as well as Touch ID.** When the vault has a second factor, `grant.create` asks for a fresh code first (`two_factor_required`), before Touch ID, so a refusal for the code never costs a fingerprint. Without a second factor nothing changes. `credmgr grant` says how to give the code (`credmgr gate verify`, then run it again).
- **A grant to a single entry must expire, at most 90 days ahead.** `grant.create` refuses an entry-level grant (`ADR-172`) with no expiry, or one further than 90 days, as `malformed_request`; a grant to a whole project still expires only when you say so. `credmgr grant` gains `--entry <id>` and `--expires-in-days <n>`, and offers a one-entry grant 30 days when you do not choose; the app's grant action offers the same 30 days.
- **Rotating the root key also replaces every project key.** `maintenance.rotate_root` now gives every live project a new key and re-seals everything it holds in the same crash-safe step, as a passphrase change and a recovery already did (`ADR-165` N5). A copy of the vault from before the rotation opens nothing written after it. The answer names the projects re-keyed (`nodesRekeyed`) and counts the files re-sealed (`filesResealed`); the rotation now takes time in proportion to the number of entries.
- **Sealed copies of removed projects are re-sealed to a new key on every re-key.** A rotation, a passphrase change or a recovery now replaces the sealed-copies key even when it holds copies, re-sealing them in the same step (before, the old key was kept and named in `notResigned`). Revealing a sealed copy (human only) and restoring a removed project inside its seven days work as before.
- These four add no broker operation, error code or MCP tool.

### Changed — the machine lock, by the owner's decisions of 2026-11-20 (ADR-174; ADR-165 seventh addendum)

- **The device key is kept out of Time Machine (O-2).** A new key is excluded before it reaches its path (`<state>/machine/lock.key`, Time Machine's sticky exclusion, what `tmutil addexclusion` writes) and its provenance is recorded beside it; the exclusion is re-asserted at every bind and passphrase unlock, and a failure is a status warning, never a refusal. Turning the lock on for a plain vault replaces a key made before this (it is put aside in `machine/retired/`, never deleted), unless another vault on this Mac is bound. `keystore.status` says whether a Time Machine backup is covered (`deviceKeyTimeMachineCovered`) and claims it only for a key made already excluded. A Time Machine snapshot of a bound vault folder, if older than the last rotation, now opens with the recovery code of its day.
- **A vault folder another Mac can open cannot be locked (O-3).** Turning the lock on refuses a vault in iCloud Drive (including Desktop & Documents), `~/Library/CloudStorage` (Dropbox, Google Drive, OneDrive, Box) or under a `.dropbox` marker, before anything changes; the Machine lock row and `credmgr keystore status` name the service.
- **Turning the lock on needs Touch ID or your authenticator code (O-5).** Each step that can change the vault asks for Touch ID where it is set up, else a fresh second factor where one is on; with neither, the passphrase and the recovery codes, as before. The app's dialog asks for the authenticator code (and again if five minutes pass before the confirm step); the CLI asks for it on stdin.
- **A bound vault's backup restores on another Mac with the passphrase or the recovery code (O-1)** — unchanged behaviour, now tested. The stable device-key id stays (O-4, default kept per ADR-174).

### The 2026-11-20 wiring audit's open questions Q-1 to Q-3, fixed (2026-11-21)

- **An AI assistant changes only its own project's settings, and only with read-write access there** (ADR-155 amendment, wiring audit Q-1). Before, an assistant in a project set to "no agent access" could still make that project's and the vault's settings stricter and could ask for more access for itself. Now an assistant reads the settings only while it has some access, changes (even tightens) only the settings of the project it is scoped to — the vault-wide settings only when its scope is Global — and can never ask to raise its own project's agent access: that request is refused, not queued. A weakening change to its own project still waits for your approval, as before. An assistant asked to switch the app to dark mode now answers that you change it yourself. No new operation, tool or error code.
- **Resetting a lost second factor with the passphrase and the recovery code refuses AI assistants, as the recovery-code unlock already did** (ADR-064/ADR-163 amendment, wiring audit Q-2). `vault.gate_recover` (`credmgr gate recover`) now refuses an agent token, or a call from inside a registered project folder, before either secret is read, and again once a freshly started broker has loaded the vault. A person's own terminal is unaffected.
- **The list of operations no AI-assistant tool may ever call is now complete, and stays complete** (wiring audit Q-3). Fifteen operations only you can perform were not on it: sealing, restoring, locking and unlocking a project, the approval queue, the anomaly alarm's acknowledgement, accepting or discarding held entries, the audit report, the expiry list, an entry's history, the grant list, aliases, tags and writing a note. The broker already refused them to assistants; now the test that guards the MCP server (I-13) also fails if any operation marked owner-only in the help source is missing from the list, so a future one cannot slip through. No tool changed (still 22).

---

## [2.7.0] — 2026-11-20 (was `2.0.0-rc.2`, covering the batches `2.1.0` to `2.7.0` of the timeline; local unsigned build, never published)

(This section was `2.0.0-rc.1` until 2026-11-20 and `2.0.0-beta.2` until 2026-11-07; neither number was ever published. Final pre-stable security fixes: ADR-148. Scope: ADR-147.)

Built from `feat/rc2-section1` and tagged `v2.0.0-rc.2` locally; unsigned and not notarised, no GitHub release. `2.0.0-beta.1` (published 2026-11-01) predates everything in this section. Broker operations: 55 in beta.1, 111 here. Error codes 28; MCP tools 21.

### Forgot your passphrase? Open the vault with the recovery code (`ADR-163`)

- **The recovery code alone opens the vault.** The Lock screen has "Forgot passphrase? Use recovery code": type the printed recovery code and a new passphrase, and the vault opens. The same step sets the new passphrase and shows a NEW recovery code once; the code you used and the old passphrase stop working. On the command line: `credmgr recover` (the code and the new passphrase are read from stdin, never the command line).
- **Every attempt is audited**, including one made while the vault is locked (it is written with the next record). A wrong code changes nothing and counts in the unlock back-off. No AI assistant can call it, and it is not an MCP tool.
- **One new broker operation:** `vault.recover`. One new command-line command, `recover`.

### Machine lock: tie the vault's passphrase to this Mac (`ADR-165`)

- **Settings › Security › Machine lock**, or `credmgr keystore status | bind | unbind`. While it is on, the passphrase opens the vault only on this Mac: the passphrase wrap is sealed to a device key file kept in CredMgr's state folder on this Mac, outside the vault folder. A copy of the vault folder on another computer opens only with the recovery code.
- **Turning it on is a root rotation in two steps.** It needs the passphrase and the CURRENT recovery code; the new recovery code is shown first and the lock goes on only once you type it back. While the lock is on, backups are written to the state folder on this Mac, outside the vault folder, with the passphrase file unsealed inside the archive's own encryption and the restore ticket of the `ADR-148` amendment beside it, so a restore on another Mac opens with the passphrase; a recovery says what it did to the lock.
- **Honest about what it is.** The device key is a file, not a Secure Enclave key; `status` says so. Windows and Linux keystores stay later work (ADR-147). No AI assistant can read, set or remove the lock.
- **Three new broker operations:** `keystore.status`, `keystore.bind`, `keystore.unbind`; one new error code, `machine_lock_refused`; one new command-line command, `keystore`.
- **A detached machine-lock record is said, never repaired** (ADR-165 M5). If the vault folder's `vault.id` is edited or removed, or the folder is put back to a copy from before the lock, this Mac's record no longer matches it; the owner's `credmgr status`, `credmgr keystore status` and the Machine lock row in Settings now say so (`vault.status` `warnings`, `keystore.status` `recordDetached`), and one audit record is written. An AI assistant's session is never told. Nothing is changed on disk.
- **A passphrase change or a recovery now gives every project a new key** (ADR-165 N5). Before, a copy of the vault folder from before the change, opened with the old passphrase or the used recovery code, still opened entries written after it; now every live project gets a new key and everything it holds is re-sealed in the same crash-safe step, so it opens nothing written after. A locked project or a waiting write does not refuse it. The answer names the projects re-keyed (`nodesRekeyed`) and counts the files re-sealed (`filesResealed`); the change now takes time in proportion to the number of entries (about 8 s for 300 entries in a debug build).

### Node-scoped agent tokens (`ADR-164`)

- **A token for one AI assistant, on one project.** `credmgr agent token issue <node> --label … --cap …`, `ls`, `rotate <id>`, `revoke <id>`, or Settings › Agents › Agent tokens in the app. A token reaches exactly its project (no Global, no parents, no children, no grants), with its capabilities checked against the project's agent access on every request. A token lasts 24 hours by default and 7 days at most (never "forever"); tokens live in the broker's memory only, so a broker restart ends them all, and sealing a project ends its tokens.
- **The secret is shown once.** The command line prints it once; the app never puts it on the page: it goes to the concealed clipboard, cleared after 30 seconds and at lock. Issuing needs your login, a second factor and Touch ID; no agent can issue, list, rotate or revoke a token, its own included.
- **Four new broker operations:** `agent.token_issue`, `agent.token_status`, `agent.token_rotate`, `agent.token_revoke`. No new top-level command (`agent token …` extends `agent`), MCP tool or error code.

### The Mac App Store edition, built but not submitted (`ADR-162`)

- **A second, sandboxed flavour behind the `mas` build feature.** The vault, socket and state folder live in the app-group container; the broker runs as an `SMAppService` agent; the bundled CLI refuses what a sandbox cannot do and says what to use instead. `scripts/release-app.sh --mas` builds it beside the Developer ID edition; every Apple identifier is in `packaging/mas/identity.conf`. A default build cannot reach any of it.
- **Not yet:** nothing is signed for or submitted to the App Store; the operator decisions and the review risks are in `docs/27_APP_STORE.md`.

### rc.2 leftovers: security-touching broker work (lane L2)

- **Apply all the moves Tidy up proposes, in one step (`ADR-169`).** New broker operation `vault.doctor_apply` (102 → 103, counted after the tags and merge operations): the exact moves the scan showed (entry, from, to, generation) are checked first, in order, against the vault as it is (a stale scan, a name clash or a locked project moves nothing), then moved one by one through Move's crash-safe step with one authenticator code and one Touch ID check for the whole list; it stops at the first move that fails and says which moved. In the app: Tidy up › Apply all moves, after a confirm that lists every move; on the command line: `credmgr doctor --scan --apply` (prints the plan and asks; `--yes` does not ask). Owner only, not an MCP tool; desktop bridge 103 commands.
- **Entry-level grants work, for exactly one entry (`ADR-172`, PHASE8 K-10 (b)).** A grant to one entry (`grant.create` with `to: {kind: "entry", …}`) now lets the granted project see that entry's name, and read and/or reveal that entry (its value, its 2FA code), and nothing else of the node: no other name, no other value, no notes. Such a grant is one-way; `grant.create` refuses `notes`, `mutual` or an entry that is not there for it, and still needs your Touch ID. Before, an entry grant was accepted but did nothing.
- **Backups no longer carry the rollback counter (`ADR-148` amendment, PHASE8 K-23 (e)).** A backup holds a restore ticket instead, signed with the vault's key for the exact registry it archives. `credmgr restore` (and the app's Restore) turns it into a one-time marker beside the restored vault when there is no counter yet; the first unlock accepts it only for that vault and that registry, sets the counter and deletes the marker. A missing counter with no matching marker is still refused, as are a marker from another vault, an edited one, or an old one put back later. `credmgr restore --json` answers `counter: "acceptMarker"` for it; backups made before this change restore as before.

### Tags and merging duplicates (`ADR-167`, `ADR-168`)

- **Tags (`ADR-167`).** Put lower-cased labels on an entry (`credmgr tag <name> --add prod`, or the chips under its name in the app) and list one project by tag (`credmgr list --node <id> --tag prod`); a tag is read like a name, is never searchable across projects, and only you set it. New broker operation `entry.tag_set`.
- **Merging duplicates (`ADR-168`).** Inside one project, `credmgr merge suggest` names entries with identical values, a value in common, or names one letter apart (values compared inside the broker, never shown); `merge apply` keeps one and turns the others' names into its aliases (each merged entry can be undone for 7 days), `merge auto-all` is a dry run unless `--apply`, and a dismissed suggestion never comes back; in the app, Tidy up gains Merge and Dismiss. Eight new broker operations `merge.*`, none an MCP tool (93 → 102 with tags; commands +2, `tag` and `merge`; MCP tools 21 and error codes 27 unchanged; desktop bridge 93 → 102).

### Agent requests that wait reach you, and approving needs your fingerprint (`ADR-173`)

- A count beside the menu-bar icon, one macOS notification per waiting agent request (naming the project only, never a value, an entry name or an id) and a Dock bounce, so a request no longer waits for you to open the window. Approving an agent's request from a login now needs Touch ID once a presence key is enrolled (`vault.approval_decide`, broker-side; denying never does; the locked-vault passphrase form is unchanged). No new network surface; one macOS framework binding added (`objc2-user-notifications`).

### Edit an entry's details in your editor

- `credmgr edit <name> --node <id> [--dry-run]` opens the entry's metadata (aliases, expiry, sensitivity, type, tags when the broker offers them, field labels, types and masking) in `$VISUAL`, `$EDITOR` or `vi`, and applies only the keys you changed through the existing operations (`entry.alias`, `entry.set_expiry`, `entry.update`, `entry.tag_set`, `field.update`). It never fetches, shows or changes a value, and renaming is refused. A conflict keeps your edited file for a retry; the temp file is private (0600) and removed otherwise. No new broker operation.

### App controls for operations the broker already had (rc.2 §1)

- **Rotate, Remove and Undo-remove on an entry.** The entry detail has Rotate… (one field, a typed or generated value; the old one is kept and Undo puts it back) and Remove… (a confirm that says the entry is kept, sealed, for seven days); after a removal the node's list offers Undo, and Settings › Audit lists entries removed in the last seven days with Restore, or Restore as a copy when the name was taken since. No new broker operation.
- **Restore from a backup in the app (`ADR-166`).** Settings › Backup › Restore…, and Restore from a backup… on the screen shown when no broker answers. The app runs the bundled `credmgr restore --json` (now inside `CredMgr.app`), so the app and the terminal share one restore and one refusal: a restore is refused while a broker answers on the vault's socket, before the passphrase is read. `credmgr restore` gains `--json`. Desktop shell commands 17 → 18 (`backup_restore`, local); four bridge-local error codes; no new broker operation or broker error code.
- **Find by reference, node search and the audit report.** A number typed in the search box (`1042` or `#1042`) is looked up as an entry's reference (`entry.get_by_ref`) and opens that entry; the rail has a filter that narrows the nodes by name, in the page; a selected node has Find in this node (`entry.search`: names and other names, never values); Settings › Audit report (Pro) summarises the audit log for the last 24 hours to 366 days or two dates, optionally for one node (`audit.report`: actions, sessions by their public id, nodes, refusals with reasons, Touch ID uses, whether the hash chain verified). No new broker operation.
- **A guard against bridged operations the app never calls.** `tests/unit/ui-callers.test.ts` fails when a command in `src/lib/bridge.ts` has no caller in the app and no `@no-ui-caller <reason>`; the 19 commands without a screen carry their reason (command-line only by design, covered by another command, driven by the shell, or not built yet).

### The login agent no longer keeps uncapped logs (`ADR-159` amendment)

- The broker's start-up and shutdown lines name no folder, socket or user, and the login agent sends its output to `/dev/null` instead of `brokerd.log` and `brokerd.err.log` (which launchd never rotates). The next "Start at login" install removes those two old files. The diagnostic log (off unless `CREDMGR_DIAG_LOG=1`) is unchanged.

### Destroying sealed entries removes a node's archive folder last (`ADR-148`, P3)

- A destroy of sealed entries now deletes a sealed node's removed-entry and history archives before the archive folder that keeps its id spoken for, so a new node cannot take the id while old files are still being deleted. No behaviour change otherwise.

### Tidy up: the doctor's scan of your entries (`ADR-161`)

- **What it finds.** Entries that hold the same value, exactly or once spaces and a web address's case are ignored; names one letter or separator apart; entries in Global named for one project; weak passwords (short, few kinds of character, a common pattern; no wordlist, nothing sent anywhere); values stored as the wrong kind (a whole `otpauth://` link saved as a password, or a live key in a test project and the reverse); and entries that have expired, expire soon (30 days by default; a token's own expiry date counts) or were not rotated for a year.
- **Never a value.** Shared values are found inside the broker by comparing keyed fingerprints, under a key made for that one scan and thrown away when it ends. No value, fingerprint or part of a value reaches the app, the terminal or the audit log.
- **It changes nothing.** Each finding says what to do. Where moving an entry fixes it (an entry in Global named for a project, or one value two sub-projects of a project share), **Move to <project>** opens the entry's Move dialog with that project chosen; the move asks for Touch ID as always, and the scan runs again after it. Merging entries, grants and a one-step "apply all" are later phases.
- **What it reads.** Projects that are locked, or waiting for their own second-factor code, are listed as not fully scanned. Values are compared only where you could reveal them right now.
- **Who and where.** Only you, from your own login: no AI assistant can run it or see its results, and it is not an MCP tool. In the app: Settings › Maintenance › Tidy up…, or Operations (Cmd+Shift+O) › Tidy up. On the command line: `credmgr doctor --scan [--stale-days N] [--expiring-days N] [--json]`, where a move proposal prints the `credmgr move` line that applies it. The plain `credmgr doctor` is unchanged.
- **One new broker operation (92 → 93):** `vault.doctor_scan`. No new command-line command (46; `doctor` gained `--scan`), MCP tool (21) or error code (27). Desktop bridge 92 → 93 commands, shell 17.
- **Not yet:** the Tidy up screen is tested against the fixture broker and the shell's bridge tests, not yet pressed in a built app. Wallet grouping, the breach-check helper, `merge.*`, applying a whole plan and its undo plan are later phases.

### Read a 2FA QR code from an image (`ADR-160`)

- **Add entry reads QR codes.** Drop a PNG or JPEG of an authenticator QR code on the new "2FA QR" area in Add entry, or choose one, and its `otpauth://` code goes into a field, shown as a 2FA seed, exactly as if you had pasted it. Nothing is saved until you press Save.
- **Read on your computer, then forgotten.** The image is decoded inside the app by jsQR (Apache-2.0), with no network. It is never saved to disk, logged or shown; its pixels are wiped and the drawing surface cleared as soon as it has been read. A QR code that is not an authenticator code is refused without showing what it says.
- **Not yet:** Google Authenticator's export codes (several accounts in one QR) are not read. The drop area has not been pressed in a built app.

### A diagnostic log with no names or values (`ADR-159`)

- **A log you can attach to a bug report.** When you are chasing a problem, start the broker with `CREDMGR_DIAG_LOG=1` (on a Mac, `launchctl setenv CREDMGR_DIAG_LOG 1` before starting it or the app) and it writes `credmgrd.log`; the app writes `desktop.log` beside it. Each line has a time, an operation's name, `ok` or an error code, and how long it took, plus start, stop and crash lines with the version. Never an entry or project name, a value, a note, a passphrase, a session token, a file path or anything you typed.
- **Off by default.** Even without names, a line per request is a record of when you used your vault, kept outside the encrypted vault. So nothing is written until you turn it on.
- **Where it is.** `~/Library/Logs/credmgr` on macOS, `%LOCALAPPDATA%\credmgr\logs` on Windows, `~/.local/state/credmgr/logs` on Linux (`CREDMGR_LOG_DIR` overrides). `credmgr status` now ends with the log's path, and `credmgr status --log` prints just that line, even when the broker will not start. It never grows past 3 MiB (three files of 1 MiB), readable only by you. Nothing is sent anywhere.
- **No new broker operation, command, MCP tool or error code** (`status` gained `--log`).
- **Not yet:** the login agent's own `brokerd.log` and `brokerd.err.log` (ADR-156) are separate files, not size-capped, and can contain your vault's path (and so your user name); making them name-free is a follow-up.

### Move an entry to another project (`ADR-158`)

- **Move to project.** An entry filed under the wrong project can now be moved: in the app, open the entry and choose "Move to project…", pick the project and choose Move entry; on the command line, `credmgr move <name> --node <from> --to <to>`. The value is sealed again with the new project's key inside the broker and never reaches the app or the terminal.
- **Safe if anything stops part-way.** The move is one step: if the app, the broker or the Mac stops in the middle, the next unlock finishes it or undoes it. The entry is never readable in both projects and never lost.
- **What goes with it.** Its name, other names, expiry, fields and reference number. **What does not:** grants on that entry are revoked (re-grant it in the new project if you need to), and earlier values kept for Undo are dropped; the app and the command line say how many. A name or other name the new project already uses is refused; rename one first.
- **Who can do it.** Only you, from your own login: Touch ID every time, and a fresh second-factor code when one is set up. No AI assistant can move an entry, so none can carry one out of the project it was given. The entry's history shows the move in both projects.
- **One new broker operation (91 → 92):** `entry.move`. One new command-line command (45 → 46): `move`. No new MCP tools (21) or error codes (27). Desktop bridge 91 → 92 commands, shell 17.
- **Not yet:** the "Move to project…" control is tested against the fixture broker and the shell's bridge tests, not yet pressed in a built app. The doctor's Tidy up (above) proposes moves through it.

### The quick wins left for the app (`ADR-157`)

- **Expiry on an entry.** An entry with an expiry shows a chip with the date: grey, amber within 30 days, red once it has passed. "Set expiry…" (or "Change expiry…") opens a dialog: type a date or pick in 30 days, in 90 days or in a year, or remove it. A date is a calendar day in UTC, read the way `credmgr expire --at` reads it. Nothing is locked or deleted when the day passes.
- **History tab.** An entry's detail has Fields and History tabs. History lists the entry's newest 200 audit records, newest first: when, what happened, who (you or an assistant's session) and whether it was refused, with the entry's last change, rotation and expiry. Never a value.
- **The app carries its broker.** `CredMgr.app` now contains `credmgrd` (`Contents/MacOS/credmgrd`), built from the same commit and stamped and checked like the tarball's, so Start at login works without installing the command-line tarball. `scripts/release-app.sh` builds it, the release verifier refuses an app without it or with one from another commit, and `scripts/sign-notarise.sh` signs it.
- **Not yet:** notes as MCP tools (needs a decision, ADR-072). The new screens and the login agent are tested against the fixture broker and in the shell's tests, not yet pressed in a built app.

### rc.2 command-line additions

- **`credmgr totp`.** `credmgr totp <name> [--node] [--field | --field-id] [--json]` prints the current one-time code (never the seed); `totp.code` now also answers `validForSeconds` (1–30).
- **`credmgr generate --hex` and `--copy`.** `util.generate` takes `hex` (lower-case hex, same length bounds). `--copy` on `generate`, `get` and `totp` puts the value on the macOS clipboard instead of stdout and clears it after 30 seconds only if the clipboard still holds it.
- **`credmgr import --format json`.** A `.json` file (or `--format json`) is an array of `{"name","value"}` or `{"name","fields":[{"label","value","type"}]}` entries, sent as one `entry.create_batch` call with the same 500-entry ceiling and partial-failure report.

### Post-launch quick wins (`ADR-156`)

- **Change your passphrase.** Settings › Security › "Change passphrase", or `credmgr passphrase` (both passphrases on stdin). It asks for the current passphrase, a second factor if you set one up, and Touch ID if it is enrolled; every entry stays readable and a new recovery code is shown once. A crash part-way leaves either the old or the new passphrase in force, never neither.
- **Expiry dates.** `credmgr expire` sets or clears an entry's expiry; `credmgr expiring` lists what expires soon or already has. Expiry dates are shown to people, not to AI assistants.
- **Entry history.** `credmgr history` lists an entry's create, update, rotate and expiry changes in order, never a value. Old retained versions are now pruned: an entry keeps its 20 most recent versions and anything from the last seven days.
- **Search one project, look up by reference.** `credmgr search --node` finds names and aliases in one project; `credmgr ref <number>` finds the entry a short reference number belongs to, among the entries you could already list.
- **Anomaly notice.** When an assistant is refused five times in ten minutes across projects, the app shows a notice bar (Open audit, or ✕ to dismiss) and `credmgr status` says so; `credmgr status --ack` clears it.
- **Start at login (macOS).** Settings, and the screen shown when the broker is not running, offer to start the broker when you log in (a per-user login item, never root). Turning it off asks first.
- **V1 copy tool carries more.** `tools/v1-to-v2/migrate.js` now carries each entry's expiry, aliases and sensitivity into V2 (sensitivity through the new `credmgr set --sensitivity low|medium|high|critical|auto`); a V1 description has no V2 home and is reported by name. An unknown V1 sensitivity is refused, not guessed. The tool has no built-in names or default vault path any more: it takes `V1_DIR`, `--exclude`, `--exclude-file` and `--exclude-project`.
- **Touch ID row on a Mac without Touch ID** stays visible, greyed, with a line saying what protects your vault.
- **Confirm before showing secrets** now also asks before a content search and before a note is read.
- **Seven new broker operations (84 → 91):** `vault.set_passphrase`, `vault.anomalies_ack`, `entry.set_expiry`, `entry.expiring`, `entry.history`, `entry.search`, `entry.get_by_ref`. Five new command-line commands (40 → 45): `passphrase`, `expire`, `expiring`, `history`, `ref`. No new MCP tools (21) or error codes (27). Desktop bridge 91 commands, shell 17.
- **Hardening.** The audit log is checked before each new record is signed, so a cut-off log stays visible to `credmgr verify` (K-9). One request is capped at 128 MiB and its strings are wiped after use (K-10 (a), K-23 (b)). The app honours the presence-helper override only in debug builds (K-23 (a)). `credmgr restore` refuses while a broker is running (K-23 (d)). Unlocked project keys sit on memory the system is asked not to swap or dump (`mlock`).
- **Proved, not assumed.** A CI check builds the broker and fails if it carries network or TLS code or holds any internet socket while it runs (`scripts/airlock-check.sh`, job `v2-airlock`). The I-10 isolation test is written: a sealed project's names stay listable and its values open only to the app with Touch ID (28 of 28 isolation tests; known risk K-1 closed).
- **Not yet:** the expiry chip on an entry and the History tab in the app (the command line has both; built since, ADR-157); notes as MCP tools (needs a decision).

### The switchboard: every setting, for you and for AI assistants (`ADR-155`)

- **One settings registry.** Every setting (25: the app's preferences, "confirm before showing secrets", and each project's policy) is described once, with what it is for, the values it takes, where it is stored and which direction is weaker. The app, the command line and the MCP server read and change the same values, so they can never disagree. The app's preferences now live in the signed vault registry, not only in the window.
- **Ask your assistant.** Six new MCP tools (15 → 21): `credmgr_settings_list`, `credmgr_settings_get`, `credmgr_settings_set`, `credmgr_settings_revert`, `credmgr_settings_request` and `credmgr_kb`. Eight new broker operations (76 → 84): `settings.list`, `settings.get`, `settings.set`, `settings.revert`, `settings.request_get`, `settings.request_list`, `settings.request_decide`, `settings.kb`.
- **Safety tiers.** An assistant's appearance change or a change that makes the vault stricter applies at once. A change that makes it less protected (a longer or no auto-lock, a looser reveal rule, a lower security level, more agent access, screen-capture protection off) waits as a request until you approve it in CredMgr, after confirming it is you (Touch ID or passphrase). Assistants can never approve, list or see others' requests; they reach only their own project's settings. Nothing is changed while the vault is locked.
- **Recorded and revertible.** Every change is kept with the value it replaced (`settings.get` shows them) and can be put back with `credmgr settings revert` or `credmgr_settings_revert`.
- **Command line.** `credmgr settings list|get|set|toggle|revert|requests|request|approve|deny` and `credmgr kb`.
- **Visual check fixes (2026-11-09).** In Settings › Agents an agent's reason is shown whole (it was cut at 300 characters), and the "agent requests are waiting" notice no longer covers the list in a narrow window: opening the list clears it.
- **Knowledge base for language models.** `docs/LLM_KB.md`: how to connect, where data lives, retention and backup, every feature and setting and how to change it, and the rules, generated from the registry and checked against it in the tests.


- The app locked the vault whenever the page reported itself hidden. macOS also reports that when the window is only covered, or sits on a display that is asleep or switched off, so a window on a second screen locked itself. Now revealed values are still wiped at once, but the vault locks only when the shell confirms the window was minimised or hidden (new shell command `window_state`, 13 → 14 shell commands). The idle auto-lock, sleep, screen lock and closing the window still lock as before.
- The screen-capture protection setting (Settings › Security) applies to the window on every display.

### The 2.x plan and the licence core (`ADR-153`, `ADR-154`)

- **Plan:** the order of work after 2.0.0 — agents that use a credential without receiving it, the doctor, licensing and the store editions, encrypted backup and sync, remote agents, more platforms (`ADR-153`). The 2026-10-30 sync and agent-use design is now in the tree as `docs/23`, marked historical.
- **Known risk recorded:** an agent that can reveal a value receives it into its model's context (F01, `PHASE8_AUDIT_REPORT.md` K-25, `SECURITY.md`).
- **Licence core (not wired, nothing gated):** `credmgr_core::licence` verifies one-time, offline-signed licences (ECDSA P-256) bound to one device or to the vault's licence identity, with a Free / Solo / Plus / Team entitlement table in which Free is the whole vault and no security control is ever sold (`ADR-154`). No operation, error code or MCP tool was added.

### The strictest security level is called "Strict" (`ADR-152`)

- The third per-node security level reads **Strict** in the window, in Help, in the agent prompt and `CREDMGR.md`, and in the docs. "Sealed" now means one thing: sealing a node into Orphaned.
- Nothing stored or sent changes: the value is still `sealed` in the registry, the broker, the bridge, MCP and `graph.snapshot`. `credmgr node policy --security-level strict` is accepted as an alias for `sealed` (either spelling works); `credmgr whoami` and the policy report print `strict`.
- Broker refusal text on a Strict node (rule `L1`) says "Strict (stored as sealed)". No operation, error code or MCP tool was added.

### Design drop of 2026-11-08 merged (`ADR-151`)

- **Settings › Security is grouped** under three labels: *unlock and confirmation*, *on this screen*, *who can read*. Same rows
  and controls, new order.
- **"hide seed".** While a TOTP seed is showing, its button reads *hide seed* and hides the seed only; a code shown beside it
  stays. The reveal's *hide* still hides both.
- The Operations panel's *Rotate root key* line says it asks for Touch ID.
- Not taken from the drop: its sample Help topics, a *Restore from backup* row (restore is the offline `credmgr restore`), and
  its mock data. Answers to the design side: `BACKEND_ANSWERS_2026-11-08.md`.

### Confirm before showing secrets (`ADR-150`)

- **A vault setting, off by default:** Settings → Security → *Confirm before showing secrets*. When it is on, revealing a value,
  copying one or showing a one-time code asks you to confirm it is you — Touch ID, or the vault passphrase — and then does not ask
  again for the trust window you choose (1, 5, 15 or 60 minutes; 5 by default). In Pro mode: *When to ask* (once per trust window, or
  every time) and *Which secrets* (all, or only high and critical). Locking ends the trust window. Turning it off or making it ask less
  needs a fresh confirmation; turning it on does not. Agents are not affected (their reads answer to the node's security level).
- **New broker operation `session.confirm`** (owner's login only; a wrong passphrase counts in the unlock backoff) and **new error code
  `confirmation_required`**, returned by `entry.reveal` (and the app's copy) and `totp.code`, by a change that weakens the setting,
  and, under "only high and critical", by an owner edit that lowers an entry's sensitivity out of that band. `totp.seed`,
  `orphan.reveal` and `node.export` are not asked again (each already needs a Touch ID proof); `search.content` and `notes.read`
  are not gated. Approving a waiting request (`vault.approval_decide`, from a login) asks too, and the value an approval
  released is gated when a login collects it; denying never asks, and the locked-vault form is authorised by the unlock factors.
- **Fixes from an independent adversarial review of ADR-150** (amendment in `docs/14_DECISIONS.md`, each with a refusal test in
  `crates/brokerd/tests/reveal_confirm.rs`): **P0** — locking a project, asking for a value and approving your own request handed the
  value over unconfirmed; the approval and the collection are now both gated (in "every time" mode that costs two confirmations).
  **P1** — a successful `session.confirm` reset the per-uid back-off, so a login could guess gate codes without limit; a confirm now
  records failures only. Also: a Touch ID confirmation proof that does not verify counts in the back-off; an entry with no manifest
  row is gated as critical; a confirmation is spent only after every other check passes (a bad field id, or a weakening refused for
  presence, keeps it); a stored policy with unknown keys still loads (a request naming one is refused); the CLI holds the confirm
  passphrase in a zeroised buffer; the Settings caption says it covers this app and your logged-in CLI, not agents (a token-less
  `credmgr` run from a registered project folder is an agent).
  The setting is kept in the signed registry on the `global` node's policy (`revealConfirm`, set with `node.policy`); an older registry
  reads as off. `graph.snapshot` tells the owner's login the setting. No new MCP tool.
- **CLI:** `credmgr get` (and any command that meets the refusal) asks at a terminal (Touch ID first, else the passphrase on
  stderr) and sends the request once more; from a pipe it says to run `credmgr confirm [--touch-id]` (passphrase from stdin)
  first. The CLI has no flag to turn the setting on; the app does.
- **About** shows the build's git commit next to the version.

### Agents: security levels, client wiring, the vault prompt

- **Per-node security levels** (`ADR-140`): Open, Guarded (the default) and Strict (stored as `sealed`; named "Sealed" until
  ADR-152). On a Guarded node an agent's read of a `high` or `critical` value waits for the owner's one-tap approval; Strict holds every read, holds an agent's new entries in the tray and
  refuses its changes. The owner is never held. Lowering a level needs presence. `credmgr node policy --security-level`, a control in
  the node inspector, `level` in `whoami`, `securityLevel` in `graph.snapshot`. **Existing nodes read as Guarded.**
- **Coding-assistant wiring** (`ADR-141`…`ADR-143`): `credmgr mcp --print-config [<client>]`; `credmgr agent detect|connect|disconnect|init`
  (shows a diff, backs the file up, writes only the `credmgr` entry on `--yes`; never Claude Code's `~/.claude.json`); Settings →
  Agents in the app; `credmgr prompt`; `CREDMGR.md`; `v2/docs/AGENT_CONTRACT.md`.
- **Decided, not built:** machine lock (`ADR-144`); **dropped:** the duress code (`ADR-145`) and the `llm.*` broker operations (`ADR-146`).
  This group adds no broker operation, error code or MCP tool of its own; five new shell commands and three bridge-local error codes.

### Twelve broker operations (63 → 75)

- `entry.alias`, `entry.similar` (near-duplicate names, `credmgr similar`, ADR-121), `entry.import_env` (`.env` importer, ADR-122), `node.rekey` (ADR-130), `orphan.destroy` (ADR-131), `search.content` (ADR-132), `node.export` (`credmgr export --age`, ADR-133), `audit.report` (ADR-134) and a node's own second factor, `node.gate_enroll_begin`, `node.gate_enroll_confirm`, `node.gate_verify` and `node.gate_remove` (ADR-135, `credmgr gate enroll|verify|remove --node <id>`). A node without its own gate shares the vault-wide window. Counted with `corpus_check.broker_ops()`.

### 2.0.0-rc.1 backend batch (issues #35 to #40)

- **A private-names node no longer tells a guesser a name exists** (ADR-110, #35): `entry.create` and `entry.create_batch` from a
  caller that may not see names create the entry under a free name (`name (2)`) instead of answering `entry_exists`, with the same
  reply shape either way. The owner and nodes without `privateNames` are unchanged.
- **`credmgr backup` is a complete archive and `credmgr restore` rebuilds the vault from it** (ADR-112, #36): notes, sealed-node
  and removed-entry archives, rotation history, the tray, the audit log and the generation counter are now in the archive, with a
  manifest; `credmgr restore <archive> [--to <empty dir>] [--state-dir <dir>]` validates the whole archive, writes all or nothing,
  never merges into or overwrites a vault, and never lowers an existing generation counter. A backup is refused while a root-key
  rotation is half finished. A version-1 archive still restores, with a note.
- **`graph.snapshot` says `gate.twofa: "none"` on a vault with no second factor** (ADR-115, #37); `enrolled` now means an
  enrolment begun and not confirmed.
- **`scripts/release.sh --verify` reads the build stamp, the minimum macOS version and the packaged documents from the bytes**
  (ADR-114, #38), without `--run-binaries`: the commit and dirty flag from a stamp built into each binary (`build.rs`),
  `LC_BUILD_VERSION` against the 13.1 limit, and each packaged document against the same file at the stamped commit. The
  self-test grew five cases.
- **An authenticator code is no longer a command-line argument** (ADR-113, #39): `credmgr gate verify` reads it from a prompt or
  stdin; `credmgr approve` reads the passphrase from the first stdin line and the code from the second, or asks at a terminal. The
  argument form is `--code-on-argv`, documented as visible to `ps`. **Breaking for scripts:** `gate verify <code>` and
  `approve --code` are refused.
- **A field that could be a 2FA seed but is not typed as one is named** (ADR-111, #40): replies gain `possibleSeedFields` and the
  `possible_totp_seed` warning, `entry.get` marks `possibleSeed`, and the command line warns, names `credmgr field set --type
  totp-seed` and offers to type it at a terminal. The window now warns on the flagged field and offers "This is a 2FA
  seed" (one click sends `field.update {type: totp-seed}`) (#40).

### Pre-stable security fixes (ADR-148 and its addendum)

- **Touch ID unlock is refused to a caller the broker recognises as an agent** (an agent token, or no token from inside a
  registered project folder), before any prompt. For anyone else the dialog names the requesting process, its parents and
  its folder (a hint, not proof), and a dismissed or timed-out prompt counts toward the unlock back-off.
- **The Touch ID unlock wrap is authenticated.** `keys/root.wrap.se` carries an HMAC tag under the root key; a root-key
  rotation re-seals only to a wrap whose tag verifies, and refuses an untagged one ("turn Touch ID unlock off and on
  again").
- **The signed registry holds `presenceKeys` and `deviceWraps`**, so deleting or putting back `keys/presence.enroll` or
  `keys/root.wrap.se` enrols, unenrols or re-enables nothing; enrolling a presence key needs proof of possession.
- **Agents cannot lower what they would need approval to read:** on a Guarded or Strict node an agent edit or undo that
  lowers an entry's sensitivity is refused (`node_access_denied`, rule `L1`). Accepting or discarding a held entry is the
  owner's alone. A node with its own second factor asks for that code before every reveal, whatever `requireTwoFactor`
  says. An agent's `search.content` skips every entry it could not reveal without approval.
- **Durability:** `node.gate_verify` is persisted (a spent code stays spent across a restart), and a rekey stage is
  removed crash-safely and never overwrites a later edit.
- **Hardening:** a release build ignores `CREDMGR_PRESENCE_HELPER` and accepts only the production helper; a `.env` line
  that is only base64 padding is refused by line number; `credmgr agent init` refuses a symlinked `CREDMGR.md`; restore
  refuses case-only name clashes and `keys/root.wrap.se`. No new broker operation, error code or MCP tool.

### Fixes from the rc.1 checks

- **Accessibility, from the VoiceOver pass (#22, 2026-11-08):** the header search field is named "search entries" (it had
  no accessible name), and revealing a value now announces "hide, re-masks in 20 seconds" once instead of an unannounced
  per-second countdown. Results in `docs/ACCESSIBILITY.md`.
- **QT-1:** the four quarantined WebKit specs wait for `data-focus-settled` and run again.
- **Text-input border is `--mute`, not `--faint`** (ADR-092 item 6, accepted in ADR-147).
- **An operation on a node that does not exist answers `not_found` "no node <id>"** (it said "locked" or "no public key
  registered"); **`credmgr backup` refuses a multi-line passphrase on stdin.**
- **"show seed" displays the seed** (`d9e6c7c`): the `26da2d3` build said "The seed is not shown in this build"; the app
  now holds the presence-gated seed in its private store, shows it with the re-mask countdown, never copies it and clears it
  on lock, node change or hide.
- **Built-app re-walk** (`docs/RELEASE_VERIFICATION.md` §15, 2026-11-07 and 2026-11-08, `26da2d3` build): a spot re-walk of
  every screen by hand; the idle lock and a real screen lock locked the vault; Touch ID setup (with proof of possession),
  fingerprint unlock and `credmgr unlock --touch-id` passed with the operator's finger, and the command was refused from a
  project folder. One defect (the seed display) was found and fixed in `d9e6c7c`.
- **A Touch ID prompt no longer makes the app drop its own answer** (ADR-149, `5e9bb29`): the system Touch ID sheet blurs
  the window, and the page wiped revealed values on blur, so a seed (or a sealed entry) asked for with a fingerprint was
  discarded on arrival. While a presence-gated request the page started is in flight (plus 1.5 s), a blur does not wipe;
  minimising, hiding and locking still wipe at once. Checked by hand on 2026-11-08: after a fingerprint, "show seed"
  displayed the seed and re-masked it on time.
  Later the same day the ADR-150 setting was checked by hand and the VoiceOver pass (#22) ran (above); the per-control
  press of every row and the built-app look of the design drop (ADR-151, `RELEASE_VERIFICATION.md` §16) remain.

### Touch ID on the Mac — presence proofs and Touch ID unlock (ADR-098, 2026-11-06)

- **A Secure Enclave key now proves that a person is present, and the gated operations run.** `audit.get`, `totp.seed`,
  `node.reparent`, `grant.create`, `node.policy` when it widens reach, `maintenance.rotate_root`, `maintenance.doctor` with
  `rebuildRegistry` and the sealed read no longer answer `presence_required` on a Mac with an enrolled key. The broker hands out
  a single-use 60-second challenge bound to the operation, its exact parameters and the login session; the Enclave signs it
  after Touch ID (or the device password where no fingerprint is enrolled); the broker verifies it against an enrolled public
  key and burns the nonce either way. (The broker releases a `totp.seed` to the owner with a proof; since `d9e6c7c` the desktop app's "show seed" displays it, re-masks it after the reveal window, never copies it and clears it on lock; the CLI has no command.) **Without an enrolled key the old `presence_required` refusals stand**, and agents and
  fixture tokens can never hold a proof.
- **Sealed ("Orphaned") entries can be opened, in the desktop app only.** `orphan.list` names them; `orphan.reveal` needs the
  owner's login, a fresh second factor **and** a Touch ID proof every time, and drops the second-factor window afterwards.
  There is no CLI command and no MCP tool for it.
- **Unlock the vault with Touch ID.** `credmgr touch-id enable` (and the app's Settings > Security > Touch ID) seals the root
  key to a Secure Enclave key into `keys/root.wrap.se`; `credmgr unlock --touch-id` and the Lock screen's fingerprint icon (beside the passphrase field, dimmed with a set-up hint until Touch ID is on; commit 817c106, PR #53) open it. Touch ID setup and fingerprint unlock were checked by hand in the built unsigned app on 2026-11-07 (`docs/RELEASE_VERIFICATION.md` section 14). The passphrase and recovery wraps stay, it works on this Mac only, and it is an extra door, not a replacement:
  a copy of the vault folder on another computer is still attackable offline by passphrase. The Enclave wrap is never in a backup;
  the enrolment file (public keys only) is.
- **Eight new broker ops** (55 → 63; 75 with the twelve in the batch above, 76 with `session.confirm`): `presence.status`, `presence.challenge`, `presence.enrol`, `presence.unenrol`,
  `device.enrol`, `device.remove`, `orphan.list`, `orphan.reveal`; one new error, `presence_failed` (reasons `not_enrolled`,
  `expired`, `invalid`, `cancelled`, `locked_out`, `unavailable`). New CLI: `presence status|enrol|unenrol`, `touch-id
  enable|disable`, `unlock --touch-id`, `node reparent`. The CLI and the desktop shell answer a `presence_required` themselves.
- **Touch ID does not need signing.** The Swift helper `credmgr-presence` uses a non-permanent Enclave key and works in an
  ad-hoc-signed binary. The build and the tarball are still unsigned and not notarised until the operator supplies an Apple
  Developer ID (`scripts/sign-notarise.sh`, #28). Windows Hello, TPM and Linux keystores are not built (#29).
- **Documentation honesty pass:** the README, SECURITY, RELEASE and corpus documents that said "no Touch ID" or "nothing is
  held in the Secure Enclave" now say what is built (macOS) and what is not (other platforms, signing).

## [2.0.0-alpha.1] — 2026-08-05 through 2026-08-10 · Backend, Phases 0–5 and 7

Six Rust crates (`credmgr-core`, `credmgr-keystore`, `credmgr-store`, `credmgr-brokerd`,
`credmgr-cli`, `credmgr-mcp`), built and gated phase by phase per `docs/12_BUILD_PLAN.md`:

- **Phase 0** — toolchain, workspace skeleton, CI, secret-scan hook.
- **Phase 1** — core primitives: the sealed-box envelope (X25519 → HKDF-SHA-512 →
  ChaCha20-Poly1305), node key generation, the access-graph `resolve()` function and its 8×8
  capability matrix.
- **Phase 2** — storage: manifests, the node registry, HMAC-signed cross-binding, generation
  tracking (rollback detection).
- **Phase 3** — the broker (`credmgrd`): the op-dispatch model, `entry.create/update`, the
  pending-write tray for locked-vault writes, the node isolation suite, auto-lock on
  idle/sleep/screen-lock, `graph.snapshot` (ADR-047), `audit.tail`/`audit.get` (ADR-049),
  `grant.list/create/revoke` (ADR-050).
- **Phase 4** — the CLI, `entry.rotate`/`entry.remove`/`entry.restore` (ADR-048), MCP tool
  registrations.
- **Phase 5** — gate 2FA (TOTP enrolment/verification), the `PlatformKeystore` trait.
- **Phase 7** — hardening and closeout: `node.create` (ADR-051), the success-criteria test
  suite run against a real compiled broker over a real socket (not mocks), the
  `guard-no-personal-data.mjs` script, semgrep in CI, doc-corpus stamp reconciliation
  (ADR-052). Exit gate green 2026-08-10.

Phase 6 (the UI) was pulled out of this build chain the same week — it runs externally via
Claude Design, not as versioned backend code; see `docs/00_README_START_HERE.md`.

## [2.0.0-alpha.2] — 2026-08-16 · Phase 8 — final adversarial audit

Opus, max effort, full-corpus re-verification — not a continuation of the sessions before it,
a deliberate second look. Found and fixed one real security bug: `node.restore` authorised
against the caller's token only, not the target node (`node.seal` correctly checks both) — a
cross-node integrity hole letting one project's Admin token restore another project's sealed
node. Fixed with a new `resolve_capability` check (ADR-053), proven with a failing test first.
Also corrected six stale claims across the doc corpus, including the entry-point doc's own
"DO NOT PUBLISH — NO GitHub remote" line, 45 commits and one real push after it stopped being
true. Status: **Approved With Known Risks** — full report in `docs/PHASE8_AUDIT_REPORT.md`.
333 tests passing (332 inherited + 1 new).

## [2.0.0-alpha.3] — 2026-08-17 · Backend-finish — `maintenance.*` and `entry.undo`

- **`maintenance.verify`** (ADR-054) — read-only integrity report: manifest HMAC + registry
  cross-binding checks (already enforced on write, now also checked proactively), plus a new
  dangling-envelope check (files with no manifest entry, or manifest entries with no file).
- **`maintenance.doctor`** (ADR-054) — resyncs a stale-but-self-valid cross-binding; explicitly
  refuses to "fix" a manifest that fails its own HMAC (that would launder a tamper, not repair
  one — the only path back from real tampering is `--rebuild-registry` from a backup, or a
  human). `--rebuild-registry` is `PresenceRequired`, matching `grant.create`/`node.reparent`.
- **`maintenance.backup`** (ADR-054) — real backup creation, wired to `store::backup`
  primitives that existed since ADR-039 but were never called by any op until now.
- **`entry.undo`** (ADR-055) — forward-only for both `remove` and `rotate`: a new mutation
  that puts content back and appends its own audit record, never a rewrite of the
  hash-chained audit log itself. Addressed by `{node, id}`, matching `audit.get`'s own
  authorize-before-confirm-existence shape.

~390 tests passing (333 inherited + ~57 new). The session/login mechanism (ADR-047) was the
one named backend gap still open at this point — closed the same day, see
`[2.0.0-alpha.4]` below.

## [2.0.0-alpha.4] — 2026-08-17 · Backend-finish — the session/login mechanism (ADR-056)

- **A real `vault.unlock`/`vault.gate_verify` success mints a real, non-fixture token** — the
  gap ADR-047 named and nothing but a test fixture could previously close. `Origin::HumanUi`,
  scoped to `global`, every capability, revoked on the next `vault.lock` — see ADR-056 for the
  full design and the deliberate limits it names.
- **`audit.tail`'s per-origin redaction is now reachable through a real transport** — closing
  `PHASE8_AUDIT_REPORT.md` C-2's own "re-check the moment ADR-047's session/login lands" note.
- **ADR-051's R3-universal-Admin question, answered**: `resolve()`'s R3 stays unqualified by
  capability, deliberately — after this change, `Capability::Admin` is reachable in real
  operation only via a token this mechanism mints, always scoped to `global`, so R3's
  admin-unqualified clause remains structurally inert by construction, not by absence of a
  mechanism.
- **CLI**: `credmgr unlock` now prints `export CREDMGR_TOKEN=<id>` on success
  (`eval "$(credmgr unlock <<< "$pw")"` captures it); a new `credmgr gate verify <code>`
  subcommand completes the two-factor path (previously unreachable from the compiled binary at
  all) and mints the token the same way.
- **A named, deliberate limitation, not silently left implicit**: a `global`-scoped session
  token cannot administer, list, or audit any node other than `global` itself — every
  per-node-Admin-gated op (seal/restore/reparent/grant/node.create's parent check) still needs
  its own, still-undesigned per-node elevation path. Handed forward exactly as ADR-047 already
  handed the same "whole vault graph" gap forward once.

Backend work is now complete — no named backend gap remains. Waiting on Phase 6 (the UI,
external via Claude Design) before a final, complete-backend Phase 8 pass.

---

## [2.0.0-alpha.5] — 2026-08-17 · Tooling + design-package — the documentation pipeline

No product-code change. This release is infrastructure for the documentation and design track,
plus the design-handoff package's own refresh.

### Added
- **`tools/visual-engine`** — Apache ECharts 6.1.0, server-side, deterministic. Renders
  quantitative data charts (compare/trend/distribute/relate/compose/flow/matrix/hierarchy) to
  SVG/PNG/self-contained-HTML from a validated job file. Same job + same pins ⇒ byte-identical
  output; zero LLM tokens to re-render. 30/30 unit tests, 22/22 acceptance simulations.
- **`tools/docgen`** — Python. Markdown → self-contained offline HTML + a machine-readable JSON
  sibling, behind a 9-gate sanitizer (tier/secret/PII/implementation-internal/manifest-drift/
  WCAG-AA-contrast/variant-overlap). Renders *structural* diagrams (architecture, sequence,
  flowchart, sankey, timeline, isometric) — deliberately not charts, which are the other
  engine's job.
- **`tools/ENGINE_ROUTING_POLICY.md`** — which of the four possible engines draws which picture
  (`docgen` structural · `visual-engine` quantitative · vendored `force-graph` for the product's
  own live in-app graph, unchanged by this · ephemeral chat visuals, never saved as docs).
- **`tools/PROVENANCE.md`** — full derivation record: what was copied, what was rebranded, what
  was deliberately excluded, and a same-day correction when the first sweep proved incomplete.
- **`docs/blueprints/session-login-mechanism.{md,html,json}`** — the first document built through
  the full pipeline, about ADR-056, embedding a real rendered figure. Proof the port works
  end to end, not just that files were copied.

### Fixed
- **A leftover upstream brand font** (`Space Grotesk`) hardcoded in `visual-engine`'s
  standalone-HTML export wrapper, missed by the port's original sweep because that sweep
  checked source only and no standalone HTML had yet been rendered. Now `Inter`, matching the
  rest of the theme. `tools/PROVENANCE.md` records the correction rather than quietly patching
  over its own earlier "removed outright" claim.

### Changed — design handoff (a separate local design repository, since deleted)
- **`03_ENDPOINTS_CURRENT.md` re-verified against source and re-stamped**: 31 → **38** broker
  ops, 10 → **11** MCP tools, 14 → **24** CLI subcommands, plus ADR-056's new session-token
  response shape. Also fixed a leftover upstream-branded node in its `graph.snapshot` example.
- **`VAULT_GRAPH_SPEC.md`** gained node-radius-by-entry-count sizing (§2, with an explicit
  non-leak justification and a linked blueprint figure), a tree-view visual language that
  distinguishes sections by weight/tone/shape rather than hue (§3a — reconciling the request
  for "colour to distinguish sections" with KEEP's own achromatic law), and liveness +
  gamification sections (§8/§9) that name what already qualifies and exclude decorative motion.
- **`04_CLAUDE_DESIGN_PROMPT_STRICT.md`** gained §10: graph/tree pointer, 2FA/settings/logging
  coverage confirmation, an About-screen version number, fixed discrete responsive breakpoints
  (not fluid reflow), and the personal-vs-organization two-bundle split.

---


## [2.0.0-alpha.6] — 2026-09-24 · The first packaged release — the daemon opens its own vault

The first version stamped into the binaries and packaged (`scripts/release.sh`, `RELEASE.md`).
**Unsigned and Software-tier — read `RELEASE.md` → Known limitations (K-5 … K-8) first.**

### Security and correctness — found by running the real binaries, not the tests
- **The shipped daemon could not open a vault.** `credmgr init` created one; `credmgr unlock`
  with the same passphrase answered `wrong_passphrase` — the broker unwrapped with the empty
  placeholder keystore it started with. Nothing loaded a vault after a restart, and every change
  lived only in memory: a restart kept the ciphertext and lost every name, node, grant and the
  2FA gate. All 406 tests passed throughout, because each builds its own correctly-keyed state.
  Fixed (ADR-063): `vault.unlock {passphrase}` builds the Software keystore from the passphrase,
  proves it, loads and verifies the vault from disk (HMAC, rollback counter, cross-bindings), and
  every successful change is written through in the crash-safe order.
- **The 2FA gate is persisted** (ADR-064) — its seed sealed under a root-derived key, recovery
  codes as hashes, the last accepted step so a code cannot be replayed across a restart. A
  re-enrolment that is started and abandoned no longer removes the gate.
- **The desktop bridge's own test suite had been red since 2026-08-31** (four ADR-061 error codes
  it did not know) and ran in no CI job; it now runs in `security.yml`.
- **The desktop window had no Content Security Policy** (`"csp": null`); it now has an absolute
  one, held by a test that fails closed on `null`.
- **Locking one node would have logged the user out of the vault** once `vault.node_lock` was
  reachable — the bridge read the node's `locked: true` as the vault's. Fixed before shipping.
- **Two MCP tools could never succeed.** `credmgr_search` advertised `query` while the broker reads
  `term`, and `credmgr_list` marked `node` optional while `entry.list` refuses without it — every
  agent search, and every list that took the advertised default, was `malformed_request`. Fixed,
  and every tool schema is now held against the arm it calls by
  `crates/mcp/tests/schemas_match_the_broker.rs`.
- **Every stored value's plaintext digest sat beside its ciphertext.** The manifest's `sha256`
  hashed the plaintext, so a guessable value (a PIN, a short token) could be confirmed offline from
  the vault directory alone. It is now the digest of the sealed envelope (ADR-067); a test asserts
  no file under the vault carries a plaintext digest.
- **A login that had expired was silently demoted instead of refused.** The broker resolved a token
  it no longer held from the caller's working directory, so an idled-out login kept "working" with
  fewer rights. It now answers `session_expired` (ADR-068), and the desktop bridge and the CLI treat
  that as "unlock again". `vault.status`, `unlock`, the gate ops, `init` and `lock` still accept a
  dead token.
- **Writes made while the vault was locked survive a restart** (ADR-069). The review tray used to
  keep its envelopes on disk and forget what they were; each now carries a small metadata file and
  the tray is rebuilt at the first unlock. Tray files are treated as untrusted — a malformed or
  planted one is skipped and can never stop an unlock.
- **`maintenance.verify` checks every envelope against its manifest digest**, with no key — a
  swapped, corrupted or half-updated envelope is reported as an error (ADR-067).
- **`deny.toml` bans every HTTP client and server crate** from the workspace, so "no network code in
  the broker" is enforced by `cargo deny`, not by review.

### Added
- **Vault bootstrap — `credmgr init`** (ADR-061, 2026-08-31, not previously recorded here).
- **The last door** (ADR-064): `vault.gate_recover` / `credmgr gate recover` — passphrase plus the
  root recovery code reset a lost gate. Closes Phase 5 exit-gate line 6.
- **`credmgr gate enroll`** — the CLI enrolment path `07_TWO_FACTOR.md §4` named.
- **A login reaches its owner's whole vault** (ADR-065) — every node but Orphaned; the gap ADR-047
  and ADR-056 named.
- **Directories can be bound to a node** (ADR-066): `node.create … workdirs`, `node.set_workdirs`,
  `credmgr node create --workdir`, `credmgr node workdir`.
- **The desktop bridge reaches all 42 broker ops** (ADR-062), with a typed TypeScript client
  (`apps/desktop/src/lib/bridge.ts`) held to the Rust table by drift guards.
- **`credmgr --version` / `credmgrd --version`**, stamped with the commit and target.
- **`credmgr pending`** — list, accept or discard writes made while the vault was locked. The CLI
  told users such a write was "pending review at next unlock" and had no command to review it.

### Counts
42 broker ops (40 + `vault.gate_recover` + `node.set_workdirs`) · 11 MCP tools, unchanged ·
24 broker error codes (19 + ADR-061's four + `session_expired`) · ADR-062…ADR-069.

---

## [2.0.0-beta.1] — 2026-09-24 through 2026-10-31 · since 2.0.0-alpha.6 · public repository 2026-11-01; tagged `v2.0.0-beta.1`

The first beta. **Unsigned and Software-tier — read `RELEASE.md` → "What this beta does not do" and Known limitations first.**
Worked from the Claude Design project's `BACKEND_HANDOFF_NOTES.md` (reported back in `BACKEND_REPORT.md`), from the
finish loops of 2026-10-02 and 2026-10-03, the finish plan C0–C4 (2026-10-17 and 2026-10-18), and the backend waves and
production-plan batches 1–4 of 2026-10-24 to 2026-10-31 (`docs/PRODUCTION_PLAN.md`). Every version stamp says
`2.0.0-beta.1`.

Counts at the head of this section, measured from code on 2026-10-31 at `b94443c`: **55 broker ops**
(`corpus_check.broker_ops()`) · **15** MCP tools · **25** broker error codes · **27** top-level CLI subcommands ·
ADR-070…ADR-097 (ADR-095 is a design record for the post-release licence; ADR-096 relicenses to source-available; ADR-097 records the V1 import and the planned hygiene scan; the next number is ADR-098). Tests, from the recorded runs and **not re-run for this entry**: the last
full workspace listing, on 2026-10-26, was **900 passing in 59 test binaries**, and ADR-093 added five since (905
`#[test]` functions in the crates); the desktop shell's bridge suite ran 200 tests; the front end ran 700 unit tests, the
Chromium and WebKit Playwright suites, 80 real-daemon journeys and the 87-state design audit, all green on 2026-10-30
(`docs/PRODUCTION_PLAN.md`, `BACKEND_REPORT.md`; the Playwright suites ran 658 passed and 2 skipped on 2026-10-26, the
skips being WebKit specs quarantined as QT-1 — there are four now). The alpha.6-era figures were 448 tests in 37
binaries and 65 shell tests. **None of it had run on GitHub when this was written** (correction: GitHub CI first ran on 2026-10-31 and 2026-11-01, pull request #41; see Known issues).

> **Upgrading from an alpha, and not going back.** A vault opens unchanged, with no migration step, and every
> existing entry is read in place as a single field. **A vault that 2.0.0-beta.1 has written to cannot be opened by
> an alpha build:** an alpha refuses a version-2 entry envelope (`UnsupportedVersion(2)`), reads a manifest carrying
> `hasTotp: true` as tampered, and drops the seal records of any sealed node. Back up the vault directory and
> `~/Library/Application Support/credmgr-state` first (`RELEASE.md`).

### Highlights — what this beta adds over 2.0.0-alpha.6

- **A desktop app that is the real thing.** Every screen reads from the `credmgrd` broker and every change goes to it; there is no demo data in a release build. First run, unlock, lock, two-factor enrolment and recovery, nodes (projects), entries, notes, search, undo, backup, verify and doctor all run against the real daemon.
- **Entries with any number of labelled fields** (ADR-078), masked values, generate-a-value with undo, bulk paste, and a copy that goes to a concealed, self-clearing clipboard.
- **Project isolation you can seal.** Seal a node and restore it within seven days; the seal survives a restart and a crash (ADR-079, ADR-089); private node names; a crash-safe root-key rotation.
- **Agents that ask, and a person who decides.** An agent's reveal waits for your decision, including while the vault is locked, and is released once, for the fields it asked for (ADR-088, ADR-090, ADR-094); a TOTP seed is never returned by a reveal, only the code it makes (ADR-094).
- **Two-factor that guards the door** with recovery codes and a root recovery code.
- **Security fixes found by the final audit**, all re-verified: no session token in the audit log (ADR-077), no seed readback, approvals taken only by the request they were given for (ADR-094).
- **Release tooling:** a deterministic tarball, SBOMs, a SHA-256 checksum list, the `.app`, `.dmg` and `.zip`; the binaries record macOS 13.1 as their minimum.
- **55 broker operations, 15 MCP tools, 27 CLI subcommands, 25 error codes**, endpoint matrix 55/55.
- **Licence: source-available, rights reserved (ADR-096, supersedes ADR-074).** The source is public to read, audit and report on; running the current stable release is free; copying, forks, modified builds and redistribution are not allowed without written permission; future versions may not be free. `LICENSE` is identical in `v1/` and `v2/`; `TRADEMARKS.md`, `CONTRIBUTING.md` (contribution terms), `DONATE.md`, `SUPPORT.md` and `THIRD_PARTY_NOTICES.md` (generated by `tools/gen_third_party.py`) follow it. The word "open source" is no longer used for CredMgr.
- **Repository moved to the FreexStudio enterprise:** `FreeXStudio-Platform/credmgr`. Secret scanning with push protection, Dependabot security updates and CodeQL (Rust, JavaScript/TypeScript, Python, Actions) are on; every workflow action is pinned to a commit SHA, as the organisation requires.
- **CodeQL triage.** Fixed: a polynomial regular expression in V1's field detector (a length cap) and an unescaped quote in the chart template. The remaining alerts are test code, zero-initialised key buffers and a local-only server, each dismissed with a reason on the alert.
- **A one-way V1→V2 copy tool** (`tools/v1-to-v2/migrate.js`): read-only on V1, never prints a value, verifies each copy by hash, idempotent, skips the operator-sealed targets by default (ADR-097). The doctor's duplicate and wallet-bundling scan is designed, not built (`docs/25_VAULT_HYGIENE.md`).
- **The donation dialog names the real proof address** (Admin@freexstudio.com) instead of a placeholder.
- **A setting for screen-capture protection.** Settings > Security: "Hide the window from screen capture and screen sharing", on by default, asks for confirmation before it is turned off, remembered across restarts (threat T10; the developer override `CREDMGR_CONTENT_PROTECTION=off` still wins).
- **Searchable help.** The Help dialog searches 142 records and says where each feature is (screen, button, menu, shortcut, CLI command); the same text is `HELP.md`.
- **A manifest for LLM agents.** `docs/llm/credmgr-capabilities.json` lists every feature, the 55 broker operations (with the agent-reachable subset), the 15 MCP tools with their input schemas, the error codes with what to do, the human-in-the-loop rules and an explicit never-list. It is generated by `tools/gen_help.py` from `docs/help/features.json` and the code, and `gen_help.py --check` catches drift. No operation, tool or error code was added: an agent keeps exactly the access it had (scoped to a node, sensitive values released only on approval).

### Security
- **The audit log no longer records a session's bearer token.** Since 2.0.0-alpha.4 (ADR-056) every
  audit record made under a login, and every token-workdir anomaly record, carried the token itself
  as `actor` (and, for the anomaly, inside `detail`) in the plaintext audit file and in `audit.tail`,
  so any process running as the owner could read the live token out of the feed and replay it as the
  owner. The actor is now `<Origin>:<session public id>`; bearer-shaped strings are redacted on the
  way into the log and on the way out of `audit.tail`; `Debug` on tokens, requests, scopes and the
  bridge session redacts. A vault written by an affected build still holds dead `cmt_…` strings in its
  audit files — see `SECURITY.md`, "Session token in the audit log". (ADR-077)

- **The release text now states what the Software tier protects and what it does not, in one place** (K-5,
  `docs/04_CRYPTO_AND_KEYS.md §2.4`, repeated in `README.md`, `RELEASE.md`, `SECURITY.md` and the two-factor and
  cross-platform documents): your passphrase is the key; nothing is held in the Secure Enclave; while unlocked
  `credmgrd` holds the root key and every unlocked project key in memory and does not lock its pages or block
  debuggers; there is no Touch ID or presence check; and **two-factor guards the door, not the safe** — it is
  enforced by `credmgrd`, not by the encryption, so someone with the passphrase or the recovery code and a copy of
  the vault folder can decrypt without the second factor. Earlier wording ("the root key alone opens nothing",
  "one TOTP code short of every credential") overclaimed and is withdrawn (ADR-079).
- **`approval-on-demand` no longer promises what it cannot keep.** A value approved for an agent is decrypted and
  staged when the decision is made, any lock drops it, a decision that races a lock stores nothing, and request ids
  are 128-bit (ADR-079). A request on a wholly locked vault used to answer `approval_pending` with nothing able to
  complete it, then `vault_locked`; it is now recorded and can be decided with the unlock factors while the vault
  stays locked (ADR-088, below).
- **Node ids are validated where they are chosen** (`[a-z0-9][a-z0-9_-]{0,63}`; `global`, `orphan`,
  `removed-entries` and `entry-history` reserved): an id such as `../x` used to leave the vault, and two reserved
  names aliased the entry archives onto a sealed node's archive, where a later restore could remove them. (ADR-079)
- **One canonical form for names (ADR-084, threat T4 closed).** `credmgr_core::names::canonical_name` — strip bidi
  and zero-width controls, NFKC, Unicode lower-case, then the look-alike table — is what every uniqueness check
  compares: `entry.create`, each `entry.create_batch` item, the locked-write tray, `entry.restore` / `entry.undo`,
  `vault.pending_accept`. A look-alike of an existing name (`payroll` with a Cyrillic `а`) is the existing
  `entry_exists` refusal, for an agent too; the stored name stays as typed; a name that mixes Latin with Greek or
  Cyrillic is accepted with an additive `warnings: ["mixed_script_name"]` (`credmgr` prints it on stderr). New
  dependency: `unicode-normalization` (pure tables). An older vault that holds two names differing only by case
  keeps both; only a new create is refused.
- **`privateNames` is enforced (ADR-083).** A reader that is not the owner's login sees an opaque node:
  `graph.snapshot` row `{id, nameHidden, name: null, entryCount}`, `entry.list` `{entries: [], nameHidden, count}`, a
  count below three hidden, no name or label through `search`, `entry.get`, the pending tray, `notes.read` or the
  audit feed. The owner sees everything. A node whose name is private gets an opaque id (`n_` + 12 hex) when the app
  creates it, because the id is shown to every reader who may list the node and never changes (ADR-091).
- **`requireTwoFactor` is enforced (ADR-085).** With a confirmed gate, `reveal` (the default) asks before a value
  leaves the vault and `always` before any read of the node; the answer is `two_factor_required` until a fresh gate
  verification. A logged-in owner steps up with `vault.gate_verify` (no token; `credmgr gate verify <code>`); the owner's
  own login is exempt. `node.policy` reports `notEnforced: []`. **The window is vault-wide** — one gate, one
  300-second elevation for every caller, ended by a lock or any node-policy change; a per-node secret is deferred to
  2.0.0 and recorded as a known risk (ADR-093).
- **Names have a length (ADR-093).** `entry.create` and each `entry.create_batch` item refuse a name over 200
  characters (`malformed_request`, naming the bound, never the text); `node.create` validates its label like
  `node.update` always did (1–120 characters, trimmed, no control characters). Existing names are untouched.
- **A decision made with the factors while locked finishes an interrupted root-key rotation first** (ADR-093), as
  unlock does; if that fails it decides nothing.

### Added
- **Entries with any number of fields, with labels you choose** (ADR-078). An entry's plaintext is a
  canonical-JSON field document `{v:1, entryType?, sensitivity?, fields:[{id,label,value,type?,masked?}]}` sealed as
  **envelope version 2**; the version byte is inside the AEAD's additional data, so the payload kind is
  authenticated. A legacy version-1 entry is read in place as one field (id `f_00000000`, empty label) with its
  projection unchanged — no migration. Field ids are `f_` plus eight hex digits; labels are free text (200
  characters, no control characters) with **no vocabulary anywhere**, and a test greps the product for a
  predefined field-name list. A document is at most 16 MiB and a batch at most 64 MiB. A type or sensitivity is
  stored only when you pinned it; `"auto"` clears the pin. The entry type `note` replaces `note-only`; inference
  gained R0 (one field labelled `note`/`notes` is a note) and R1 (a TOTP seed with at most two fields is a TOTP
  entry). `ManifestEntry.hasTotp` is skipped when false so alpha.6 manifests still verify.
- **Seven new broker ops** (48 → 55). ADR-078: `entry.get` (labels, types, masking and ids, **never a value**) and
  `field.add`, `field.update`, `field.remove`, `field.reorder` (48 → 53). Field edits keep the entry's history and are
  undoable with `entry.undo`; `entry.create`, `entry.create_batch`, `entry.update`, `entry.rotate`, `entry.reveal` and
  the review tray carry fields. The broker never parses the paste grammar — the CLI and the desktop shell do — and a
  field op needs the capability `entry.update` needs, under the same graph rules (isolation tests I-27…I-29).
  ADR-087: **`util.generate`** (the 54th), the password generator, in the broker (`credmgr generate`, bridge command
  `util_generate`): length 8–128, symbols, pronounceable; the value never exists in page JavaScript. Not an MCP tool.
  ADR-090: **`vault.approval_get`** (the 55th), below.
- **Approval while the vault is locked (ADR-088, ADR-090).** A reveal on a wholly locked vault records a request;
  `vault.approval_decide` with the passphrase (and the authenticator code) releases that one value while the vault
  stays locked (`credmgr approve <request> [--deny] [--code <n>]`). A recovery code is refused; wrong factors count
  toward the unlock back-off; the spent TOTP step survives a restart; the decision is audited under `Factors`.
  `vault.approval_get` lets the person see what a waiting request asks for before deciding: node and entry (by name
  when the broker holds the names and the node's name is not private), the command, the seconds left; with no
  `request`, the list of everything waiting. Read-only, works while the vault is locked, decrypts nothing; an unlocked
  vault answers only the owner's login. `vault.status` carries a bare `pendingApprovals` count. CLI:
  `credmgr approvals [<request>] [--json]`, and `credmgr status` prints the count. Neither op is an MCP tool; I-13 is
  unchanged.
- **Undo of a field change (ADR-086).** No new op: `entry.undo` already covered the four `field.*` ops; its answer
  gains `ok` and `restored`, and a field edit is undoable for seven days.
- **CLI** (21 → 27 top-level subcommands): `credmgr field ls|add|set|rm|mv`, `credmgr get --field <label>`,
  `--field-id`, `--all` and `--json` (an entry with several fields and no selector refuses and lists the labels),
  and `credmgr set --bulk` (one paste becomes one entry; on an existing entry it replaces the field list),
  `--field`, `--field-id` and `--label` (values still come only from stdin); `import`, `node rename`, `node policy`
  and `notes` (below); and `generate`, `approve` and `approvals` (above).
- **MCP** (11 → 15 tools): `credmgr_get_metadata`, `credmgr_field_add`, `credmgr_field_update`,
  `credmgr_field_remove`; `credmgr_create`, `credmgr_update` and `credmgr_rotate` take `fields`. No tool reorders,
  creates a grant or returns a value from the metadata call.
- **Sealing that survives a restart and a crash** (K-7, ADR-079). The orphan cold key (`keys/cold/orphan.key`, format
  `CMCK` v1, 98 bytes) is built and opened only by `node.seal`'s pre-flight; `credmgr init` creates the orphan node
  (an older vault gets one at its first seal or `maintenance.doctor`, never at unlock); seal records live in the
  signed registry (format 2) under the HMAC and the generation counter, and seal and restore are commit protocols
  with load-time roll-forward. `maintenance.rotate_root` re-seals the cold key and refreshes every seal record;
  `maintenance.backup` includes the cold key; `maintenance.verify` checks it. `node.seal` reports
  `archiveMovePending` and `node.restore` reports `workdirsDropped` when they apply.
- **Seal and restore are isolated from concurrent registry writes, and expired seals can be purged (ADR-089).** Both
  re-check under the persist lock; `node.create` and `node.set_workdirs` wait for it. `maintenance.doctor` with
  `purgeExpiredSeals` (`credmgr doctor --purge-expired-seals`, opt-in, Admin on `global`; `--dry-run` only lists)
  destroys the retained originals of nodes sealed more than seven days ago: the entries stay in Orphaned, sealed to
  the cold key, and only the way back to the live node ends. A plain Doctor run never purges.
- **Release tooling** (the 2.0.0-beta.1 line). `scripts/release.sh` writes a **deterministic** tarball, CycloneDX bills
  of materials with no build-machine paths, and a `SHA256SUMS` over every published file, and runs its own
  `--verify` (`--verify [DIR]` re-checks an existing `dist/`); `scripts/release-app.sh` builds the desktop app as an
  ad-hoc sealed `CredMgr.app`, `.dmg` and `.zip`, starting the built app and requiring a real window; `scripts/fresh-install-check.sh`
  installs the tarball the way a user would; `scripts/release-selftest.sh` corrupts copies of a good release and
  requires `--verify` to refuse each; a Homebrew formula is prepared under `packaging/homebrew/` and **not
  published**. Measured 2026-10-03: the same commit in the same checkout is byte-identical; in a second checkout the
  bills of materials are identical and the binaries differ in 47–48 bytes (the Mach-O UUID and the ad-hoc signature).
  Nothing signs, notarises, uploads or publishes (K-4, K-5). The artefacts in `dist/` on 2026-10-31 were built from
  `709840c`, and `release.sh --verify` passes on them.
- **`docs/RELEASE_VERIFICATION.md`** — a checklist of the controls of the built app (the event, the bridge command and
  broker op it reaches, the expected result): 214 control rows in 22 screen templates, derived from the shipped templates
  of 2026-10-03, plus 30 menu-item rows. Its result column was filled in by a tester pressing the controls in a built app
  on 2026-10-18 (190 pass, 7 fail, 85 not pressed, each saying why; no P0, the one P1 fixed), and §11–§13 record the
  later design drops and the built-app checks of 2026-10-19, 2026-10-27 and 2026-10-31. The rows were **not extended
  for the controls the later drops added**: `tools/release_verification_check.py` reports 48 findings against the current
  templates (a row missing for a new control, or naming a handler that moved), so its `--self-test` refuses to run until the rows are brought level.
- **`scripts/e2e-fields.sh`** — the multi-field entry through the real binaries (bulk paste, selection, field edits,
  undo, a seal and a restore with fields, a restart, then a vault written by 2.0.0-alpha.6 opened unchanged). The
  alpha.6 compatibility segment needs the alpha.6 binaries (`LEGACY_BIN_DIR`) and counts as a failure without them.
- **Rename a node** — `node.update` (ADR-071). The id never changes; only the label. Global and
  Orphan cannot be renamed.
- **Change a node's policy** — `node.policy` (ADR-071): a partial patch with a mandatory reason
  recorded in the audit. Tightening needs the admin gate; widening a node's reach needs presence and
  is refused until presence exists.
- **Node notes** — `notes.read` / `notes.write` (ADR-072): markdown sealed under the node key,
  reachable only with the `notes` capability, and refused if the file does not match the digest
  the signed manifest records. `maintenance.verify` checks it without a key. `notes.read` also
  returns the manifest generation a write must be based on, so a grantee holding `notes` without
  `list` can write (ADR-077).
- **Batch create** — `entry.create_batch` (ADR-073): up to 500 single-value entries in one call,
  all validated before any is written. Each item may carry several fields since ADR-078.
- **Replace the root key** — `maintenance.rotate_root` (ADR-076): a new root key, every
  node key re-wrapped, both root wraps rewritten, every root-signed file re-signed, and a new
  recovery code issued once. Crash-safe by a stage / commit / roll-forward journal whose recovery is
  key-free and runs at daemon start and at every unlock, serialised by a per-vault lock; the vault
  opens with the old key or the new one at every instant. The roll-forward checks every staged file
  against the commit record before it moves the first one; if the commit record cannot be proven
  durable it moves nothing, locks the broker and answers `completionPending` (the desktop bridge drops
  its login at once), and the next unlock finishes the move. A second `credmgrd` or broker state that
  starts mid-rotation waits on the per-vault lock (`run/rotation.lock`) instead of deleting the stage
  as a crash leftover, and the daemon skips recovery when a live broker already serves the vault. The
  wire answers `presence_required` (after the human, `admin` and second-factor checks) until presence
  attestation exists; the op is on the MCP forbidden list and the per-uid auth backoff, and the CLI
  has no command for it; the new recovery code is zeroised when the outcome is dropped.
  `scripts/emergency-decrypt.mjs` recognises a vault caught mid roll-forward and says what to do
  instead of "authentication failed".
- **CLI parity for the design side's asks**: `credmgr import <file|-> --node <id>` (an all-or-nothing
  `.env` import; a quoted value whose missing closing quote would swallow the next assignment is
  refused, naming both line numbers and never content; a batch that stops part-way exits non-zero),
  `credmgr node rename <id> <label>`, `credmgr node policy <id> --reason …`, and
  `credmgr notes show` / `set` / `clear`. Text comes from a file or stdin, never argv. `notes set`
  refuses empty input, so a failed pipe cannot destroy a sealed note; `notes clear` is the only
  deletion. `--reason` no longer swallows the next option. Top-level subcommands 21 → 23.
- **The desktop app is hosted and wired** (ADR-075): the stock SvelteKit scaffold is replaced by the KEEP design,
  precompiled at build time (React 19.3.0, Vite 8, TypeScript 7) and served under the unchanged strict CSP
  (`script-src 'self'`, `style-src 'self'`, no `unsafe-eval`, no `unsafe-inline`, no remote origin). Build-time gates:
  `verify-build` (no inline code, eval, Babel or remote URL), `verify-csp` (WebKit and Chromium, with canaries),
  `verify-parity` and `verify-design-audit` (against the design export). A sanitised upstream snapshot and its
  `PROVENANCE.md` sit under `design-upstream/`; its importer refuses to run without the project-name table kept outside
  the repository, and a render error shows "Something went wrong" instead of a blank window. **Every screen reads from
  the broker and every change goes to it** (`src/vault/`, one model, call-then-re-read, no optimistic write): first run,
  the lock screen with the second factor and recovery codes, the graph and tree, an entry's fields (add, edit, remove,
  reorder), the add-entry dialog with single and bulk modes and a live preview, the review tray, node create, rename,
  lock and seal, grants, search, settings, backup, verify, doctor and root-key rotation. A control with no operation
  behind it was removed rather than left mocked; a release build carries no demo data and no screen shows a "mock" or
  "not built" marker. Five operations are sent for real and refused with `presence_required` (grant creation, the full
  audit record, a TOTP seed, root-key rotation once its other checks pass, a registry rebuild). The app has **no
  control to delete an entry, to edit a node's note, or to decide an agent's request while the vault is unlocked**.
  Tested by the shell's bridge suite, by Vitest and by Playwright tests that run the app under the production CSP against
  a fixture broker held to `bridge.ts`'s declared shapes (0 CSP violations, 0 console errors, 0 external requests), a
  design audit probe, and a real-broker suite that drives the built app against a real `credmgrd` (counts above).
  What the later design drops and follow-ups added to it:
  - *Setup choices and a menu-bar icon (ADR-081).* The first run can skip the recovery-code retype, accepts a passphrase of
    four characters or more (eight or more recommended) and treats the second factor as optional; a menu-bar icon
    survives closing the window, and closing the window locks the vault first.
  - *UI hardening (chunk C2).* One open entry holds secrets at a time; Restore works from the broker's sealed list after a
    restart; a 2FA marker on entries; menu keys; the design project's `audit-probe.js` stays private (development only,
    not shipped).
  - *Design drop 2026-10-18.* The milestone reminder (50/14, 150/45, 300/90, at most three, "don't remind me"; ADR-082),
    the sealed supporter extras and their code prompt, the Graph / Identity / Motion / Games regroup of Settings →
    Appearance with a live preview, the free Milestones list, the header badge, the unlock flourish, CredPong node shapes
    and trail, node shapes in the worktree, single-key shortcuts that can be turned off, warnings on names that mix Latin
    with Greek or Cyrillic letters, 24 px targets, and a CredGames library (CredPong only; further titles are bundled,
    never loaded from a script). The flourish and the day count start only from a successful unlock. New window keys:
    `credmgr_donate_unlocked`, `credmgr_extras_key`, `credmgr_usage`, `credmgr_keys` (all in `PRIVACY.md`). Release builds
    have neither the test pack nor the test hooks; `scripts/verify-csp.mjs` asserts `crypto.subtle` in WebKit and
    Chromium, and in the built macOS window the extras prompt reached its decrypt step (`RELEASE_VERIFICATION.md` §12.1).
    `scripts/guard-no-secrets.mjs` gained a `base64-blob` rule (300+ base64 characters) that allows the extras pack by name
    only. Donation policy and the docs it changed (`DONATE.md`, `PRIVACY.md`, the design-upstream `PROVENANCE.md`) came
    with it, and so did the front-end records imported into `docs/` (`FRONTEND_THREAT_MODEL.md`, `ACCESSIBILITY.md`,
    `AUDIT_2026-10-18.md`, `SUPPORTER_EXTRAS_PLAN.md`).
  - *Design drops 2026-10-24 and 2026-10-25, wired to the broker.* Undo after Add field / Edit / Remove (`entry.undo`);
    Generate in Add field (the broker makes the value, the dialog shows it masked with its entropy, it enters the entry
    only through `field.add`); a dialog for `two_factor_required` and a step-up; a decision made on the Lock screen
    while locked (request id, passphrase, code); the privateNames checkbox on the node dialog and a "name hidden" chip on
    the owner's row; Doctor asking for `purgeExpiredSeals`. The "recorded, not enforced" wording is gone from the node
    dialog, the inspector and Help.
  - *Follow-ups of 2026-10-26 (ADR-090, ADR-091).* The Lock screen asks `vault.status` every five seconds and lists the
    waiting requests (the request-id field returns only when none is listed). The broker's `warnings` are shown
    (`mixed_script_name` on entries, batches, node creation and rename) in the same notice as the success, without
    blocking. The audit id passes through the shell into the answer of every changing op (24 ops), and Undo uses it and no
    longer reads `audit.tail`. **The shell reloads the main webview on every lock it sees** (sleep, screen lock, session
    switch, menu bar, window close, quit), after the broker lock, the clipboard clear and the `credmgr://locked` event,
    and the Lock screen's note survives the reload; the page's own locks (the Lock button, ⌘L and the idle timer) reload
    it too, 150 ms after `vault_lock` answers (2026-10-27). A lock the broker takes by itself is not seen by the shell and
    does not reload. The second factor is given on purpose: the chip on a node that asks for one opens "Give the second
    factor" (the owner's login is exempt). Four WebKit-only focus races are quarantined (`test.fixme` on WebKit, register
    row QT-1); Chromium still runs them.
  - *Design drop B20, merged (ADR-092).* **Doctor no longer purges by itself:** a plain Doctor run sends no
    `purgeExpiredSeals` (it used to, so its Apply destroyed seal originals without a separate ask); the new "Doctor with
    purge" row previews, then applies, the removal of originals of seals older than seven days. The inspector shows
    "2fa · on reveal", the action "Give second factor" and, while the 5-minute window is open, a countdown; a step-up with
    no gate enrolled says so. The Lock-screen approval shows a count, an always-visible request-id field and factors only
    after a request is chosen; a locked Deny needs the passphrase and code. The live mixed-script name notice is removed
    (the broker's `warnings` after saving remain). Design snapshot `design-upstream/2026-10-26/`; the contrast line for
    input borders was not taken (the owner's call). The Add entry name is capped at 200 characters (ADR-093).
- **A concealed, self-clearing clipboard and lock-on-sleep in the desktop shell.** `entry_copy` reveals
  the entry Rust-side (the value never reaches the window) and writes it concealed, transient and
  this-Mac-only (no Universal Clipboard or Handoff), cleared after 30 seconds only if the clipboard is
  still the app's own content, and at once on the Lock button, sleep, screen lock, session switch and
  quit; a copy in flight when a lock lands is refused. The app's Copy buttons use it, and `navigator.clipboard`
  appears nowhere in `src/` (a test fails if it does); `copy_text` puts non-secret text (a donation address, a
  node id) on the clipboard with no marker and no timer. The shell locks the vault on sleep, display
  sleep, screen lock and session switch whether or not it holds a login, and tells the window. The
  scaffold's `greet` command and the `opener` plugin are removed; the app's window content policy has
  no network origin, and `cargo deny` / `cargo audit` policies cover the shell's own dependency tree.
  A KEEP app icon, a production product name, a 1280×820 window and macOS 13.1 as the minimum
  replace the scaffold's defaults.
- **Small wire additions** (ADR-077, ADR-080, ADR-090): `vault.status` returns `initialized` and `pendingApprovals`;
  `entry.list` returns `entries` (type, sensitivity, field count, dates) to human sessions only — an agent or MCP caller
  keeps ids and names — and `hasTotp` on its rows; `graph.snapshot` carries `meta.sealed` for a non-agent caller holding
  Admin (ADR-080); a locked node on an unlocked vault answers the new `node_locked` instead of `vault_locked`, so the
  desktop app is not logged out (error codes 24 → 25).
- **`scripts/endpoint-matrix.py`**: calls every broker op over the real socket against the real `credmgrd` on a
  throwaway vault and asserts the documented success or refusal — 243 rows over 55 ops on 2026-10-26, with no
  known-gap or blocked row left (K-7 closed) — and invariants over every generated secret. Wired into `security.yml`,
  `build.yml` and the self-hosted evidence lane; never on push.
- **`scripts/e2e-journey.sh`** — the real-binary journey (init, unlock, restart, locked write, 2FA,
  the last door, a second daemon, imported values and a sealed note surviving restarts, a seal and a restore across a
  restart, generate and a decision while locked, no plaintext or bearer-shaped string on disk). Run it before a release.
- **Repository front door**: a public landing `README.md`, root `SECURITY.md`, `CONTRIBUTING.md` and
  `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, V1/V2-aware issue and pull-request templates, and a
  `docs/history/` folder for finished handover and planning documents.

### Changed
- **Superseded by ADR-096 before release:** **Licence: MIT for everything and everyone, organisations included** (ADR-074). No licence key, seat
  limit or payment gate anywhere; money is voluntary donations plus an optional commercial licence
  (an invoice, a certificate, priority support) through the publisher. ADR-074's first wording had the desktop app
  with no donation toast and no supporter unlock code; ADR-082 (2026-10-18) superseded that part: the app shows a
  dismissible reminder at entry milestones and opens a pack of cosmetic extras with an e-mailed supporter code.
  **Nothing functional is gated.**
- **Unlock backoff caps at 1 hour** (was 15 minutes) — the operator's crypto spec (ADR-070).
- **CI:** `build.yml` and `security.yml` ran green on 2026-09-24 (7/7 and 8/8, on the alpha.6-era tree) and have not run on
  this release. The crates workspace is no longer built on Windows (the broker is Unix-socket only until the named-pipe
  transport exists); Argon2 is compiled optimised in dev and test builds, which brought the suite
  from past GitHub's 20-minute job limit to minutes without changing a parameter.
- **`VAULT_GRAPH_SPEC.md §7`** carries the signed-off entry-dots amendment.
- A vault holding key material a rotation cannot re-wrap (`root.wrap.se`, `keys/cold/*`) makes the
  rotation refuse, changing nothing. Every broker request now passes an internal request barrier
  (shared; exclusive for a rotation by a live owner session).
- **Dependencies** (all within the MSRV pins): the v2 workspace lock (`interprocess` 2.4.3 → 2.4.4 and eight transitive
  crates), the desktop shell's Rust lock (92 transitive crates), `vite` 8.3.5 (six advisories on 8.3.0–8.3.2), and the v1
  and visual-engine npm locks. On 2026-10-31 (`b94443c`) the fourteen Dependabot alerts were closed: `tools/visual-engine`'s
  `@modelcontextprotocol/sdk` 1.30.0 → 1.32.2 and `zod` 3.25.76 → 4.6.6 with their transitive packages, and v1's
  `body-parser` 1.20.8 → 1.20.9 and `qs` 6.16.0 → 6.16.2. The shell's `tauri` crate family moved to 2.12.1 with the shell
  lane, level with the desktop npm packages and the Tauri CLI. The rest of the v2 workspace waits on a newer compiler
  (RustCrypto 0.11 / 0.13 needs Rust 1.85, `totp-rs` 6 needs 1.88).
- **`tools/visual-engine`'s and `v1`'s package manifests state the licence** (MIT then; `SEE LICENSE IN LICENSE` since ADR-096) (the engine said
  `UNLICENSED`; `v1` said nothing).
- **`v2/RELEASE.md`'s checksum step could not pass on a genuine download.** `SHA256SUMS` listed the
  two binaries inside the tarball as well as the tarball, so checking it before extracting reported
  them `FAILED open or read`. It is now one line per published file, checked with
  `shasum -a 256 -c --ignore-missing SHA256SUMS` (which passes silently when nothing matched, so the guide demands the
  `OK` line) and the tarball carries its own manifest; `scripts/fresh-install-check.sh` runs exactly that against a
  folder holding only the tarball and `SHA256SUMS`. `RELEASE.md` also gained the no-downgrade box, the unsigned-app
  steps, the Software-tier disclosure, the multi-field and sealing walkthroughs, a Homebrew note, and, on 2026-10-31, a
  list of what the beta does not do.
- **`v2/PRIVACY.md` matches the shipped behaviour:** the app makes no network request (it had listed
  an opt-in update check and an allowlisted documentation link, neither of which exists), names the eleven
  local-storage keys the window writes (`credmgr_prefs` is the settings record) and that none holds a vault name in
  the clear, describes the clipboard, auto-lock and reveal behaviour, and no longer cites `credmgr where`, `credmgr export` or an LLM
  Integration setting that does not exist.

### Fixed
- `totp.code` on a short stored seed panicked the connection thread and left the client with a
  closed socket (MX-1). It now answers a code for any seed of at least 80 bits and a typed
  `malformed_request` below that; a panic inside any op is answered as `internal`; a persisted gate
  secret that is not usable is reported as a corrupt gate document instead of panicking. Padded,
  lower-case or grouped seeds are accepted. The 80-bit floor is a recorded deviation from RFC 4226's
  128 (a stored seed is issued by the verifying service, not chosen here). (ADR-077)
- A locked node on an unlocked vault answered `vault_locked`, which logged the desktop app out. (G3,
  ADR-077)
- `credmgr notes set` / `notes clear` no longer need the `list` capability. (ADR-077)
- **Seal and restore were not crash-safe** (ADR-079, F-a): files moved before the registry committed, so a crash in
  between left a registry naming a node whose manifest was gone and a vault that would not unlock. Also fixed there:
  orphan rows carried the original envelope's digest (F-b); a project with live sub-nodes could be sealed, leaving
  dangling parents (F-c); a sealed id could be re-created and its files collided with the archive (F-d); restore
  re-inserted without re-validating workdirs or parent (F-f); the hot key was removed without being zeroised (F-g).
- **Finish plan chunk C1 (ADR-079 amendment, ADR-080).** A write-through can no longer slip into the window of
  `node.seal` / `node.restore`; hot keys are zeroised where they sit, not on a moved copy; a malformed retry no longer
  burns a human's one-time approval. The release verifier never extracts a tarball whose member checks failed, extracts
  member-by-member after path validation on a Python without `tarfile` filters, and executes the binaries only with
  `--run-binaries`.
- **Review findings of the 2026-10-24 wave**, each fixed with a test: a private node's names reaching a non-owner through
  `entry.undo` / `entry.restore`; invisible characters (a variation selector after `payroll`) making a visible twin; an
  unbounded approvals table on a locked vault; a step-up with no gate enrolled feeding the unlock back-off.
- **WebKit autocorrect on every text field (F-5, `16cbf29`).** A typed `beta` became `Beta`, so the seal confirmation never
  matched; the template compiler now turns autocorrect, autocapitalise, autocomplete and spellcheck off on every input
  and textarea.
- **The final audit's two security findings (ADR-094).** A reveal returned a stored 2FA seed to any caller that could
  reveal the entry (an agent, an MCP client, the CLI): `entry.reveal` now answers a seed field with `value: null` and
  `redacted: "totp_seed"`, for every caller; the code still comes from `totp.code`. There is one seed class, shared by reveal and `totp.code` (an `otpauth://` URI, upper-case base32 at 16, 20, 24, 26, 32, 40, 52, 56 or 64 characters, groups of four in any case, or a field typed `totp-seed`); `totp.code` now refuses a field outside it (a change: type such a field `totp-seed` first), and only the owner can retype a seed field away from the class. An approval given for one caller's
  request was taken, whole, by another caller in reach: an approval is now one slot per (node, entry, requester),
  releases only the fields that request asked for, and the table is capped at 512 slots. Also: Doctor no longer advises `rebuildRegistry`, which
  needs presence; the documents that called the gate per-node, called the idle and sleep locks proven on this build,
  or described `credmgr backup` as restorable were corrected. Report: `docs/release-verification/AUDIT_2026-10-31.md`.
- **A stale line on the second-factor step (`b94443c`).** After a request was approved on the Lock screen, the next
  unlock's code step still showed "approved with the passphrase · the vault is still locked"; an unlock attempt now
  clears it.
- `docs/10_API_AND_MCP.md` showed `"scope": "vault"` in the `two_factor_required` example; the broker
  has always emitted `"global"`.

### Removed
- **Amplitude** — the uncommitted analytics instrumentation was dropped (operator); the app has no
  analytics or telemetry, as `PRIVACY.md` says. (`devalue` was patched 5.9.0 → 5.9.4 in the old scaffold's
  lockfile; it left the tree with the scaffold below.)
- The desktop scaffold's SvelteKit front end, the shell's `greet` command and the `opener` plugin
  (a test fails if either returns).

### Known issues
- **K-9 — a truncated audit tail is re-signed by the next request.** `audit::append` signs the tip over
  the log as it stands without verifying it first, so removing the final lines of the current month's
  log is detected by `credmgr verify` only until the next broker request. Pre-existing (Phase 3);
  recorded in `docs/PHASE8_AUDIT_REPORT.md §4`. The earlier K-5…K-8 stand.
- **The second factor is vault-wide (ADR-093).** One code given for one node opens the gate for every node that asks for
  one, for every caller (agents, MCP, CLI), for up to 300 seconds. Bound: the window cannot be extended and ends on a lock
  or any node-policy change; the nodes that ask are the ones the owner marked; the owner's own login is unaffected.
  Owner: the operator. Resolution: a per-node second factor, milestone `2.0.0`.
- **`vault.approval_get` tells a locked vault's neighbours more than an unlocked one's (ADR-090).** On a locked vault any
  same-user process (an agent included) can learn which nodes and entries other agents are asking for, and the names of
  nodes that are not private; an unlocked vault refuses the same caller. It cannot read a value, decide anything or see a
  private node's names. Accepted for the Lock screen's sake.
- **K-7 is closed in part; K-10 is new** (`docs/PHASE8_AUDIT_REPORT.md §4`). The factor-bearing approval
  (`vault.approval_decide`, `vault.approval_get`, `credmgr approve`), the purge of expired archives and `meta.sealed` in
  `graph.snapshot` are built (above). Not built: a `keystore` field in `vault.status` and offline recovery of orphaned
  entries; open: hot keys copied without a wipe on a whole-map replace, and an approval keyed by (node, entry) rather than
  by the requesting session. K-10: the broker reads one request line with no size cap (a 64 MiB batch is a same-user
  memory-exhaustion path), an entry-level `reveal` grant may never be usable, `search` matches names only, decoded field
  documents are not scrubbed from memory on drop, and rotation history is not pruned.
- **`credmgr get` on a multi-field entry with no selector reveals before it refuses.** It sends `entry.reveal` with no
  `fieldIds`, so every field value crosses the socket into the CLI process and one reveal of the entry is audited, and
  only then exits 2 with the labels (`crates/cli/src/main.rs`, `cmd_get`). Nothing is printed, but the refusal should
  list the labels from `entry.get` (a capability read, never a value) and reveal nothing. `credmgr field ls` already
  lists labels without a reveal.
- **The desktop app is unsigned and its per-control checklist was not re-walked against the final screens**
  (`docs/RELEASE_VERIFICATION.md`). It has no control to delete an entry, to edit a node's note or to decide an agent's
  request while the vault is unlocked. The Help dialog says a note is "masked until you reveal it", but a text field is
  not masked. The 5-minute idle lock (the window's idle lock, 15 minutes by default) and a real sleep or screen lock were
  not exercised by hand on this build; the operator's sleep-and-wake check of 2026-10-18 was on an earlier build.
- **The command-line binaries are not yet proven on a macOS older than the build machine's.** They record 13.1 as their
  minimum (`otool -l`, `LC_BUILD_VERSION`; `scripts/release.sh` pins `MACOSX_DEPLOYMENT_TARGET`, fixed after the claim
  check found 27.2, the build host's version, in the first beta.1 build).
- **The bundled fonts' licence texts are not copied into the built `.app`.** About → Licences names the three typefaces and
  says their SIL Open Font Licence texts ship in `third_party/fonts`, which is a folder of the repository, not of the app.
- **Superseded 2026-11-01: GitHub CI has not run on this release.** The account's GitHub billing blocked every GitHub-hosted job (issue #33): the account is on the Free plan with **no payment method on file**, October's included Actions minutes were used up and about $36 of overage was billed with nothing to charge it to, so GitHub refuses to start any job ("recent account payments have failed or your spending limit needs to be increased"); the included allowance resets on 1 November. So
  `build.yml` and `security.yml` could not be dispatched for 2.0.0-beta.1. The evidence is the local gate runs recorded in
  `docs/PRODUCTION_PLAN.md` and `BUILD_LOG.md`, and the built-app check in `docs/RELEASE_VERIFICATION.md` §13. The
  `security.yml` job is still named "isolation suite (I-1..I-25)" and also runs I-27…I-29.
- **Not built, and scheduled in the `2.0.0-rc.1` and `2.0.0` milestones** (`docs/PRODUCTION_PLAN.md`): presence and Touch ID,
  the Secure Enclave tier, signing and notarisation, aliases and near-duplicate detection, the `.env` importer's preview
  and collision options, `node.rekey`, a machine lock, a duress code, `llm.*`, security levels, content search, Windows and
  Linux keystores and the org vault.
- **Version skew (resolved in C3):** the workspace was `2.0.0-alpha.6` while the desktop app said `2.0.0-beta.1`; all manifests now agree, and `release.sh --verify` flags mixed versions.

### Planned next — not in this release

Nothing below is built (except the V1 copy tool noted above); each item is a design record, with no dates. **Future versions, platforms and devices may not be free; releases already published keep the licence they came with.** If CredMgr is useful to you, please keep using it, report what breaks, and consider a donation (`DONATE.md`): it is what lets us keep building it. Order and gates: `docs/PRODUCTION_PLAN.md`, `docs/24_LICENCE_AND_DONATION_PROOF.md` §10.
- **`2.0.0-rc.1`:** Touch ID / presence, the `.env` importer's preview, the doctor's duplicate and wallet-bundling scan (`docs/25_VAULT_HYGIENE.md`), the V1 copy tool folded into the app (V1 stays the system of record), Developer ID signing and notarisation, one real GitHub CI run, the idle-lock and sleep checks by hand.
- **`2.0.0`:** stable; Windows and Linux keystores; org vault groundwork.
- **`2.1.0` (PRU-1, `ADR-094` on the post-release branch):** cross-device sync as ciphertext and agents that use a credential without the value entering the model's context.
- **`2.2`:** a signed, machine-bound, expiring licence and donation proof (`ADR-095`): the donor's request is sealed and different every time, the token is an Ed25519 lease whose epoch rises at each renewal, and **a failed or tampered licence turns off licensed extras only — it never locks the vault**. Still nothing is gated.
- **`2.3`:** a renewal service, seats and the first paid tier, announced in `DONATE.md` and `PRIVACY.md` in the same change. CredMgr stays free until then.

---

## Design history — Passes 1–3, before any code above

| Date | Pass | Outcome |
|---|---|---|
| 2026-08-04 | **Pass 1** | Full corpus written: concept, architecture, data model, cryptography, threat model, access graph, 2FA, field model, UI/UX, API/MCP, migration, build plan, test plan, decisions (14 docs) |
| 2026-08-04 | **Pass 2** | Adversarial review — 21 findings, 14 applied. Caught credential substitution via write-while-locked, a cryptographically impossible restore promise, registry rollback, unsigned manifests, and a self-violated design principle |
| 2026-08-05 | **Pass 3** | Cross-platform re-architecture, airlock model, LLM auto-wiring, endpoint index with a V1 coverage matrix, tri-mode theming. Superseded ADR-008; resolved ADR-009 |

---

## The V1 → V2 delta

> **Read this as the design comparison, not as the shipped feature list.** It was written in Pass 3
> (2026-08-05) as the target V2, and several rows describe things that are designed and **not built**.
> Where this section says "V2" and the corpus marks a row `planned`, the corpus wins: the rows
> below carry a marker for the ones that are not built today (`docs/00_README_START_HERE.md` is the
> live status table). Built when this was written: the Rust broker (55 operations; 76 in `2.0.0-rc.1`), the per-node key hierarchy, grants,
> gate 2FA (vault-wide, with per-node `requireTwoFactor` and `privateNames` enforced), the CLI and a 15-tool MCP
> server, on macOS (Apple Silicon) with the Software keystore tier; the desktop app hosts the design with every
> screen wired to the broker, writes included (its per-control checklist was walked in a built app on 2026-10-18 and
> has not been extended to the later screens, `docs/RELEASE_VERIFICATION.md`).

### 🔒 Security model

| | V1 | V2 |
|---|---|---|
| **Isolation** | `project` is a **string label** used for filtering. Any caller with the key reads all 185 credentials. | A **node is a cryptographic boundary**. Per-node X25519 keys. Project A's material is under a different key from Project B's. |
| **Enforcement points** | **Three** independent paths to plaintext (CLI, HTTP daemon, MCP), each with its own idea of authorisation. The PIN guarded HTTP; agents bypassed it by design. | **One** — the `credmgrd` broker. Every other surface is a client that never holds a key. |
| **Agent scope** | Global. An agent in project B could read project A. | Derived from the client's working directory; a cross-node request returns a structured refusal naming the rule and the remedy. |
| **Root key** | `master.key` on disk, readable by the user account | A passphrase wrap and a printed recovery code (**built**, the Software tier); a Secure Enclave wrap and presence key are **built on macOS** (ADR-098); TPM, Windows Hello and TPM2 are **planned** (`16_CROSS_PLATFORM.md`) |
| **2FA** | none | One vault-wide gate, checked *after* the root key and *before* any node key loads (**built**); each node's `requireTwoFactor` is enforced against that gate (**built**, ADR-085); a per-node second-factor secret is **built** (ADR-135); nodes without one share the vault-wide gate |
| **Deletion** | soft delete, 7-day recovery | **Seal, never delete** — into an Orphaned node. Names stay visible; values stay encrypted to a cold key and are read only in the desktop app, through the owner's login, a fresh second factor and a Touch ID proof (ADR-098) |
| **Cross-project reads** | implicit and unlimited | **Grants** — human-created, 2FA-gated, expiring, revocable, dashed on the graph. No agent path exists |
| **Network** | `localhost` HTTP daemon with a bearer token | **No listening socket at all.** UDS / named pipe. No HTTP client compiled into the vault process |

### 🖥 Platform

| | V1 | V2 |
|---|---|---|
| Platforms | macOS (Swift/WKWebView shell) | **macOS on Apple Silicon** (built); Intel, Windows and Linux are **planned** (`16_CROSS_PLATFORM.md`) |
| Core | Node.js 22, zero runtime deps | **Rust** — `zeroize` and `secrecy` (**built**); page locking (`mlock`) and core-dump suppression are **not built** (`04_CRYPTO_AND_KEYS.md`, R-1) |
| Shell | Swift + WKWebView | **Tauri 2** (system webview everywhere) |
| Password KDF | scrypt | **Argon2id** |
| Distribution | build from source | today an **unsigned** tarball of `credmgr`, `credmgrd` and the `credmgr-presence` Touch ID helper, plus an **ad-hoc sealed, not Developer-ID signed or notarised** `CredMgr.app`, `.dmg` and `.zip`, with `SHA256SUMS` (`RELEASE.md`); Developer-ID-signed and notarised builds and `.msi` / `.AppImage` + `.deb` / `.rpm` are **planned** (`21_RELEASE_AND_INTEGRITY.md`) |

*The Argon2id and Rust rows close accepted risks AR-2 (scrypt) and AR-3 (Node heap zeroisation) outright; the platform and distribution rows above are the target, not the present.*

### 🎨 Interface

*Describes the designed app (`09_UI_UX_SPEC.md`). The hosted design draws it and every screen is wired to
the broker, reads and writes alike; several rows (Pro/Lite, the colour layer, bulk paste) are wired but not
yet verified control by control in the running app (`RELEASE_VERIFICATION.md`).*

| | V1 | V2 |
|---|---|---|
| Home screen | flat credential list | **node graph** (Obsidian-class) + switchable worktree tree |
| Node hover | — | exactly **two numbers**: entries, 2FA items |
| Right panel | mixed | **only the selected node's own entries** — never inherited, never a child's |
| Fields | `TYPE_SCHEMAS` prescribed field names per category; nagged about missing ones | **deleted.** One "+ Add field", free-text labels, two modes (single / bulk paste with `///`), types inferred and always overridable |
| Search bar | 16 commands dumped in before you typed | finds nodes and entries only. Operations move to their own Pro panel |
| Modes | one | **Pro / Lite** — Lite hides levers, never safety |
| Themes | dark | **dark ⇄ light as a true perceptual inversion**, plus an optional colour layer with a runtime contrast guarantee |
| Notes | a metadata field | **per-node encrypted notes** — the privacy-vault half |

### 🤖 Agents

| | V1 | V2 |
|---|---|---|
| MCP tools | 10, global scope | 15, scope-filtered (`whoami`, `list`, `search`, `get`, `create`, `update`, `rotate`, `remove`, `undo`, `totp_code`, `recent_changes` — the eleven of Pass 3, down from a Pass-1 estimate of 13 once the forbidden-tools list, `10_API_AND_MCP.md §3.2`, scoped grant/policy/orphan tools out entirely — plus ADR-078's `get_metadata`, `field_add`, `field_update` and `field_remove`) |
| `credmgr_list_projects` | listed **every** project to every agent | → `credmgr_whoami`, returns only reachable nodes |
| `credmgr_set` | create **and** update | split into `create` / `update` — update requires an unlocked vault (credential substitution, Pass 2 F-1) |
| Setup | hand-edit `~/.claude.json` | **built** (ADR-141, ADR-142): `credmgr agent detect|connect|disconnect|init`, `credmgr mcp --print-config` and Settings → Agents, with a diff and a backup before any write |
| Rules for agents | none | the tool descriptions (**built**); the vault prompt (`credmgr prompt`) and `CREDMGR.md` are **built** (ADR-143, `17_AIRLOCK_AND_LLM.md`) |
| Security levels | — | **Open / Guarded / Strict** (stored `sealed`, ADR-152), per node — **built** (ADR-140) |

### ♻️ Carried forward from V1, unchanged in spirit

**Built:** the 7-day recovery window (and the fact that no agent can shorten or erase it) · `undo` with `keep-both`
collision handling · `verify` / `doctor` / `backup` · a stored per-entry sensitivity (it gates nothing yet).
**Not built:** the auto-merge engine with its permanent dismissal memory · stable 4-digit refs that are never reused. (Aliases and near-duplicate names are now built, `entry.alias` and `credmgr similar`, ADR-121; restoring a backup is built, `credmgr restore`, ADR-112.)

### ❌ Removed, with reasons

`TYPE_SCHEMAS` (ADR-011) · the HTTP API (ADR-019) · `/api/export-password` (a third auth
system nobody kept in sync) · `DELETE /api/changelog/:id` (breaks a hash chain) ·
`classify.js`'s hard-coded projects (shipped in V1 1.9.0) · `migrate` (one user's legacy
importer) · `deploy` (embedded one server layout).

Full endpoint-by-endpoint accounting — **57 HTTP routes, 48 CLI commands, 10 MCP tools, all
reconciled** — in [`docs/18_ENDPOINT_INDEX.md`](docs/18_ENDPOINT_INDEX.md).

---

## Migration

There is none. [`docs/11_MIGRATION.md`](docs/11_MIGRATION.md) records the decision: V2 ships empty and does not
import from V1 in the CLI or the app — no migration, no dry run, no parallel window, no cut-over. V1 keeps running beside it and is never
written to by V2, so using V2 changes nothing in a V1 vault; `credmgr import` reads a `.env` file and nothing else. A read-only copy script, `tools/v1-to-v2/migrate.js`, exists (ADR-097); it never writes to the V1 vault.

## Versioning and release locking

- A released tag is **immutable**. Fixes ship as a new version; a tag is never re-cut. (`v2.0.0-beta.1` was tagged and
  published as a GitHub pre-release on 2026-11-01.)
- What a release publishes today is `SHA256SUMS`, with no signature. A detached signature and the app verifying its own
  bundle at start are **planned, not built** (`docs/21_RELEASE_AND_INTEGRITY.md` §2 and §3).
- There is **no updater**; the app makes no network request. A future updater is planned to be opt-in, signed, and to
  update the *app* — never the *vault* (`docs/21_RELEASE_AND_INTEGRITY.md` §4).
- A vault written by an older build is meant to open in a newer one (an alpha.6 vault opens unchanged in 2.0.0-beta.1).
  The reverse is not promised: a vault a newer build has written may not open in an older one, and there is no
  downgrade and no reversible migration (see the 2.0.0-beta.1 upgrade box).
