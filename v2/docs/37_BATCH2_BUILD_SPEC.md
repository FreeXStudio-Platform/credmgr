<!-- artifact-hardened: NEEDS RE-HARDENING — new build design for 2.12.0, 2026-12-23; not yet adversarially reviewed; no code written -->

# Batch 2 build specification: the complete doctor, and what V1 had (`2.12.0`)

## Status

**Nothing in this document is built.** It covers register rows F01, F35, F43 to F48, F50 and M11, and moves F49. Decisions: ADR-193
(where descriptions live), ADR-194 (the check-up), ADR-195 (V1 parity). Doctor rules are in `25_VAULT_HYGIENE.md` and are not repeated.
Read from the tree at `2.11.0`: 113 broker ops, 134 Tauri commands (113 + 21), 22 MCP tools, 28 wire codes, 52 CLI commands.
After the batch: **115 ops, 137 Tauri commands (115 + 22), 22 MCP tools, 28 wire codes, 53 CLI commands.**

**Non-goals.** Format 3; `use`, `cmref:` and `credmgr run` (S01); any deploy or SSH-key use (F49); fuzzy search; new Settings sections.

## 1. What exists and what is missing

| Row | In `2.11.0` | This batch |
|---|---|---|
| F43 | broker version in `vault.status`; the app reloads an old broker | part A, backup age, backup test |
| F44 | duplicates, misfiled, names, weak, mistyped, expired, expiring, stale; dismissals | seven new kinds, and `same_seed` |
| F45 | three buttons | one |
| F46 | one 10 s clock, names first | four clocks, values before names, memory cache |
| F47 | tags; search by name and alias | description, note, URL; search by them, by tag and by type |
| F48 | recents in the search box | favourites, three filters, usage; the health page is the check-up |
| F50 | Generate in Add field and Rotate (max 128, hex); `.env` preview, file choice, skip; `vault.doctor_apply` | Generate in Add entry, 1 024 and base64url, move many, drop a file, update on import, timer, ⌘K |
| F01 | plan applied in one go | inverse plan |
| F35 | 14 exports in `bridge.ts` marked `@no-ui-caller no screen yet` | §6: each gets a screen or a final reason |

## 2. Stored data

### 2.1 The project memory, shape 2 (ADR-193)

File `nodes/<id>/merge.env`; same envelope, AAD (`merge-memory`) and manifest field (`mergeSha256`) as now.

```
shape 1: {"v":1,"dismissed":[{"key","at"}]}
shape 2: {"v":2,"memory":{"dismissed":[{"key","at"}],"about":{"<entry id>":{"description"?,"url"?,"note"?,"favourite"?}}}}
```

* Move `Memory`, `read_memory` and `write_memory` out of `merge_ops.rs` into `brokerd/src/ops/node_memory.rs`. Merge ops call it.
* Write shape 1 when `about` is empty, shape 2 otherwise, no file when both are empty. Read by `v`; any other `v` is refused.
  **Never** add a top-level `dismissed` to shape 2, and never write shape 1 while rows exist. Shape 2 structs preserve unknown keys
  (`#[serde(flatten)] extra`), so a later additive field survives this build.
* Limits: description 200 characters on one line, url 2 000, note 4 000; 4 MiB for a project's memory in all; over it, `malformed_request`.
* `url` must start with `http://` or `https://` and hold no control character and no `user:password@`. It is text: no client opens or fetches it.
* **Write order**, under the node write lock: (1) if the current file matches the recorded digest, copy it to `merge.env.prev`; (2) write
  or remove `merge.env`; (3) set the digest; (4) persist. Step 1 also runs before a removal.
* **Read:** use `merge.env` if it matches the recorded digest, else `.prev` if that does, else `about_unreadable`. A recorded digest of
  "none" reads as empty.
* **Settle** (at load, and before `node.rekey`, root rotation, seal and backup): if only `.prev` matches, rename it over `merge.env`; if `merge.env`
  matches, or no digest is recorded, delete `.prev`. Settling runs only when the manifests on disk are level with memory. `find_merge_mismatch` accepts a matching `.prev`.
* **`entry.move`:** when the entry has a row, both memories are rewritten with steps 1 and 2 inside M2, and both digests are set in M3
  together with the manifest rows, so there is **no extra generation** and the plan arithmetic of `vault.doctor_apply` holds. A rollback puts the
  old manifests back and the `.prev` files then match. With no row, neither memory is touched. If the source's
  memory cannot be read, or the row has to join a destination memory that cannot, the move is refused before anything is written.
* **Other life events:** remove, seal, restore and undo leave the row. A row is pruned at the next memory write when its entry is neither in
  the manifest nor in a removal archive. `merge.apply` fills blanks in the kept entry's row from the merged ones, in order, after its commit.
  `node.export` adds `about` to each entry, note included.

### 2.2 Setting

`app.clipboardClearSecs`: `Store::AppPref("clipboardClearSecs")`, `IntChoice [10,20,30,60,90]`, default 30, `HigherWeaker{zero_is_never:false}`,
group "Locking and revealing". `credmgr_core::settings::clipboard_clear_secs(Option<u64>) -> u64` returns the value clamped to 10..=90, and 30
for `None`. Both clients call it; no other code turns the setting into a duration.

Nothing else is stored. The scan cache and undo plans are memory only.

## 3. Broker

### 3.1 `entry.about_set` (new)

Params `{node, entry, generation, description?, url?, note?, favourite?}`. An absent key is unchanged; `""` or `null` clears; at least one is
required; an unknown key is `malformed_request`. Gate: `owner_session`, `human_admin_on(node)`, unlocked, entry exists, generation. No second
factor, as for tags. Result `{node, entry, about:{description,url,note,favourite}, generation}`. In `PERSISTED_OPS`. Audit `detail` names the
**fields** changed, never their text. On the MCP forbidden list.

### 3.2 `maintenance.backup_check` (new)

Params `{passphrase, file?}`; `file` is a bare name matching `credmgr-backup-<digits>.enc`, looked up in `state.backup_dirs()`; anything else
is `malformed_request`. Default: the newest. Gate: owner's login, `Admin` on Global. One at a time (`rate_limited`, 5 s). It does not share
the vault passphrase's backoff: the file can be attacked offline anyway, and a mistyped backup passphrase must not lock the owner out.

Steps: decrypt; unpack; the validation half of `restore_bundle`, extracted as `validate_bundle(&[u8]) -> Result<BundleReport>` and used by
both; parse the registry and every manifest; compare each envelope's SHA-256 with its manifest. Plaintext is zeroised; nothing is written.
Result `{file, createdAt, restorable, problems:[text], warnings:[text], complete, projects, entries, needsVaultPassphrase:true}`. A wrong passphrase is the
error `maintenance.doctor`'s rebuild gives for one. Problems name files and ids, never content. On the MCP forbidden list.

**What `restorable` means.** It is `true` exactly when `problems` is empty: the archive opens with that passphrase, the restore's own validation
accepts it, the registry and every manifest parse and agree with each other, and every sealed entry and note file has the digest its manifest records.
`warnings` holds what does not stop a restore and loses no credential: a project memory (ADR-193) of which neither `merge.env` nor `merge.env.prev`
has the recorded digest, so that project's descriptions, notes on entries and favourites would be lost. Either file with that digest is good,
as it is for the reader. Each list shows at most 100 lines and then how many more there are.
**Not tested:** the signatures (HMACs) of the registry and the manifests, which need the root key of the day the backup was made; whether any
sealed entry decrypts; and whether the owner still knows that day's vault passphrase (`needsVaultPassphrase` is always `true`). A client says
"this backup is complete and undamaged, and opens with this passphrase", with the vault-passphrase reminder. It never says "verified",
"authentic" or "guaranteed to restore".

### 3.3 Additive changes to existing ops

| Op | Added |
|---|---|
| `entry.get` | `about:{description,url}` for a caller with `read`; plus `note`, `favourite` for the owner's login. Absent when names are hidden from the caller; `about:null, aboutUnreadable:true` when the memory cannot be read. The entry still opens |
| `entry.list` | rows for the owner's login: `description`, `favourite`, `hasNote` |
| `search` | `term` may be empty if a filter is given. Params `tag?`; owner's login only: `type?`, `favourite?`, `unused?`. A row says `matched: name\|alias\|description\|url\|note\|tag`. Description and url match only where the caller holds `read`; note only for the owner. Locked projects match by name and tag, as now |
| `entry.search` | same matching in one project |
| `audit.report` | `usage?:true` → `usage:{since, truncated, entries:[{node,entry,uses,lastUsedAt}]}`; `allow` records of `entry.reveal` and `totp.code` only |
| `entry.import_env` | `onConflict:"update"`, owner's login only, dry run included. An existing entry with one value field gets the value through the same path, history, capability and factors as `entry.rotate`, so it can be undone. Statuses: `updated`, `unchanged`, `several_fields` (skipped) |
| `util.generate` | `length` up to 1 024; `base64url:true` (characters `A-Za-z0-9-_`), exclusive with `symbols`, `pronounceable`, `hex` |
| `maintenance.doctor` | `backup:{newestAt, count}`; `about_unreadable` rows in `unfixable` (`{node, type:"about_unreadable", detail}`; `maintenance.verify` has the same row in `warnings`). `setAsideMemory:"<node>"` for such a project: owner's login, `Admin` there, unlocked, `apply` explicit. `true` renames what is there to `merge.env.damaged` (`merge.env.prev.damaged`; a taken name gets `.2`), clears the digest, saves, and adds `{node, type:"memory-set-aside", files}` to `fixes`; `false` adds `would-set-aside-memory`. A memory that can still be read is `malformed_request`, and a refusal has changed nothing in the vault. Such a run makes no other repair: with `apply:true`, any other row in `fixes` has `applied:false`, is not in `fixCount`, and makes `healthy` `false`; a plain run makes it |
| `vault.doctor_scan` | kinds and phases of doc 25 §4 and §5; `truncatedPhases:{metadata,values,names,usage}` beside the existing `truncated`; param `fresh?`; `cachedProjects` |
| `vault.doctor_apply` | `undo:{moves}` (doc 25 §6) |

The scan's new pure rules (`same_seed` normalisation, `looks_like_address`, `note_as_secret`, `incomplete_wallet`) go in
`core/src/doctor.rs`: no I/O, types and values only, no label test.

### 3.4 Tests

`node_memory.rs`: golden bytes of shape 1 unchanged; shape 2 round trip; a frozen copy of the `2.11.0` `Memory` struct **refuses** shape 2;
crash after each of the four write steps; crash at every `MoveFault` with a row; persist failure; re-key, root rotation, seal, restore and
backup then restore with rows; pruning; private names; an agent with `read` sees no note; an agent cannot write. `isolation.rs`: description of
a project not readable never appears in `search`. `backup_check.rs`: good, truncated, wrong passphrase, `../` name, a flipped envelope byte, folder
listing unchanged after. `doctor_scan.rs`: each kind both ways; a slow name phase leaves values complete; the cache serves an unchanged project,
is empty after lock, and **denies** a project whose second factor has expired. `doctor_apply.rs`: undo returns every entry; undo of a partial plan; `conflict` after a change.
`core`: rule tables, clamp. `upgrade_fixtures.rs`: a `2.12.0` vault with shape 2.

## 4. Command line

| Command | Does |
|---|---|
| `credmgr about <ref> [--description T] [--url U] [--note-stdin] [--favourite\|--no-favourite] [--clear FIELD] [--json]` | shows, or sets (new command; count 53) |
| `credmgr search [TERM] [--tag T] [--type T] [--favourites] [--unused] [--json]` | at least a term or a filter |
| `credmgr doctor --check [--json]` | the check-up (doc 25 §7) |
| `credmgr doctor --scan --apply` | prints how to undo; `--save-undo FILE` writes the plan (ids only, mode 0600); `--undo FILE` applies it |
| `credmgr backup --check [FILE]` | §3.2; passphrase from the terminal or stdin, never an argument |
| `credmgr audit usage [--days N] [--json]` | most used, last used |
| `credmgr move <ref> <ref>… --to <project>` | several entries as one plan; one entry stays `entry.move` |
| `credmgr import-env … --on-conflict update` | shows the plan first; `--yes` as now |
| `credmgr generate --length 8..1024 [--base64url]` | |

Clipboard: read the setting before copying; hidden `__clipboard-clear` clamps its argument too. `tools/v1-to-v2/migrate.js` calls
`entry.about_set` after each verified copy (V1 `description`, `notes`, `url`; text over a limit is reported, never cut silently; a V1 url that is
refused goes into the note) and its report stops listing them as not carried. MCP: no new tool and no new parameter; both new ops join `FORBIDDEN_OPS`.

## 5. Desktop

Paths are under `v2/apps/desktop/src/design/`. No new screen, no new Settings section.

| Where | Control and wording |
|---|---|
| `screens/S4-inspector.html`, `logic/inspector.js` | Star button beside the name ("Favourite"). Under the name: the description, the address as text with Copy, the note folded. One "Edit details" button; `dlg-details.html` holds the three fields and "Agents that can read this project can read the description and the address. Only you can read the note." Empty details take no space. In the History tab: "Used 12 times since 1 Oct, last yesterday" |
| `screens/S6-add-entry.html`, `logic/write.js` | "Generate" beside the value, opening the same options as Rotate; "Add details" folded |
| `screens/dlg-field.html`, `dlg-lifecycle.html` | length to 1 024; a "Letters, digits, - and _" choice |
| `screens/S1-header.html`, `logic/search.js` | ⌘K as well as `/`. Empty box: chips **Favourites**, **Expiring**, **Unused**, then recents. Typing also lists up to 4 matching actions under "Do" (add entry, import, check now, back up, lock, settings sections). `tag:x` and `type:wallet` work when typed; the placeholder says "Search or type a command" |
| `logic/inspector.js` (project view) | "Select" turns the list into check boxes; "Move n…" opens `dlg-move.html`; sent as one `vault.doctor_apply`, reason `moved by hand` |
| `screens/dlg-names.html`, `logic/names.js` | a third choice, "Update existing"; the preview marks new, same, will change. A file dropped on the window opens this dialog for the project in view; nothing is written before Import. `tauri.conf.json` already has `dragDropEnabled: false`, so the page gets the drop event; prove it once in the packaged app |
| `screens/S22-tidy.html`, `logic/tidy.js` | becomes "Check-up" (doc 25 §7): answer line, three parts, repairs, "More suggestions", "Undo these moves", "Test a backup…", "Dismissed (n)" with "Put all back" |
| `screens/S12-settings.html`, `S14-ops.html`, `logic/settings.js` | Backup: one Check-up row for two. Security, More options: "Clear the clipboard after" 10, 20, 30, 60, 90 s |

Shell: `install_check {repair?: "permissions"|"leftovers"}` (command 22) → `{findings, skipped}`. `entry_copy` and the agent-token
copy (the two callers of `copy_secret_for`) ask the broker for the setting before the secret is fetched, and clamp; the page cannot pass a duration.

Tests: unit for each logic change; `ui-callers.test.ts` green with the new reasons; e2e for details, favourites, chips, ⌘K, select and move, drop and update,
check-up with undo, timer setting; accessibility names on star, chips and check boxes; a grep of `HELP.md` for "Tidy up" finds only the old-name note.

## 6. F35: every op with "no screen yet"

| Op | Decision |
|---|---|
| `node.set_workdirs`, `node.reparent`, `node.gate_enroll_begin`, `node.gate_enroll_confirm`, `node.gate_remove`, `node.rekey` | Project options, folded under "More options": Work folders; Parent project; Own second factor (reuses `dlg-gate.html`); New key for this project |
| `entry.expiring` | the **Expiring** chip |
| `merge.restore_all` | "Put all back" in the check-up |
| `settings.revert` | "Put back" on a row of the switchboard's history |
| `merge.auto`, `merge.auto_all`, `merge.dismissed_list` | command line only: the check-up offers the same per group |
| `search.content` | command line only: it reads every value, is rate limited, and beside the ordinary search would be pressed by mistake |
| `node.export` | command line only: the app has no way to save a file (ADR-166 §7) |

The other marked exports (`node.list`, `notes.write`, `entry.update`, `settings.request_get`, `settings.kb`, `presence.challenge`,
`keystore.bind`, `orphan.list`, `orphan.destroy`) already carry a final reason. F35 then closes; D05d documents the screens above.

## 7. Lanes

**Step 0, the merger, before any lane (one small commit):** dispatch arms with typed parameters for both new ops answering `internal: not built`; empty
modules `ops/node_memory.rs`, `ops/backup_check.rs`, `paths/src/install.rs`; `FORBIDDEN_OPS`; the setting and `clipboard_clear_secs`. This freezes every shape of §3.

| Lane | Owns | Does | After |
|---|---|---|---|
| **A · Data** | `ops/{node_memory,merge_ops,alias,quick_ops,stable_ops}.rs`; in `ops.rs` only `entry.get`, `entry.list`, `search`, `util.generate`; `state/{move_entry,rekey,rotate,seal,durable}.rs`; `store/{verify,paths}.rs` | §2.1, §3.1, the first seven rows of §3.3 | 0 |
| **B · Doctor** | `ops/{doctor_ops,move_ops,backup_check}.rs`; in `ops.rs` only `maintenance.*`; `store/backup.rs`; `core/doctor.rs`; `paths/install.rs` | §3.2, the last three rows of §3.3, part A rules and facts | 0; `undescribed` and `setAsideMemory` last, after A merges |
| **C · Command line** | `crates/cli/**`, `crates/mcp/**`, `tools/v1-to-v2/**`, `scripts/{endpoint-matrix.py,e2e-journey.sh}`, `docs/help/ops.json`, docs 10 and 18 (rows, not counts) | §4 | A and B |
| **D · Desktop** | `apps/desktop/**` with `src-tauri` | §5, §6 | A and B; fixtures and the shell command may start after 0 |

**Order.** 0 → A and B in parallel → merge A, then B (rebased) → C and D in parallel → merge C, then D → the merger's count, version and generated-file commit
→ one full gate run, one review, one fix batch. A and B share only `ops.rs`, in different arms. Whoever owns the source file changes its tests.
If D is too large for one implementer, cut it at `S22-tidy`, `S12`, `S14` and Project options (D2) against the rest (D1).

## 8. Counts and pins: the merger fixes these once

| Value | From → to | Where |
|---|---|---|
| Broker ops | 113 → 115 | count blocks in `OPEN_WORK_REGISTER.md`, `PROJECT_MAP.md`, docs 02, 10 (also "Built and reachable"), 18 (status text and the size of the section the rows join); `src-tauri/tests/drift_guards.rs`; `tests/real/drift-guard.test.mjs`; `docs/help/ops.json` `_comment` (says 111 today) |
| Shell commands; Tauri commands | 21 → 22; 134 → 137 | `drift-guard.test.mjs`, `src-tauri/src/{commands,lib}.rs` tables, `tests/bridge_ops.rs`, `tests/real/shim/{shim,table}.mjs`, count blocks |
| CLI commands | 52 → 53 | register count block |
| MCP tools; wire codes | 22; 28 | unchanged: assert it |
| Settings | +1 | `core/settings.rs` list test, `vault/prefs.ts` `PREF_KEYS`, `docs/LLM_KB.md` (byte for byte) |
| Op lists | +2 | `brokerd/src/{diag_log,server,ops}.rs` (`PERSISTED_OPS`: `entry.about_set` only), `mcp/src/tools.rs`, `i13_tool_registry.rs`, `scripts/endpoint-matrix.py`, `tests/fixtures/broker/*.js` |
| Compiled bindings | 1185 → measured | `tests/unit/compile.test.ts`; also `fixture-shape.test.ts`, `logic.test.ts` |
| Clipboard 30 s | constant → default | `cli/src/clip.rs`, `src-tauri/src/clipboard.rs` and their tests |
| ADRs | 160 → 163 headings, highest 195 | `14a_ADR_INDEX.md` and `14_DECISIONS.json` by `tools/gen_adr_index.py` |
| Version | 2.11.0 → 2.12.0 | `v2/Cargo.toml`, crate manifests, lock files, `package.json`, `tauri.conf.json`, fixture `session.js`, e2e version strings, README, SECURITY, doc 00, doc 21, `CHANGELOG.md` `[2.12.0]` |
| Format history | row V15 (shape 2), new row `merge.env.prev`, `2.12.0` release row | doc 31 §3.1 and §5 |
| Generated help | — | `tools/gen_help.py`: `HELP.md`, `help-data.js`, `docs/llm/credmgr-capabilities.json` |
| Register | close F01, F35, F43 to F48, F50, M11; F49 "next batch, with S01" | `OPEN_WORK_REGISTER.md` |

## 9. Done means

All gates; the real binaries (`e2e-journey.sh`) including `about`, `doctor --check`, `backup --check` and an applied plan undone; and one manual proof: a vault
written by `2.12.0` with descriptions is opened by the published `2.10.0` and `2.11.0` builds, an entry is read, a backup made, a project re-keyed, and
the vault opened again by `2.12.0` with every description present. That proof decides ADR-193; if it fails, F47 does not ship.
