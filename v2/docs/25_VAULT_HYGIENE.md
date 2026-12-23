<!-- artifact-hardened: NEEDS RE-HARDENING — rewritten 2026-12-23 as the complete doctor specification (register row M11) for 2.12.0; not yet reviewed in a second pass -->
# 25 · Vault hygiene: the doctor, and importing from V1

**Status.** Specification for `2.12.0` (ADR-194; storage of descriptions: ADR-193). Built before it: the integrity checks
(ADR-054, ADR-192), the scan (ADR-161), applying a plan (ADR-169), dismissals (ADR-168, ADR-192). Each check below says
**built** or **new**. The build split, exact op shapes and tests are in `37_BATCH2_BUILD_SPEC.md`.

## 1. One check-up, three sources

| Part | Reads | Runs in | Entry point |
|---|---|---|---|
| **A · Installation** | files, `PATH`, launchd, disk, the broker's `vault.status` | the client: `credmgr-paths::install`, one implementation for the CLI and the desktop shell | shell command `install_check`; CLI |
| **B · Integrity** | signatures, digests, seals, backups | the broker | `maintenance.doctor {apply:false}` |
| **C · Content** | manifests, the audit log, then values | the broker | `vault.doctor_scan` |

Rules that bind every part:

1. A check changes nothing. A repair runs only when the person presses it, as an ordinary audited op with its usual factors.
2. A value never leaves the broker, and no length, digest or excerpt of one is reported.
3. Reports live in memory. Nothing about a check is written to disk or sent anywhere.
4. A check that could not run says so (`skipped`). It never counts as passed.
5. Part A is advice about this Mac. No access decision depends on it.

**Severity.** `error`: data or access is at risk now. `warn`: worth acting on. `info`: tidiness; collapsed by default.

## 2. Part A: installation (all new)

| Id | Exact rule | Severity | Repair | Undo |
|---|---|---|---|---|
| `two_commands` | More than one distinct file (after resolving links) named `credmgr` in `PATH` plus `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `~/.cargo/bin`, `~/bin`. A file whose first line is a `node` shebang is called V1; any other script is "unknown". No candidate is ever executed | `warn` | none: shows both paths, and which one runs first | — |
| `version_mismatch` | `vault.status.broker.version` or `.commit` differs from the client's own. An absent `broker` field means older than `2.11.0` | `warn` | Restart the background service (existing `login_agent` restart) | — |
| `service_stopped` | The login agent is installed and nothing answers on the socket | `error` | Restart service | — |
| `service_missing_program` | The login agent's program path does not exist | `error` | Reinstall the login agent from the running app | Uninstall |
| `service_slow` | Median of three `vault.status` round trips over 500 ms | `info` | none: suggests a restart | — |
| `permissions` | The vault, state or run folder is not `0700`, a regular file directly inside one or in `keys/` is readable or writable by group or others, or the owner is another user | `error` | "Fix permissions": removes group and other bits, on files this user owns, never through a link | not needed |
| `leftovers` | A `.<vault>.restoring.*` folder beside the vault, or an atomic-write temporary file in the vault, older than 24 hours | `info` | "Remove leftovers": exactly the listed paths, re-checked before each removal, never through a link | none; the text says so |
| `disk_low` | Free space on the vault's volume (`/bin/df -Pk`) under 1 GiB; under 200 MiB is `error` | `warn` | none | — |

`rotation-pending/`, `rekey` and `move-pending/` stages are **not** leftovers: the broker settles them at unlock, and no client
touches them. In the App Store edition the sandbox hides most of this: each check that cannot see is `skipped`, reason `sandbox`.

## 3. Part B: integrity

| Id | Exact rule | Severity | Repair | Undo |
|---|---|---|---|---|
| `integrity` (built) | The scan `maintenance.verify` and `maintenance.doctor` share: signatures, manifest HMACs, envelope and note digests, bindings, orphan files, expired seals | as the op reports: `unfixable` → `error`, `warnings` → `warn` | `maintenance.doctor {apply:true}`; never re-signs content that fails its own check | none needed: only derived records change |
| `expired_seals` (built) | Seals past their retention | `info` | "Remove expired seals" stays a separate, confirmed action | none |
| `about_unreadable` (new) | `merge.env` does not match its recorded digest and no matching `merge.env.prev` exists (ADR-193) | `error`: that project's descriptions, notes, favourites and dismissals cannot be read. Credentials are not affected | restore from a backup, or "Set aside": renames the file to `merge.env.damaged`, clears the digest, starts empty. It makes no other repair | the renamed file stays |
| `backup_none`, `backup_old` (new) | No backup in the broker's backup folders; or the newest is older than 30 days | `warn` | Back up now | — |
| `backup_restorable` (new) | On request, because it needs the backup passphrase: `maintenance.backup_check` (doc 37 §3.2) decrypts the archive and runs the restore's own validation, then checks every entry file against its manifest. It writes nothing | `error` if it fails; `warn` for each of its `warnings` (a project's descriptions would be lost) | make a new backup | — |

`backup_restorable` proves that the archive is whole and opens with that passphrase. It cannot prove that the owner still knows the
**vault** passphrase, and the result says so.

## 4. Part C: content

Scope is unchanged: the owner's login with `Admin` on Global, projects that are unlocked, and values only where a reveal would ask
for nothing more. Everything else is in `skipped`.

| Id | Exact rule | Severity | Repair | Undo |
|---|---|---|---|---|
| `duplicate_value` (built) | A keyed digest of a value matches in two or more fields; ignores values under 8 characters and placeholders | `warn` | `merge`, `remove_copies`, `share` as today | merge and removal: 7-day undo |
| `same_seed` (new, F01) | A seed-phrase field with 12, 15, 18, 21 or 24 words, lower-cased with single spaces, or a private-key field of 64 hex digits without `0x`, occurs in two or more entries. The group is reported here and not as `duplicate_value` | `info` | "Group as one wallet": one shared tag on each entry (`entry.tag_set`). Nothing is merged: the entries are separate accounts | remove the tag |
| `similar_names` (built) | Separator-insensitive or near-equal names | `info` | rename or merge | as those ops |
| `misfiled` (built) | A name with a project's prefix outside that project | `warn` | move | §6 |
| `weak`, `mistyped` (built) | `credmgr_core::doctor` | `warn`, `info` | rotate; edit | undo of that op |
| `placeholder` (new) | A masked field's value is a listed placeholder or one repeated character | `warn` | open the entry | — |
| `empty` (new) | An entry has no field, or every field's value is empty or white space | `warn` | open the entry; remove | 7-day undo |
| `note_as_secret` (new) | A masked field over 1 000 characters with 3 or more line breaks, 80 % or more of its characters letters or spaces, and no `-----BEGIN` line | `info` | open the entry | — |
| `incomplete_wallet` (new) | Type `wallet` with no non-empty seed-phrase or private-key field (`no_key`), or with one but no other field whose value has the shape of a public address (`no_address`). Decided by field **type and value shape**, never by label | `info` | open the entry | — |
| `expired`, `expiring` (built) | Expiry passed; within `expiringDays` (30) | `error`, `warn` | rotate, set expiry | undo of that op |
| `stale` (built) | Not rotated for `staleDays` (365) | `info` | rotate | undo of that op |
| `never_used` (new) | No use on record in the last 365 days, the entry unchanged for 90 days, **and** the log reaches back at least 90 days and is whole from there to now (§5, 4). A use is an `allow` record of `entry.reveal` or `totp.code` naming the entry | `info` | open the entry; remove | 7-day undo |
| `undescribed` (new) | No description, no note and no tag. **One** line per project with a count; the names open on demand | `info` | open the entry | — |
| `unused_agent_token` (new) | A live agent token older than 14 days that was never used, or not used for 30 days. Tokens live in memory, so this covers the time since the service started | `warn` | revoke (`agent.token_revoke`) | issue a new one |

One-project groups can be dismissed as today. `never_used` and `undescribed` are not dismissible; they stay collapsed.

## 5. Limits and speed (F46)

Today one 10-second clock covers the name comparison and then the values, so many names can leave no time for values. The new
order, each phase with its **own** clock and its own flag in `truncatedPhases`:

1. **Metadata**, 1 s: expiry, age, tags, descriptions, agent tokens.
2. **Values**, 10 s: every rule that opens an envelope.
3. **Names**, 3 s: `similar_names`, `misfiled`.
4. **Usage**, 2 s: the audit log, newest month first, each month's hash chain and signed tip checked in the same pass. If the clock cuts it
   short, or the log is not whole, `never_used` is withheld entirely, never guessed, and `truncatedPhases.usage` is `true`. Not whole: a month of
   the period is missing, was emptied, cannot be read or does not verify. A month in which nothing was recorded looks like a deleted one and
   counts as missing. `search {unused}` (`usageUnknown`) and `audit.report {usage}` (`truncated`) use the same test, `audit::walk_window`.

`ENTRY_CAP` 10 000 and `FINDINGS_CAP` 500 per kind stay. One scan at a time; a second is `rate_limited` (5 s).

**Only what changed.** The broker keeps, in memory only, each project's keyed digests and per-entry verdicts under the project's
manifest generation, with one random key made when the cache is. A project whose generation is unchanged is not decrypted again.
The access check runs **before** the cache is consulted, every time. The cache and its key are wiped when the vault locks, wiped for
one project when that project locks or is re-keyed, and dropped after 30 idle minutes. `fresh:true` ignores it.

## 6. Applying, and undoing a plan (F01)

`vault.doctor_apply` answers additionally with `undo: {moves: [{node, entry, to, generation}]}`: the applied moves reversed, last
first, each `generation` being the final one of the project the entry is in now. It is a plan in the op's own format, so undoing is
the same op with the same second factor and Touch ID. After a partial failure, `undo` covers exactly what was applied.

* The client holds the undo plan in memory until the vault locks or the window closes. It is not stored.
* If a project changed in between, the op answers `conflict` and nothing moves; the client offers a new check-up.
* A move back does **not** restore access grants the move revoked or the rotation history it dropped. The screen says how many of
  each, before the undo is offered (`grantsRevoked`, `historyDropped` are in every applied row).

Merges and removals keep their own 7-day undo. They are not part of this plan.

## 7. The one button (F45)

**App.** Settings › Backup has one row, **Check-up**, with one button, **Check now**. It replaces the rows Integrity and Tidy up; the
"Verify integrity", "Doctor" and "Tidy up" lines of the operations panel become one. "Doctor with purge" stays there.

1. Runs A, B and C in turn; each part shows its result as it arrives. A failed part does not stop the others.
2. The first line is the answer: "Everything is in order", or "2 things need attention". `skipped` parts are named under it.
3. `error` and `warn` findings are listed, each with one repair. `info` findings are behind "More suggestions (n)".
4. "Fix what is safe" appears only when there is something for it, and lists it first: `maintenance.doctor {apply:true}` and
   `permissions`. Moves, merges, removals, revocations and leftovers are never in it.
5. "Test a backup…" and "Dismissed (n)" are at the bottom.

**CLI.** `credmgr doctor --check [--json]` runs A, B and C read-only: exit 0 with no `error` or `warn`, 1 otherwise, 2 if a part could
not run. Existing `doctor` and `verify` forms keep their meaning (SemVer).

**Automatic runs.** Only the integrity check on the first opening of Backup after an unlock, as today (ADR-191). C never runs by itself.

## 8. Agents

An agent gets none of this: the ops are for the owner's login, and `vault.doctor_scan`, `vault.doctor_apply`,
`maintenance.doctor` and `maintenance.backup_check` are not MCP tools (doc 10 §3.2).

## 9. Importing from V1

Run `node tools/v1-to-v2/migrate.js` for a dry-run plan, then `CREDMGR_TOKEN=... node tools/v1-to-v2/migrate.js --apply`. One V1
project becomes one node; names that point at the operator-sealed machine are skipped unless `--include-sealed`. V1 is only read.
From `2.12.0` the copy also carries V1's description, notes and URL (ADR-193). After the copy, run a check-up and apply what you accept.
