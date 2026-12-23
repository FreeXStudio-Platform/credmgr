<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-176 and ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Vault-format versioning and upgrade between V2 releases

**Status (2026-11-27): design, nothing in it is built.** It specifies register rows M09 (versioning and upgrade
between V2 releases; `11_MIGRATION.md` covers V1 → V2 only) and M15 (the on-disk format reference), and the test
strategy of T12. Today a vault carries one authenticated version number, `registry.json`'s `format`, which has said
`2` since ADR-079 although about a dozen format-affecting ADRs have landed since; the only upgrade evidence is a set of
alpha.6 golden byte strings for three signed documents and one envelope. No V2 vault records which build wrote it,
there is no upgrade step, no pre-upgrade backup and no fixture vault for any release after alpha.6. §3 below is the
canonical inventory of every on-disk artefact from now on. The first upgrade this scheme carries is the keystore
field in the wrap files from `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`, written out in §6.6. Everything here applies to
macOS for `2.0.0`; the format is the same on every OS (§7).

---

## 1. Scope and non-goals

**In scope.** The inventory of every file a vault and its state folder hold; one vault-format number, where it lives
and how it is authenticated; when a change bumps it; what an older build does with a newer vault and what a newer
build does with an older one; the backward-compatibility window for `2.0.0`; the upgrade as rules (trigger, backup,
journal, crash behaviour, audit, the way back); the fixtures and tests that prove it, and a CI rule that catches a
format change without a bump; the format 2 → 3 upgrade as the worked example.

**Non-goals.** V1 → V2 (decided in `11_MIGRATION.md §1`: no migration; an outside copy tool). Downgrading a vault to
an older format (refused, §4 rule F7). The backup archive's own container format, which does not change here (§3.4).
Sync between machines (`22_ORG_VAULT_SYNC_AND_LICENSING.md`, later). The design of the device-key traits (`29`).

---

## 2. Today in code

Read on 2026-11-27 at `ab1b878` (paths under `v2/crates/` unless stated).

- **One authenticated version exists.** `store/src/registry_file.rs:22-29`: `REGISTRY_FORMAT = 2`; a registry with no
  `format` field reads as `1` (`:33-35`, `:145-146`). It is checked **after** `registry.sig` verifies and **before**
  anything else is read (`registry_file.rs:261-289`); a newer one is `StoreError::RegistryFormatTooNew`
  (`store/src/error.rs:67-71`, `:133-136`), and the loader does not fall back to the previous pair for it
  (`brokerd/src/state/durable.rs:507-514`). On the wire it becomes `internal` with "the vault on disk failed its
  integrity check" (`brokerd/src/ops.rs:2945-2948`), which misdescribes a newer vault as a damaged one.
- **The number has not moved since ADR-079.** Fields added since (`presenceKeys`, `deviceWraps`, `securityLevel`,
  `revealConfirm`, `appPrefs`, `settingsHistory`, entry grant targets, manifest `aliases`, `tags`, `mergeSha256`) were
  made additive with `serde(default)` / `skip_serializing_if` (`store/src/registry_file.rs:156-164`,
  `core/src/registry.rs:207-227`, `store/src/manifest.rs:41-75`, `:115-119`) so that **older documents still verify**.
  Nothing stops an **older build** from reading a newer document, ignoring the new fields and dropping them on its
  next write: serde ignores unknown fields in these types and the registry is rewritten whole.
- **Manifests have no version and verify by re-serialising** (`store/src/manifest.rs:217-231`). An older build that
  meets a manifest field it does not know drops it when it re-serialises, the HMAC no longer matches, and the
  manifest is reported **tampered**. Only the registry check, which runs first, keeps an older build from getting
  there, and only if the registry's `format` moved.
- **Per-artefact versions exist and are uneven.** Versioned: the envelope (`CMV2`, version byte 1 or 2,
  `core/src/envelope.rs:56-61`), `root.wrap.se` (`v: 1`, `store/src/presence_file.rs:257-262`), `presence.enroll`
  (`v: 1`), the orphan cold key (`CMCK` v1, `core/src/cold.rs:50-63`), sealed records (`SEALED_RECORD_VERSION = 1`,
  `registry_file.rs:31-32`), the gate document (`GATE_DOC_VERSION = 1`, `brokerd/src/state/durable.rs:91-92`), the
  pending-tray sidecar (`v: 1`, `brokerd/src/state/tray.rs:36-48`), the destroy journal (`v`,
  `brokerd/src/state/destroy.rs:60-70`), the rotation commit record (`v`, `store/src/rotation.rs:98-102`), the
  archive (`credmgr-archive` version 2, `store/src/backup.rs:68-78`), the restore ticket and marker (`v: 1`,
  `store/src/restore_marker.rs:33-60`), the bind record (`v`, `brokerd/src/state/machine_lock.rs:179-199`), the
  device-key provenance (`v: 1`, `keystore/src/machine_lock.rs:661-683`). Unversioned: `root.wrap.pass`,
  `root.wrap.recovery`, `keys/nodes/<id>.key`, manifests, audit records and tips, the counter, the backup's outer
  encryption, the removal and rotation snapshots, `vault.id`.
- **No writer version is recorded anywhere in a vault** (no `CARGO_PKG_VERSION` in `crates/store`; the broker uses
  it only for its banner and diagnostic log, `brokerd/src/main.rs:56`, `:110`). A vault cannot say which release
  made it.
- **Upgrade evidence.** `crates/store/tests/alpha6_golden.rs` pins the alpha.6 bytes of a manifest, a rotation snapshot
  and a removal record; `core/src/envelope.rs` pins one alpha.6 version-1 envelope
  (`ALPHA6_V1_ENVELOPE_HEX`). There is no version-2 envelope vector, no fixture vault for any release, and no test that
  opens a vault written by a previous release.
- **Crash-safe multi-file replacement exists**: the root-rotation journal (`store/src/rotation.rs:1-66`, stage under
  `<vault>/rotation-pending/{vault,state}/`, one `COMMIT`, key-free roll-forward run at broker start,
  `brokerd/src/main.rs:160-196`). The upgrade reuses it (§6.4).
- **Releases.** Tags in this clone: `v2.0.0-rc.2`, `v2.0.0-rc.3`. `2.0.0-beta.2` and `2.0.0-rc.1` were earlier names
  of the rc.2 line and never shipped (`v2/CHANGELOG.md:95`); the CHANGELOG says beta.1 was tagged
  (`CHANGELOG.md:597`), but that tag is not in this clone; alpha.6 has no tag here either.

---

## 3. The on-disk format reference

The canonical list. `<vault>` is the vault folder (`store/src/paths.rs:289-317`; the App Store flavour uses an app-group
container, `paths.rs:502-510`); `<state>` is the state folder (`paths.rs:348-380`). "Auth" says what protects the
file's integrity. "Backup" says whether `maintenance.backup` carries it (`store/src/backup.rs:79-89`, ADR-112).
Every path is a method of `VaultPaths` unless noted.

### 3.1 The vault folder

| # | Path | Format | Version marker | Auth | Writer → reader | Backup |
|---|---|---|---|---|---|---|
| V1 | `config.json` | reserved | — | — | **no production writer** (`paths.rs:34-36`; only named in `backup.rs:80` and tests) | yes if present |
| V2 | `vault.id` | 32 lower-case hex + `\n` | — | none (identity, not secret) | first machine-lock bind (`brokerd/src/state/machine_lock.rs:428-438`) → machine lock, state-side backups | yes |
| V3 | `registry.json` | JSON `RegistryDocument` (`registry_file.rs:134-165`): nodes (with policy, gate, workdirs, public key), grants, `vaultGeneration`, manifest bindings, `format`, `sealed`, `presenceKeys`, `deviceWraps` | `format` (absent = 1) | `registry.sig` | broker persist (`durable.rs:698-730`) → unlock (`durable.rs:446-526`) | yes |
| V4 | `registry.sig` | 64 hex: HMAC-SHA256 under `HKDF(RK,"registry-hmac")` over V3's bytes as written | — | — | with V3 | yes |
| V5 | `registry.json.prev`, `registry.sig.prev` | the previous verified pair | as V3 | as V4 | `registry_file::save` (`:225-233`) → interrupted-write recovery (`durable.rs:510-519`) | yes |
| V6 | `keys/root.wrap.pass` | binary: 76-byte Argon2id wrap, or 120-byte `CMMLOCK1` machine-locked wrap (`29` §2.3) | none (magic + length) | AEAD | init, rotation, passphrase change, bind, unbind, recovery → every passphrase check | yes, **unsealed** inside the archive's encryption when bound (ADR-165 addendum) |
| V7 | `keys/root.wrap.recovery` | binary, 60 bytes (`core/src/recovery.rs:90-121`) | none | AEAD | init, rotation, recovery → `vault.recover`, `vault.gate_recover`, `scripts/emergency-decrypt.mjs` | yes |
| V8 | `keys/root.wrap.se` | JSON `DeviceWrap` (`presence_file.rs:141-156`) | `v: 1` | `tag` (ADR-148 P1-1) | `device.enrol`, rotation → `vault.unlock {method:"device"}` | **never** |
| V9 | `keys/presence.enroll` | JSON `{v, keys, tag}` (`presence_file.rs:46-52`) | `v: 1` | `tag`, root-derived HMAC | written only for registries older than ADR-148; the registry's `presenceKeys` is authoritative | yes |
| V10 | `keys/nodes/<id>.key` | binary `nonce(12) ‖ ct+tag(48)` (`core/src/keys.rs:40-70`) | none | AEAD, node id in the HKDF label | persist, rotation, rekey → unlock | yes |
| V11 | `keys/cold/orphan.key` | `CMCK ‖ 1 ‖ kind ‖ …`, 98 bytes (`core/src/cold.rs:50-63`) | `CMCK` v1 | AEAD | init, first seal, rotation → `orphan.reveal` | yes |
| V12 | `nodes/<id>/entries/<eid>.env` | `CMV2` envelope (`core/src/envelope.rs:1-15`) | version byte 1 (raw value) or 2 (field document), inside the AAD | AEAD | entry ops → reveal | yes |
| V13 | `nodes/<id>/pending/<eid>.env` and `<eid>.meta.json` | envelope; JSON `{v, name, type, sensitivity, fieldCount, created}` (`tray.rs:36-48`) | envelope byte; `v: 1` | AEAD; the sidecar is untrusted by design (ADR-069) | locked writes → `vault.pending_accept` | yes |
| V14 | `nodes/<id>/notes.env` | envelope, version 1 | byte | AEAD; digest in the manifest | `notes.write` → `notes.read` | yes |
| V15 | `nodes/<id>/merge.env` | envelope (ADR-168); from 2.12.0 also shape 2 with descriptions, addresses, notes and favourites (ADR-193), which older 2.x builds refuse to read and carry untouched | byte | AEAD; digest `mergeSha256` in the manifest | `merge.*` → `merge.*` | yes |
| V16 | `nodes/<id>/manifest.json` | JSON body + `hmac` (`manifest.rs:28-119`) | **none** | HMAC over the re-serialised body; cross-bound by V3 | persist → unlock, locked reads | yes |
| V17 | `totp/<node>/<item>.env` | reserved, unused (`02_ARCHITECTURE.md §7`) | — | — | none | — |
| V18 | `audit/YYYY-MM.log` | JSON lines, hash-chained (`store/src/audit.rs:60-97`) | none | chain + V19 | every request → `credmgr verify`, `audit.*` | yes |
| V19 | `audit/YYYY-MM.tip` | JSON `{lineCount, lastHash, hmac}` (`audit.rs:112-125`) | none | HMAC `audit-tip/<month>` | with V18 | yes |
| V20 | `backups/credmgr-backup-<unix>.enc` | §3.4 | archive version inside | backup passphrase AEAD | `maintenance.backup` (unbound vault) → `credmgr restore` | no |
| V21 | `archive/<sealedId>/node/`, `node.key`, `meta.json` | the node tree as sealed; key as V10; `{nodeId, sealedAt, hmac}` (`store/src/archive.rs:28-40`) | sealed record `v: 1` in V3 | HMAC + V3's signed `sealed` record | `node.seal` → `node.restore`, purge | yes |
| V22 | `archive/removed-entries/<node>/<eid>/entry.env`, `removed.json` | envelope; signed snapshot (`store/src/entry_archive.rs:36-70`) | none | HMAC `removed-entry/…` | `entry.remove` → `entry.undo` | yes |
| V23 | `archive/entry-history/<node>/<eid>/<gen>.env`, `<gen>.json` | envelope; signed snapshot (`store/src/rotation_history.rs`) | none | HMAC `rotation-history/…` | `entry.rotate`, field edits → `entry.undo`, `entry.history` | yes |
| V24 | `rotation-pending/{vault,state}/…`, `COMMIT` | staged files; JSON `{v, files[{…, sha256}]}` (`rotation.rs:94-102`) | `v` | SHA-256 per file in `COMMIT` | rotation, recovery, bind, (upgrade, §6) → `rotation::recover` at start | **refused while present** |
| V25 | `rekey-pending/<node>/` (`new.key`, `old.key`, `old.manifest`, `files/<i>`, `plan.sealed`) | transient (`brokerd/src/state/rekey.rs:637-655`) | plan sealed under RK | AEAD | `node.rekey` → its recovery | no |
| V26 | `move-pending/<eid>/` (`from.manifest`, `to.manifest`, `plan.sealed`) | transient (ADR-158) | plan sealed | AEAD | `entry.move` → its recovery | no |
| V27 | `orphan-destroy.pending` | JSON journal `{v, entries, archives}` sealed under RK (`paths.rs:213-217`, `destroy.rs:60-70`) | `v` | AEAD | `orphan.destroy` → its recovery | no |
| V28 | `run/broker.sock`, `run/rotation.lock` | socket; empty lock file | — | — | runtime | no |
| V30 | `registry.intent` | transient (ADR-196): JSON `{intent, hmac}`; the signed text is `{v, vaultGeneration, registrySha256, manifests{<node>: [{generation, manifestHmac}]}}` (`store/src/write_intent.rs`) | `v: 1` | HMAC `write-intent/v1` | a save that puts a manifest more than one generation ahead of V3 → unlock after a crash; builds up to 2.11.0 never open it | no; a backup levels the disk first, and the copy of §6.3 must too |
| V31 | `nodes/<id>/merge.env.prev` | the previous V15, kept while a new one is being committed (ADR-193) | as V15 | as V15: accepted only when its digest is the recorded one | a write of V15 → settled at load, re-key, rotation, seal and backup; older builds never open it | no; settled before a backup |

Inside V3, the documents with their own versions: the gate (`gate.twofa`, `v: 1`), each sealed record (`v: 1`). The
switchboard settings (ADR-155) and app preferences are fields of `global`'s policy in V3; tags and aliases are fields
of manifest rows (V16).

### 3.2 The state folder

| # | Path | Format | Marker | Auth | Writer → reader |
|---|---|---|---|---|---|
| S1 | `vaultGeneration.counter` | JSON `{value, hmac}` (`store/src/generation.rs:37-111`) | none | HMAC `generation-counter/vaultGeneration` | persist (after the registry) → unlock. **One per state folder, not per vault** (`generation.rs:61-63`) |
| S2 | `restore-accept.marker` | JSON marker carrying a restore ticket (`restore_marker.rs:33-60`) | `v: 1` | ticket HMAC under RK | `credmgr restore` → first unlock (consumed) |
| S3 | `se/presence.key.json` | the presence key's opaque blob and public point (`keystore/src/presence_client.rs:23-66`) | — | — (device-bound blob) | CLI, desktop shell |
| S4 | `machine/lock.key` | 32 raw bytes, 0600 (`keystore/src/machine_lock.rs:156-300`) | — | — | bind → every passphrase check of a bound vault |
| S5 | `machine/lock.key.provenance.json` | `{v, keyId, bornExcluded}` (`machine_lock.rs:653-683`) | `v: 1` | — | key creation → `keystore.status` |
| S6 | `machine/vaults/<vault id>.json` | bind record `{v, vaultId, vault, preBindPublicKeys, pending, detachedNoticed?}` (`brokerd/src/state/machine_lock.rs:179-199`) | `v` | — | bind, unbind → machine-lock checks |
| S7 | `machine/retired/<key id>.key` | a replaced device key (`machine_lock.rs:723-731`) | — | — | ADR-174 O-2 |
| S8 | `backups/<vault id>/credmgr-backup-<unix>.enc` | as V20 (`brokerd/src/state/machine_lock.rs:773-781`) | — | — | `maintenance.backup` for a bound vault |
| S9 | `keystore/*.swcounter`, `*.secounter` | never written by any release (no caller, `29` §2.1) | — | — | deleted with the methods (`29` R17) |

Outside both folders and **not** part of the vault format: the diagnostic logs (`credmgrd.log`, `desktop.log` in the
log folder, ADR-159), and the agent client configuration files the CLI and the app write into other programs'
folders (ADR-142), and the desktop shell's update state file (`34_UPDATE_AND_SELF_INTEGRITY.md` §3.6), which is the
shell's own file outside the vault and state folders and explicitly out of scope of the vault format. Held only in
memory, never on disk: session tokens; agent tokens **up to format 2** (`brokerd/src/token.rs:133-150`: a restart
revokes them) — from format 3 each token is **durable**: its hash and record are in the registry's signed
`agentTokens` and `agentTokenTombstones` (§3.3, `30_TOKENS_AND_AGENT_SCOPE.md` A-2), and only its `lastUsedAt` stays
in memory; approvals (`brokerd/src/state.rs:384`), presence challenges, elevations; waiting `access.request`s
(`33_USE_WITHOUT_REVEAL.md` §4.3); `vault.status`'s `sealsEnding` and `sealsEnded` (ADR-180). Outside the vault format
but in the state folder from 2.0.0: the agent token files `agents/<public id>.token` (`30_TOKENS_AND_AGENT_SCOPE.md`
A-6), which hold bearers, are never in a backup, and are listed here so no one adds them to one.

### 3.3 Added by format 3 (§6.6)

| # | Path | Format |
|---|---|---|
| V29 | `vault.format` | JSON `{"format": 3, "writtenBy": "2.0.0"}` — the unauthenticated hint of §4 rule F2 |
| V6–V8 | the three root wraps | JSON wrap header version 2 (`29` R22–R23) |
| V3 | `registry.json` | `format: 3`; the `keystore` record (`29` R20); the signed `vaultId` (`29` R14a); `agentTokens` and `agentTokenTombstones` (`30_TOKENS_AND_AGENT_SCOPE.md` A-2); and, in Global's policy, the settings `vault.folderScope` and `vault.loginBinding` (`30` A-10, B-9) |
| V3 | `registry.json` (from `33_USE_WITHOUT_REVEAL.md` §7) | per-node `agentSecrets` in every `NodePolicy` (`"reveal"` \| `"use"`, a new key path and enum); `use` as a value in grant `scope` lists (node and entry grants, a new enum variant); `use` in an agent token's `caps` (a new enum variant in `agentTokens`); the setting `vault.newNodeAgentSecrets` in `global.policy.appPrefs` (a map, but a new key with its own value set: format-affecting by meaning, F4) |
| V3 | `registry.json`, **conditional** | `retiredRefHighWater` (`33` §2.4 R-12): format 3 only if number references (`cmref:#NNNN`) ship in 2.0.0, otherwise a later bump of its own. `auditSerialisedSince` (ADR-179, a new signed key path): format 3 if ADR-179 is built for 2.0.0, otherwise a later bump |
| V18 | `audit/YYYY-MM.log`, **conditional**, meaning only | ADR-179's `audit.gap_acknowledged` marker record (record type, tip and chain unchanged): a month holding a marker under a tip that covers it verifies as acknowledged, not clean. An **older** build knows no marker and would verify that same month as **clean**, so this change must ride a format bump that older builds refuse (F4, F5): format 3 if ADR-179 is built for 2.0.0, otherwise a later bump together with `auditSerialisedSince` |
| S10 | `vaults/<vault id>/vaultGeneration.counter` | S1's format, one per vault (`29` R16) |
| S11 | `vaults/<vault id>/upgrade/<from>-to-<to>-<unix>/` | the pre-upgrade copy, §6.3 |

**Not on disk, or not format-affecting** — listed so nobody adds a fixture or a snapshot entry for them: waiting
`access.request` records (memory only, `33` §4.3); the `entry.use` and `access.request` audit action strings (new
values of an existing record's `action` field, `33` §3.9, §4.3); ADR-179's third verification state and its `states`
answer (computed, never stored); ADR-180's `sealsEnding` and `sealsEnded` (memory only); the four new
`entry.create_batch` parameters of `35_IMPORT_FROM_OTHER_MANAGERS.md` (wire only); the `imp:<id>` and folder tags of
the import (values of the existing manifest `tags` field); the desktop shell's update state file (§3.2: outside the
vault and state folders, out of scope of the vault format).

Every state-folder path, old and new, is a method of `credmgr_paths::StatePaths` (`28_IPC_AND_PEER_IDENTITY.md §4.4`
P-0). The format-3 contents are assembled from the foundation documents (29, 30 and this one), the product design
`33_USE_WITHOUT_REVEAL.md` and, when built for 2.0.0, ADR-179; anything else that changes a §3 shape or meaning before
2.0.0 ships folds into format 3 under F4, and after it ships takes format 4.

### 3.4 The backup archive

`maintenance.backup` writes `salt(16) ‖ nonce(12) ‖ ChaCha20-Poly1305(Argon2id(backup passphrase), bundle)`
(`keystore/src/backup_passphrase.rs:55-83`); the bundle is repeated `u32 path length ‖ path ‖ u64 length ‖ bytes`
(`store/src/backup.rs:231-245`) holding the vault files, `_archive/manifest.json`
(`{"format":"credmgr-archive","version":2,"files":[…],"stateFiles":[…]}`) and `_state/restore.ticket`. The container
does not change in format 3: an archive holds a vault folder, and that folder carries its own format (V3, V29). A
format-3 build restores an archive of a format-1 or format-2 vault and the first unlock upgrades it (§6).

---

## 4. The format-version rules

**F1. One vault-format number.** `VAULT_FORMAT: u32` in `crates/store` (today's `REGISTRY_FORMAT`, renamed) is the
format of the whole vault: both folders, every file in §3. Its authoritative copy is `registry.json`'s `format`.
*Why there:* it is already authenticated by `registry.sig` and already checked before any other signed file is read
(`registry_file.rs:278-284`), so an older build stops there instead of reporting a tampered manifest.
*Rejected:* a separate signed `FORMAT` file (one more file to keep consistent with the registry, and the registry
would still need to be read first); a version per file only (the combinations multiply, and "is this vault
readable" has no single answer).

**F2. One unauthenticated hint.** `<vault>/vault.format` (V29) repeats the number for code that has no root key: the
lock screen and `vault.status`, `credmgr restore`, `rotation::recover`, `credmgr doctor` while locked. The hint can
only make a build **refuse**, never accept: a hint newer than the build refuses early; a missing, damaged or older
hint changes nothing and the registry decides. Forging it can deny service (as deleting the folder can) and cannot
make a vault open. `writtenBy` is the release that last upgraded the vault, for people and for T12, never for a
decision.

**F3. Per-artefact versions stay, and each vault format pins them.** `crates/store/src/format.rs` holds one table:
for each vault format, the per-artefact versions a reader of that format accepts and the one its writers write. For
format 3: envelope versions 1 and 2 (writes 2 for entries, 1 for notes); wrap header 2 (and an untagged
`root.wrap.se` v1, read only, `29` R25); `presence.enroll` 1; sealed record 1; gate document 1; pending sidecar 1;
`CMCK` 1; destroy journal 1; rotation commit 2 (§6.4); archive 2; ticket and marker 1; bind record 1; provenance 1;
registry `keystore` record 1 (`29` R20); agent-token record 1 (`30` A-2; its members are the record's shape, pinned
by the snapshot of §10.4); upgrade record `UPGRADE.json` 1.

**F4. When the number moves.** Every change to the **format snapshot** (§10.4) moves `VAULT_FORMAT` by one, together
with a fixture of the previous format and its upgrade step. The snapshot covers every serialised shape in §3, every
binary layout constant, every path, and every per-artefact version in F3. A change that moves no shape but changes a
meaning (ADR-067 changed what a manifest's `sha256` digests) also moves it; the reviewer decides that case, helped by
the watch-list rule (§10.4 rule C3). Examples from the 2.0.0 designs (§3.3): a new enum variant in a serialised list
moves it (`use` in grant scopes and token `caps`); a new key in a map moves it when the key has a meaning of its own
(`vault.newNodeAgentSecrets` in `appPrefs`); a new record kind whose bytes an older build accepts but reads wrongly
moves it (ADR-179's `audit.gap_acknowledged`: an older build would verify an acknowledged month as clean). What does
not move it: state held only in memory, values computed at read time, wire-only parameters, and new values of a field
whose readers already treat it as free text (an audit `action`, a manifest tag).
*Recommended:* strict, one number, every change. *Why:* an older build that reads a newer document drops what it does
not know on its next write (§2), so an "additive, compatible" change is lossy in exactly the direction nobody tests.
*Rejected:* major/minor numbers with "a reader tolerates a newer minor": it would let an older build open a newer
vault and silently remove the newer state, which is the downgrade F7 forbids.

**F5. A newer vault.** A build whose `VAULT_FORMAT` is lower than the vault's refuses with the new wire error
**`vault_format_unsupported`** `{component, found, supported, minRelease?}`, message "this vault was written by a
newer CredMgr (vault format N); this build reads up to M — install a newer CredMgr". It writes **nothing** (no audit
record, no counter, no tray scan), does not count the attempt in the guessing back-off, and keeps the root key no
longer than the check. The same error, with the component named, answers a newer per-artefact version (a wrap
header `v`, an envelope byte, an unknown backend name). `component` is a path relative to the vault folder (V-numbers
are documentation, not wire values).

**F6. An older vault.** A build reads every format in its window (F8) and upgrades it at the moment §6.1 fixes. It never
writes an older format: every writer writes `VAULT_FORMAT`. Until the upgrade has run, the vault is open for nothing
that writes.

**F7. No downgrade.** No build converts a vault to an older format. The way back is the pre-upgrade copy (§6.3) or a
backup archive made before the upgrade, opened by the older build.

**F8. The window.** A `2.0.0` build opens and upgrades format 1 (alpha.6) and format 2 (every vault written by beta.1,
the rc.2 line and rc.3). For the life of `2.x`, a build keeps reading every format any published release since alpha.6
has written; dropping one needs an ADR and one release that warns first.

---

## 5. Release history of the format

Reconstructed from the ADRs and `v2/CHANGELOG.md`, checked against the code where a file and line are given. The
registry's `format` is the only thing a vault says about itself, so vaults inside one row cannot be told apart, and
the fixtures (§8.1) are built per row, by feature, not per version string. "Additive" means older documents still
verify; it does not mean an older build keeps the change (§2).

| Release (date) | `format` written | Format-affecting changes, per ADR | Evidence |
|---|---|---|---|
| `2.0.0-alpha.6` (2026-09-24, first packaged) | none (reads as 1) | baseline: envelope v1; registry without `format`; plain 76-byte pass wrap; 60-byte recovery wrap; node keys; manifest without `hasTotp`, `aliases`, `tags`, `mergeSha256`; audit log and tip; counter S1 (ADR-024, -039, -061, -063) | `alpha6_golden.rs`; `ALPHA6_V1_ENVELOPE_HEX` |
| `2.0.0-beta.1` (2026-09-24 → 2026-10-31; public 2026-11-01) | **2** | ADR-066 `workdirs`; ADR-067 a manifest's `sha256` now digests the sealed envelope (meaning change); ADR-069 pending tray V13; ADR-076 rotation stage V24 and `run/rotation.lock`; ADR-077 audit `actor` is a public session id; ADR-078 envelope v2 and manifest `hasTotp`; ADR-079 `format: 2`, `sealed` records, `keys/cold/orphan.key`, the orphan node at init; ADR-083/-085 policy semantics | `registry_file.rs:22-29`; `envelope.rs:56-61`; `manifest.rs:41-59`; `cold.rs:50-63` |
| `2.0.0-beta.2`, `2.0.0-rc.1` | — | never released; earlier names of the rc.2 line (`CHANGELOG.md:95`). Builds stamped with these strings between 2026-11-01 and 2026-11-20 may exist on a developer's machine and are covered by the rc.2 row's fixture states | `CHANGELOG.md:95` |
| `2.0.0-rc.2` (2026-11-01 → 2026-11-20; local, unsigned, never published) | 2 | ADR-098 `presence.enroll`, `root.wrap.se` v1, S3; ADR-112 complete archive v2; ADR-121 manifest `aliases`; ADR-130 V25; ADR-131 V27; ADR-135 node gates in `gate`; ADR-140 `securityLevel`; ADR-148 `root.wrap.se` `tag`, registry `presenceKeys` and `deviceWraps`, the archive's restore ticket and S2; ADR-150 `revealConfirm`; ADR-155 `appPrefs`, `settingsHistory`; ADR-158 V26; ADR-162 App Store folder locations; ADR-165 `CMMLOCK1` pass wrap, V2, S4, S6, S8, archives carrying the pass wrap unsealed; ADR-167 manifest `tags`; ADR-168 V15 and `mergeSha256`; ADR-172 grant target `kind: "entry"` | `presence_file.rs:141-164`; `registry_file.rs:156-164`; `core/src/registry.rs:207-227`, `:330-337`; `manifest.rs:60-75`, `:115-119`; `keystore/src/machine_lock.rs:1-47` |
| `2.0.0-rc.3` (2026-11-21 → 2026-11-27; local, unsigned) | 2 | ADR-174: a rotation re-keys every node key (content, not shape); machine lock O-2: S5 and S7. ADR-175: none | `machine_lock.rs:653-731`; CHANGELOG rc.3 section |
| `2.9.0` (2026-11-28 → 2026-12-14; unsigned; was `2.0.0-rc.4`, ADR-190) | 2 | none: X07 keeps agent tokens in memory and X08's login binding is per process, both behind `brokerd/src/format3_seams.rs` until X17 (ADR-184); X09 (ADR-188) writes nothing | `format3_seams.rs`; `upgrade_fixtures.rs` (T12) |
| `2.9.1` (2026-12-15; unsigned; dependency patch) | 2 | none: only third-party crates in the desktop shell changed (cookie, url, pin-project-lite); no vault, wire or file format changed | `CHANGELOG.md` `[2.9.1]` |
| `2.10.0` (2026-12-23; unsigned) | 2 | none: turning the vault gate off (ADR-191) leaves the registry's `gate.twofa` absent, which every 2.x build already reads as "no gate" | `CHANGELOG.md` `[2.10.0]` |
| `2.11.0` (2026-12-23; unsigned) | 2 | none: `presence.recover` (ADR-192) leaves an empty presence-key list, which every 2.x build already reads as "none enrolled" | `CHANGELOG.md` `[2.11.0]` |
| `2.12.0` (2026-12-24; unsigned) | 2 | ADR-193: V15 shape 2, V31; ADR-196: V30. Older 2.x builds carry both untouched | `CHANGELOG.md` `[2.12.0]` |
| the release that ships X17 (planned; ADR-189) | **3** | §6.6: wrap header v2 (V6–V8), registry `keystore` record and `vaultId`, durable agent tokens (`30` A-2), the settings `vault.folderScope` and `vault.loginBinding`, V29, per-vault counter S10, `vault.id` for every vault, rotation commit v2; from `33`: per-node `agentSecrets`, `use` in grant scopes and in agent-token `caps`, `vault.newNodeAgentSecrets`; **if they ship in 2.0.0**: `retiredRefHighWater` (number references, `33` R-12) and ADR-179's `auditSerialisedSince` with the audit-log meaning change (else each takes a later bump of its own); plus whatever else lands before the release, folded into 3 if it lands before 3 ships | this document; `29`; `30`; `33` §7; ADR-179 |

The beta.1 → rc.3 rows share `format: 2` although an rc.3 vault holds state a beta.1 build would drop on its next
write (`presenceKeys`, `deviceWraps`, `tags`, `mergeSha256`) or misread (a `CMMLOCK1` pass wrap reads as a wrong
passphrase). Format 3 ends that: the upgrade normalises every format-2 shape, and from then on F4 applies.

---

## 6. The upgrade procedure

### 6.1 When it runs

**U1.** The upgrade runs **inside `credmgrd`, at the first moment it holds a root key verified against the registry and
is allowed to write**: at the end of a full unlock (after the vault's second factor, when one is enrolled), or before
the commit of an operation that opens the root key while the vault stays locked and then writes (`vault.gate_recover`,
ADR-064; a locked approval decision, ADR-088; `vault.recover`, ADR-163). It runs before anything else is written and
before the hot key set is installed. It never runs between a correct passphrase and the second factor.

*Recommended:* automatic, at that moment. *Why:* the upgrade needs only the root key; a build of format N may not
write a format N-1 vault (F6), so a vault left un-upgraded could be read but not changed, and every operation would
need a "not yet" branch. `vault.gate_recover` must be able to upgrade because it is the door for an owner who can no
longer pass the second factor. *Rejected:* an explicit `credmgr upgrade` as the only path (one more step everyone must
remember, and a vault that half-works until they do); upgrading on the passphrase alone before the second factor (a
write before the gate passes).

**U2.** `credmgr upgrade --check` (key-free) prints the vault's format (the hint, and "unknown until unlock" when there
is none), this build's `VAULT_FORMAT`, and what the next unlock will do. `vault.status` (no login needed) carries
`format` and `upgradePending` from the hint, so the app's lock screen can say "this vault will be upgraded when you
unlock it; a copy is kept" before the passphrase is asked.

### 6.2 Preconditions

**U3.** The upgrade refuses to start, and the unlock fails with the reason, when any of these holds: a journal of an
interrupted operation is still on disk (V24–V27) after the recoveries that already run at start and load
(`brokerd/src/main.rs:160-196`, `housekeep_after_load`, `finish_interrupted_destroy`); the vault's exclusive lock
(`VaultLock`) cannot be taken; the registry's `format` is outside the window (F8); the state folder cannot be
written. Each refusal changes nothing.

### 6.3 The copy kept before upgrading

**U4.** Before staging anything, the broker copies the vault folder, byte for byte, to
`<state>/vaults/<vault id>/upgrade/<from>-to-<to>-<unix>/vault/` — every regular file under V1–V23 and V29, the
same selection a backup makes (ADR-112), never `run/`, `backups/` or a journal — and writes beside it `UPGRADE.json`:

```json
{
  "v": 1,
  "from": 2,
  "to": 3,
  "at": 1764201600,
  "generation": 4172,
  "registrySha256": "<hex>",
  "files": 812
}
```

then `COMPLETE` (empty) last, each fsynced, the directories fsynced. **No restore ticket is stored** (changed in review,
2026-11-27): the first draft kept one here so that U12 could write a restore marker, but a ticket in the clear lets
any same-account process write a marker that older builds accept silently; the way back (U12) works without one.
*Why a plain copy and not a backup archive:* an archive is encrypted to a backup passphrase (ADR-054) the owner does
not type at unlock; the vault folder's files are already ciphertext and signed metadata, so a copy is exactly as
protected as the folder it copies. *Why the state folder:* a copy inside the vault folder would travel with every
sync or copy of it, as in-folder archives did before ADR-165's review moved them (`brokerd/src/state/machine_lock.rs:765-781`).

**U5.** A copy directory without `COMPLETE` is debris and is deleted the next time an upgrade starts. Retention
(rewritten in review, 2026-11-27, because a copy is a complete old vault that **keeps opening with the passphrase it
was made under**): the broker keeps **only the newest** complete copy per vault, and deletes it (durably, the
directory removed) at the first of: **30 days** after the upgrade (checked at unlock and on the auto-lock tick); a
**passphrase change**, a **root rotation** or a **recovery-code unlock** of that vault, in the same commit (a
passphrase changed because it leaked must not keep opening a copy); a machine-lock **unbind**. Each deletion is
audited (`vault.upgrade_copy_removed {reason}`). `credmgr upgrade --list` and `--prune` show and remove copies earlier
(broker stopped, U12's check); `keystore.status` and the Security panel show that a copy exists, its age and the
sentence "an old copy of your vault from before the upgrade; anyone with your old passphrase and access to this Mac
could restore it".

### 6.4 The journal

**U6.** Every file the upgrade changes is staged through the root-rotation journal (`store/src/rotation.rs`): vault
files under `rotation-pending/vault/`, state files under `rotation-pending/state/`, then one `COMMIT`, then the
roll-forward. No new crash-recovery code is written. `COMMIT` becomes version 2 with two added members,
`"kind": "upgrade" | "rotation" | "bind" | "recovery"` and `"vaultFormat": <N>`. `rotation::recover` (key-free) MUST
refuse, with `vault_format_unsupported` and without moving a file, a committed stage whose `vaultFormat` is higher than
the build's. **An older build refuses a version-2 commit record** (corrected in review: `rotation.rs:436-438` rejects
any `v` other than 1 with "unknown rotation commit version"); its broker logs `recovery result=error`, moves nothing,
keeps running (`brokerd/src/main.rs:167-194`), and its unlock reports the failure. The committed stage stays on disk
until a format-3 build rolls it forward. That is the safe outcome, and it is F5's case, not damage.

**U7.** The new registry, the hint (V29), the per-vault counter (S10) **and the shared counter S1** are in the same
commit, so the format number, the hint and the counters flip together. The registry's `vaultGeneration` is the old
one plus one; S10 and S1 hold the same value. Advancing S1 (changed in review, 2026-11-27; the first draft left it at
`G` on purpose) makes the pre-upgrade copy **older than this machine's counter for every build**, so neither an older
build nor a newer one opens a reverted copy without a deliberate owner act (U12). S1 is written only when it verified
under this vault's root key at the unlock (it belonged to this vault); afterwards it is never written again, and
format-3 builds read S10 only.

### 6.5 Power loss at each step

| Step | Crash after this step | State at the next start | What happens |
|---|---|---|---|
| U3 checks | nothing written | vault as it was | the next unlock starts again |
| U4 copy, before `COMPLETE` | a partial copy | vault untouched | the partial copy is deleted (U5); start again |
| audit `vault.upgrade_begin {from, to, copy}` appended | log one record longer | vault untouched | a later `vault.upgrade_begin` follows; harmless |
| staging under `rotation-pending/` | a stage with no `COMMIT` | vault untouched | `rotation::recover` deletes the stage at start (`Recovery::DiscardedStage`); start again |
| `COMMIT` written and made durable | **point of no return** | committed stage | `rotation::recover` rolls forward at start, key-free; the vault is format 3 |
| roll-forward, part done | some files moved | committed stage | the same roll-forward finishes it (it is idempotent, `rotation.rs:22-31`) |
| stage removed | format 3, no `vault.upgraded` record | upgraded vault | at the next unlock, a `vault.upgrade_begin` with no matching `vault.upgraded` is completed by appending `vault.upgraded {recovered: true}` |

**U8.** At every instant the vault opens with the old format or the new one, never a mixture: the only multi-file
replacement is the journal's, whose invariant this is (`rotation.rs:11-13`).

### 6.6 Worked example: format 2 → 3, the keystore field in the wrap files

Input: a format-2 vault (beta.1 to rc.3) just unlocked with a verified root key `RK`, `vaultGeneration = G`.

1. **Preconditions** (U3). Take `VaultLock`.
2. **Identity.** If `vault.id` is missing or invalid, choose a random 16-byte id (the code of
   `brokerd/src/state/machine_lock.rs:428-438`) and stage `vault.id`.
3. **Copy** (U4) to `<state>/vaults/<id>/upgrade/2-to-3-<unix>/`.
4. **`keys/root.wrap.pass` → v2.** `body` = the current bytes, unchanged. `lock` from `machine_lock::classify`:
   `Plain` → `null`; `Sealed { key_id }` → `{"backend":"file","keyId":"<hex key_id>","scheme":"cmmlock1"}`;
   `Damaged` → refuse (it cannot be, after a successful passphrase unlock, unless the file changed since; refusing
   is the safe answer). `keystore: "software"`, `scheme: "argon2id-m262144-t3-p4/chacha20poly1305"`, `createdAt` = now,
   `tag` per `29` R23 under `RK`.
5. **`keys/root.wrap.recovery` → v2.** `body` = the current 60 bytes (they must parse,
   `RootRecoveryWrap::from_bytes`); `keystore: "none"`, `scheme: "hkdf-sha512/chacha20poly1305"`, `lock: null`, tagged
   under `RK`. The recovery code is not needed and not asked for.
6. **`keys/root.wrap.se`.** Absent → nothing. Present and its v1 `tag` verifies under `RK` (`WrapAuth::Valid`,
   `presence_file.rs:201-214`) → v2: `sealed` renamed `body`, `kind: "device"`,
   `scheme: "p256-ecies-hkdf-sha256/chacha20poly1305"`, re-tagged per `29` R23. Untagged (written before ADR-148) →
   left as v1, still unlocking, still refused by a rotation (ADR-148 P1-1). A tag that does not verify → left as v1
   and reported (`keystore_downgraded`), never re-tagged.
7. **Registry.** `format: 3`; `vaultGeneration: G + 1`; add `keystore` (`29` R20): `machineLock` from step 4's
   `lock` when this Mac's bind record (S6) names this vault id and the key id matches, else `null` with a warning;
   `deviceWrap` set only for a wrap converted in step 6; `anchor: null` (no anchor exists before format 3);
   `vaultId` = the id of step 2 (`29` R14a); `agentTokens: []` and `agentTokenTombstones: []` (`30` A-2; rc.3's
   memory-only tokens die at the restart that installs 2.0.0, as before); `vault.folderScope = "scope"` written
   explicitly into Global's policy so upgraded vaults keep today's folder behaviour (`30` A-10), and
   `vault.loginBinding = "standard"`. Every format-2 field is carried as it is; no manifest changes, so the
   cross-bindings (`manifests`) are unchanged.
8. **Counters.** Stage `<state>/vaults/<id>/vaultGeneration.counter` = `G + 1` under the existing label, and stage S1
   = `G + 1` (U7). The staged file's parent directory is created first if missing (creating a directory is idempotent
   and is not part of the commit).
9. **Hint.** Stage `vault.format` = `{"format":3,"writtenBy":"<this release>"}`.
10. **Commit** (U6, `kind: "upgrade"`, `vaultFormat: 3`), after `vault.upgrade_begin`; roll forward; append
    `vault.upgraded {from: 2, to: 3, copy: "<dir name>", files: <n>}`.
11. **After.** `29` R21's comparison runs against the record just written, and the unlock completes as usual.

A format-1 (alpha.6) vault takes the same steps with one addition before step 4: the registry gains `format` and the
format-2 defaults (`sealed: {}`, the orphan node and its cold key as ADR-079's first-seal path creates them). That
path exists today for a vault with no orphan node; the upgrade calls it rather than re-implementing it.

### 6.7 Interactions

**U9. Root rotation, passphrase change, recovery, bind and unbind** write v2 wraps and format 3 after this lands (`29`
R26). On a format-2 vault none of them can run before the upgrade, because U1 puts the upgrade first.
`vault.recover` on a format-2 vault: upgrade first (its own commit), then the recovery's rotation.

**U10. Machine lock.** The sealed body is carried unchanged; no device key is read beyond what the unlock already did.
A bound vault unlocked by its recovery code on another Mac upgrades (no device key needed) and then the recovery
moves the lock to that Mac, as ADR-165 rule 4 says.

**U11. Sealed and orphaned nodes.** `archive/<id>/`, the sealed records, the orphan cold key and the orphan's
envelopes are copied (U4) and otherwise untouched. A seal's 7-day window is measured from `sealedAt`, which the
upgrade does not change.

**U12. The way back: `credmgr upgrade --revert <copy>`.** Key-free, refused while a broker answers on the vault's
socket (the check of ADR-166, `restore_refusal`). It moves the current vault folder aside to `<vault>.upgraded-<unix>`
(never deletes it), copies the copy's `vault/` back, and moves S10 **and S1** into the set-aside folder, so the
reverted vault has **no** rollback counter. It writes no restore marker (U4 keeps no ticket). Then:

- **an older build** (alpha.6 to rc.3) refuses the vault ("the vault's rollback counter is missing") until the owner
  starts its broker once with `CREDMGR_ACCEPT_MISSING_ROLLBACK_COUNTER=1` — a deliberate act, which revert's output
  names;
- **a format-3 build** meets a format-2 registry with no counter and answers `rollback_refused` reason
  `counter_missing`, `confirmable: true`; the owner confirms at that unlock (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`
  R15), and the vault is upgraded again.

It prints what is lost: every write since the upgrade. **Why this shape** (review, security probe iv): the first
draft left S1 matching the copy and wrote a marker from a ticket in the clear, so any same-account process with the
broker stopped could run `--revert` and have the next unlock silently accept a vault from before revocations made
since the upgrade, on every build, and on an anchored machine the marker would also have re-anchored. Now revert is
still key-free (it is a recovery path), but nothing it produces is accepted without the owner.

**U13. Restore and rebuild.** `credmgr restore` of an archive made before the upgrade writes a format-1 or format-2
vault, upgraded at its first unlock. `credmgr doctor --rebuild-registry` writes the format of the vault it repairs
(from the hint, else 2) and never upgrades: it is the door for a vault that cannot be unlocked normally, and an
upgrade needs a verified registry. This changes `store/src/rebuild.rs:196-198`, which today raises a candidate to the
build's newest format.

---

## 7. Per-OS mapping

The format is the same bytes on every OS; only the default folder locations differ (`paths.rs:289-380`).

| Piece | macOS (Apple Silicon) — `2.0.0` | Linux — `2.1` | Windows — `2.1` |
|---|---|---|---|
| Registry `format` check | **`built`** (ADR-079) | same code, **`built`** | compiles; the platform is **`planned`** |
| Journal used by the upgrade | **`built`** (ADR-076) | same code, **`built`** | **`planned`**: since `97ae7d3` `atomic.rs`'s directory fsync and file modes are compile errors off Unix (`atomic.rs:49-50`, `:59-60`, `:164-167`), and become named refusals under `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`; the crash claims hold there only with the 2.1 port |
| Upgrade, copy, revert, hint, fixtures | **`planned`** | **`planned`** | **`planned`** |
| Fixture tests | **`planned`** (PR gate on macOS) | **`planned`** (PR gate on Linux; same fixtures) | **`planned`** (with X12) |

---

## 8. Security analysis

- **The copy (U4) is no longer a matched old pair** (review, 2026-11-27). The first draft argued "no new reach — that
  attacker can already copy the vault folder and S1 at any time". That holds only for an attacker who had access in
  the past; a kept copy plus an untouched S1 let an attacker who gains access **later** roll the vault back to the
  upgrade moment, silently. Now the upgrade advances S1 (U7), the copy holds no ticket (U4), and revert leaves no
  counter (U12), so a reverted copy is refused by every build until the owner deliberately accepts it (`29` R15 for
  format-3 builds, the environment variable for older ones).
- **The copy holds secrets at the vault folder's level**: ciphertext, signed metadata, the wraps (the passphrase wrap
  still sealed when bound). It **keeps opening with the passphrase and recovery code it was made under** — after the
  owner changes a leaked passphrase, the copy still opens with the leaked one. Hence U5: the copy is deleted in the
  commit of a passphrase change, root rotation, recovery or unbind, and after 30 days at the latest. It is in the
  state folder, beside the machine-lock key; the state folder must not be in a synced folder, which ADR-174 O-3
  already checks for the vault folder and which `keystore.bind` extends to the state folder in the same change. An
  unbound vault's copy is exactly as exposed as the vault folder itself to a Time Machine backup of the state folder.
- **The hint (V29) can only refuse** (F2): forging it denies service; it cannot make a vault open or skip a check.
- **Older builds** cannot be made to fail clearly as designed: any build up to rc.3 reads a v2 pass wrap as a plain one
  and reports `wrong_passphrase` (`29` §6; confirmed in review, `keystore/src/machine_lock.rs:120-131` sends every
  non-`CMMLOCK1` file to the Argon2id open), and counts it in its own in-memory back-off. By reading, they write
  nothing on that path (every `audit::append` takes the root key, which a failed unlock never has,
  `brokerd/src/server.rs:108`, `:354`, `:879`) — **unverified by a test; check before building** with the release
  check of §10.2, which must compare the tree hash before and after an rc.3 unlock attempt. Nothing in an existing
  build can be changed to make it refuse more clearly. Mitigation, honestly bounded: release notes, `--check`, and the app bundles its own matching binaries.
  The public build affected is beta.1 (public 2026-11-01); rc.2 and rc.3 were never published. One design option
  would make older builds refuse at the registry's format check instead — keep a v1 copy of the pass wrap at
  `keys/root.wrap.pass` and put the v2 file beside it — at the cost of writing two pass wraps until 2.1; the
  operator decides (§12 Q-5).
- **An attacker cannot force an upgrade**: it needs a verified root key and the second factor (U1). A forced
  **revert** needs a stopped broker and same-user write access, and since U7/U12 its result is refused until the owner
  accepts it.
- **Downgrade by an older build's rewrite** (the gap of §2) closes for format 3 onward: an older build refuses at the
  registry check before it can write (F5), for every build from beta.1 on; alpha.6 has no check and stays a
  documented hazard.

---

## 9. Compatibility and migration

- **Wire.** New error `vault_format_unsupported` (F5), added by this document; `vault.status` gains `format` and
  `upgradePending`; `RegistryFormatTooNew` stops surfacing as `internal`. With `29`'s `rollback_refused` (added by
  `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md §6`), the wire error count goes from 28 to **30**; no other foundation or
  product-set document adds one.
- **Platforms.** The journal and the copy rely on `store/src/atomic.rs`, which follows the one fail-closed rule
  (`32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1`): on Windows before 2.1 it refuses, it never pretends to fsync.
- **CLI.** `credmgr upgrade --check | --list | --prune | --revert <copy>` (one command, key-free, refused beside a
  running broker except `--check`).
- **Audit.** Two new actions, `vault.upgrade_begin` and `vault.upgraded`, recording formats and the copy's directory
  name, never a path with the user name (the broker's rule for printed paths, `brokerd/src/main.rs:190-191`).
- **Scripts.** `scripts/emergency-decrypt.mjs` reads v1 and v2 `root.wrap.recovery` (`29` §6).
- **Corpus.** `03_DATA_MODEL.md` points to §3 here for the on-disk reference instead of keeping its own; `02_ARCHITECTURE.md §7`
  is replaced by a pointer and the tree diagram regenerated from §3.

---

## 10. Test plan

Gates: **local-fast** (pre-push), **PR** (GitHub pull-request gate), **release** (the release runbook,
`21_RELEASE_AND_INTEGRITY.md §8`).

### 10.1 Fixture vaults (T12)

**T-F1. One fixture per row of §5** that has a vault: `alpha6`, `beta1`, `rc2`, `rc3`, and from `2.0.0` on, one per
format. Each lives in `v2/fixtures/vaults/<name>/` with `vault/`, `state/` and `FIXTURE.toml`.

**T-F2. Made by a script from the tagged build, never by hand:** `v2/scripts/make-vault-fixture.sh <tag> <scenario>`
adds a git worktree at the tag, builds `credmgr` and `credmgrd` with that tree's own toolchain file and
`cargo build --locked --release`, starts the broker on empty temporary vault and state folders, runs
`v2/fixtures/scenarios/<name>.sh` (only commands that release had), stops it, and copies the two folders (without
`run/` and logs). Salts, keys and nonces are random, so the bytes differ between runs; what is reproducible is the
inventory, which `FIXTURE.toml` records and a test checks. The committed bytes are the canonical copy and are not
regenerated by the test suite (the rule `alpha6_golden.rs` states for its constants).

**T-F3. No real secret, ever.** Every value is generated by the scenario from a counter
(`fx-<release>-<n>-not-a-secret`), the passphrase is `fixture passphrase, not a secret`, the TOTP seed and the
recovery code are the ones the scenario produced, written in `FIXTURE.toml` in clear because they protect nothing. The
fixture directories pass `secret-scan.sh`; a `REVIEW` hit on a hex HMAC or the fixture recovery code is resolved by
the scanner's allow-list with the fixture path, never by weakening a pattern.

**T-F4. Scenario coverage, per release, of what that release could write:** a multi-field entry (v2 envelope, from
beta.1), a single-value entry (v1), a note, a removed entry inside its window, a rotated entry with history, a node
sealed inside its 7-day window, a pending (locked-write) entry, the vault gate enrolled, a node gate (rc.2+), aliases
and tags (rc.2+), merge memory (rc.2+), an entry grant (rc.2+), the machine lock bound, file tier (rc.2+; S4 and S6 are
part of the fixture), a Touch ID wrap and presence key **only where the unattended test helper exists** (macOS
fixtures; otherwise recorded as absent).

**T-F5. Size.** Each fixture at most 256 KiB on disk; all fixtures together at most 2 MiB (the repository's lean
rule). The scenario uses few entries; the Argon2id cost is a runtime cost, not a size.

### 10.2 Tests

| Test (file) | Asserts | Gate |
|---|---|---|
| `brokerd/tests/upgrade.rs::each_fixture_opens_upgrades_and_reads_back` (one case per fixture) | with an injected clock at the fixture's creation time plus one day: the passphrase unlock succeeds, the vault is format 3, every expected entry reads back with its expected fields, the note, tags, aliases, gate, grant and sealed node are as recorded, the wraps are v2, `keystore` is recorded, S10 = G + 1, the copy exists with `COMPLETE`, the audit holds `vault.upgrade_begin` and `vault.upgraded` | PR |
| `…::a_second_unlock_does_nothing` | no new copy, no new commit, generation unchanged | PR |
| `…::crash_at_each_step_leaves_old_or_new` (fault injection at every row of §6.5, using the journal's existing `crash_after_staged`) | after restart: format 2 untouched, or format 3 complete; never a mixture | PR |
| `…::a_newer_vault_is_refused_and_nothing_is_written` (registry `format` = N + 1, and a hint = N + 1, separately) | `vault_format_unsupported`, tree hash before = after, back-off unchanged | PR |
| `…::gate_recover_upgrades_a_format_2_vault` | the last door works on an old vault | PR |
| `…::upgrade_waits_for_the_second_factor` | after the passphrase and before `gate_verify`, nothing is written | PR |
| `…::a_reverted_copy_is_refused_until_the_owner_accepts` (simulating the older reader with the format-2 load path: refused without the variable; the format-3 build answers `counter_missing`, `confirmable`, and re-upgrades after `acceptRollback`) | U7, U12, `29` R15 | PR |
| `…::the_upgrade_copy_is_deleted_by_a_passphrase_change_and_after_30_days` | U5 | PR |
| `…::upgrade_json_holds_no_ticket` | U4 | PR |
| `…::rotation_recover_refuses_a_newer_committed_stage` | U6 | PR |
| `store/tests/format_golden.rs` (extends `alpha6_golden.rs`) | pinned bytes of every JSON artefact family at format 2 and 3: registry (signed under `[3;32]`), wrap v1 and v2, `presence.enroll`, bind record, ticket, marker, commit v1 and v2 | local-fast, PR |
| `core/src/envelope.rs::an_rc3_version_2_envelope_still_opens_byte_for_byte` | a version-2 envelope produced once by the rc.3 code (node secret `[7;32]`, node `n_aaaaaaaa`, entry `e_bbbbbbbbbbbb`, a two-field document with generated values), pinned as `RC3_V2_ENVELOPE_HEX`; opens as `FieldDocument` with the expected fields | local-fast, PR |
| `store/tests/format_snapshot.rs` | §10.4 rule C1 | local-fast, PR |
| `cli/tests/emergency_decrypt.rs` | v1 and v2 recovery wraps both decrypt with the script | PR |
| release check: the previous release's binary against a fixture upgraded by this build | the expected refusal (`wrong_passphrase` for builds up to rc.3; `vault_format_unsupported` from 2.0.0 on) **and the vault and state trees' hashes unchanged by the attempt**, recorded in `RELEASE_VERIFICATION.md` | release |

### 10.3 What the fixtures cannot prove

Bytes from a release whose tag is not in this repository (alpha.6, beta.1 here) are made from the commit the
CHANGELOG names, once found (open question 3). A Touch ID wrap made by the production helper cannot be in a CI
fixture; the release check covers it by hand.

### 10.4 The CI rule: no format change without a bump and a fixture

**C1. The snapshot.** `store/tests/format_snapshot.rs` builds `v2/format/SNAPSHOT.json` from the code and compares it with
the committed file:
- every serialised on-disk type in §3, as the sorted list of JSON key paths and value kinds of one **maximal**
  instance (every `Option` set, every collection non-empty, every enum variant present). Each type provides
  `fn format_example() -> Self` (feature `test-utils`), written as a full struct literal: adding a field to the type
  does not compile until the example names it, and a grep test refuses `..Default::default()` in those functions;
- every binary layout constant (magic, version, lengths) from `core`, `keystore` and `store`, through one
  `pub const LAYOUT: &[LayoutEntry]` per module;
- every `VaultPaths` method's path for fixed arguments, and the state-folder paths;
- the per-artefact version table of F3 and `VAULT_FORMAT`.

**C2. The bump.** If `SNAPSHOT.json` differs, the test fails unless `VAULT_FORMAT` in the new snapshot is the old one
plus one **and** `v2/fixtures/vaults/` holds a fixture of the old format **and** `v2/format/CHANGES.md` has an entry for
the new number. Its message says all three.

**C3. The watch-list (approximate).** A meaning can change with no shape change (ADR-067). `scripts/format-impact.sh`,
run in the PR gate on the diff, fails when the change touches a watched file (`crates/store/src/**`,
`crates/core/src/{envelope,keys,recovery,cold,presence,fields,registry}.rs`,
`crates/keystore/src/{software,machine_lock,secure_enclave,backup_passphrase}.rs`) and neither `SNAPSHOT.json` changes
nor the pull request's description carries a `Format-Impact: none — <reason>` line. It is a prompt for a reviewer,
not proof; it says so in its own message.

---

## 11. Work breakdown

| Step | What | Rows | Size | Blocks |
|---|---|---|---|---|
| 1 | Accept §3 as the on-disk reference; `03_DATA_MODEL.md` and `02_ARCHITECTURE.md §7` replace their own lists with a pointer to it | M15 | S | — |
| 2 | `format.rs` (F1, F3), `VAULT_FORMAT` rename, `vault_format_unsupported` and its wiring (F5), `vault.status.format` from the hint | M09 | S | 4 |
| 3 | Fixture script, scenarios, `alpha6`/`beta1`/`rc2`/`rc3` fixtures, the v2 envelope vector, `format_golden.rs` | T12 | M | 4, R22 |
| 4 | The upgrade: U1–U13 with the 2 → 3 worked example, `credmgr upgrade`, commit v2 — together with `29` step 6 | M09, X06, T12 | M | 2.0.0 (R22) |
| 5 | `format_snapshot.rs`, `format_example()` per type, `format-impact.sh` in the PR gate | T12 | M | every later format change |

Steps 2, 3 and 5 can start now; step 4 waits for `29` steps 1–5.

---

## 12. Open questions for the operator

1. **Automatic upgrade at unlock.** *Recommendation:* yes (U1), with a copy kept and `--revert`. Alternative: only an
   explicit `credmgr upgrade`, which leaves a vault that cannot be written until the owner runs it.
2. **How long to keep the pre-upgrade copy?** It is a complete old vault that keeps opening with the passphrase it was
   made under. *Recommendation (changed in review):* only the newest copy, deleted after 30 days, or at once when you
   change your passphrase, rotate the root key, use the recovery code or unbind the machine lock (U5). Alternative
   (the first draft): the two newest until pruned by hand — a late-found problem keeps a way back, but a passphrase
   you changed because it leaked keeps opening an old copy of every secret.
3. **The alpha.6 and beta.1 commits.** Their tags are not in this clone. *Recommendation:* take them from the public
   repository's tags or the BUILD_LOG entries that name them, and record the commit in each `FIXTURE.toml`.
4. **The alpha.6 window.** *Recommendation:* keep reading format 1 in `2.x` (alpha.6 was packaged and handed out).
   Alternative: drop it at `2.0.0` with a release note; cheaper, but someone holding an alpha.6 vault would need an
   intermediate release to get across.
5. **What an older CredMgr says when it meets an upgraded vault.** As designed, beta.1 to rc.3 say "wrong passphrase"
   (and slow down further tries); nothing in those builds can be changed. *Recommendation:* accept it and say so in
   the release notes — the only public build affected is beta.1. Alternative: keep an old-style copy of the passphrase
   wrap beside the new one until 2.1, so older builds get as far as "integrity check failed, not opened" without
   counting a guess; cost: every passphrase change, rotation, bind and unbind writes two wrap files, and a second
   copy of the wrap to keep consistent.
6. **The way back after an upgrade (`credmgr upgrade --revert`) never re-opens silently** (decided in review,
   confirm). *Recommendation:* yes — a reverted vault opens only after you confirm at unlock in a new build, or start
   an older build's broker once with `CREDMGR_ACCEPT_MISSING_ROLLBACK_COUNTER=1` (U12). Cost: one deliberate step
   when you really do go back. If answered no: any program running as you can silently undo every change made since
   the upgrade, including revoked access.

---

## 13. Connections

| Document / ADR | Relation |
|---|---|
| `11_MIGRATION.md §1` | V1 → V2 stays out of scope; this covers V2 → V2 |
| `02_ARCHITECTURE.md §7` | its tree is already behind the code (`root.wrap.se` "written only by a backup test fixture", backups "excluding" notes and the archive, no `vault.id`, `presence.enroll`, `merge.env`, `.tip` files or the three pending journals); replaced by a pointer to §3 |
| `03_DATA_MODEL.md §2`, §7, §8, §9 | the registry, envelope, manifest and audit shapes; on-disk details move here |
| `04_CRYPTO_AND_KEYS.md §2`, §6, §7 | wraps, the counter (6a, which still calls K-9 open although ADR-156 closed it), backup |
| `13_TEST_PLAN.md §5`, §6, §10 | golden vectors, drift guards and CI gain the fixture tests and the snapshot rule |
| `21_RELEASE_AND_INTEGRITY.md §1`, §8 | `writtenBy` and the release check against the previous binary |
| `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` | the format-3 content |
| `34_UPDATE_AND_SELF_INTEGRITY.md` | an updater must not install a build older than the vault's format |
| `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | where the fixture tests run |
| ADR-024, ADR-039, ADR-054, ADR-063, ADR-067, ADR-076, ADR-078, ADR-079, ADR-112, ADR-148, ADR-165, ADR-166, ADR-176, ADR-177 | decisions this builds on |
| `OPEN_WORK_REGISTER.md` rows M09, M15, T12, X06 | the work this specifies |

---

## 14. Source

Read for this document (2026-11-27, `ab1b878`): `v2/crates/store/src/{paths,registry_file,manifest,generation,backup,restore_marker,rotation,audit,archive,entry_archive,rotation_history,presence_file,rebuild,atomic,error}.rs`,
`v2/crates/store/tests/alpha6_golden.rs`; `v2/crates/core/src/{envelope,registry,keys,recovery,cold,presence}.rs`;
`v2/crates/keystore/src/{machine_lock,software,backup_passphrase,presence_client,secure_enclave}.rs`;
`v2/crates/brokerd/src/{main,ops,protocol,state,token}.rs`, `state/{durable,machine_lock,tray,destroy,rekey,recover,rotate}.rs`;
`v2/CHANGELOG.md`; `v2/docs/{02,03,04,11,13,14,16,21}_*.md`, `v2/docs/PHASE8_AUDIT_REPORT.md` §4;
`OPEN_WORK_REGISTER.md` rows M09, M15, T12 and section B; `git tag` of this clone.

## Review record (2026-11-27)

| Challenged | Found | Changed |
|---|---|---|
| Citations (13 sampled at `97ae7d3`: `registry_file.rs:22-35`, `:247`, `:281-282`; `error.rs:71`, `:133`; `durable.rs:446-514`; `rebuild.rs:196-198`; `rotation.rs:67`, `:98-102`, `:436-438`; `restore_marker.rs:71-182`; `paths.rs:35`, `:210-212`, `:265-278`; `main.rs:156-196`) | All hold except U6: the commit record has no `deny_unknown_fields`, but `rotation.rs:436-438` rejects any version other than 1, so an older build does **not** roll a v2 commit forward | U6 corrected (an older broker logs an error, moves nothing, keeps running); this is the safer outcome |
| Agent tokens in the format (contradiction f) | §3.2 said agent tokens are memory-only; 30 makes them durable in the registry, which §3.3, F3 and §5 did not list | §3.2, §3.3, F3, §5 and §6.6 step 7 include `agentTokens`, `agentTokenTombstones`, `vaultId` and the two settings; the upgrade writes `vault.folderScope = scope` explicitly |
| The plain copy in the state folder (probe iv) | It keeps opening with the passphrase it was made under, so changing a leaked passphrase did not protect it; kept "until pruned" | U5: newest copy only, deleted after 30 days or in the commit of a passphrase change, rotation, recovery or unbind; shown in Security; Q-2 rewritten |
| `credmgr upgrade --revert` key-free, and the rollback argument | The argument "no new reach" fails for an attacker who gains access after the upgrade: S1 left at `G` plus a restore ticket in the clear in `UPGRADE.json` let any same-account process silently roll back to the upgrade moment on every build, and re-anchor on an anchored one | U4 stores no ticket; U7 advances S1 too; U12 leaves no counter and writes no marker; acceptance needs the owner (`29` R15) or the old build's variable; security text rewritten; Q-6 |
| An older binary meeting a newer vault must refuse and never write | Refusal is `wrong_passphrase` (confirmed in code); "never write" holds by reading (audit needs the root key) but is not tested | Marked unverified; the release check now compares tree hashes; an option that makes older builds refuse at the registry instead is Q-5 |
| Wire error codes (contradiction c) | Agreed with 29 (28 → 30) | §9 names who adds which and that no other document adds one |
| Fail-closed form (contradiction a) | §7 described today's Windows `atomic.rs` as silent no-ops; since `97ae7d3` they are compile errors | §7 updated; §9 points to `32` §3.1 |
| Paths of `<state>/vaults/<id>/` (contradiction b) | Not reflected in 28's crate | §3.3 points to `StatePaths` (28 §4.4 P-0) |
| Sizes | Steps: S, M, M, M (+ the copy retention, the new revert and confirmation tests) — L overall; T12 is M in the register, M09 has no size; the upgrade itself (step 4) is not an X row | Stated here; the foundation is bigger than X01–X09 suggest by this L |
| Reconciliation: format changes of the product designs (33, 35, ADR-179, ADR-180, 34) | §3.3, F4 and §5 listed only the foundation's format-3 content; the memory-only sentence of §3.2 did not say what stays in memory once tokens are durable; nothing said an older build would verify an ADR-179-acknowledged month as clean | §3.3: rows for `agentSecrets`, `use` in grant scopes and token `caps`, `vault.newNodeAgentSecrets`, the conditional `retiredRefHighWater` and `auditSerialisedSince`, and the V18 meaning change that must ride a bump older builds refuse; a "not on disk / not format-affecting" list; F4 examples; §5's 2.0.0 row; §3.2 states durable tokens (only `lastUsedAt` in memory) and the update state file as out of scope |
| Open questions | Q-1, Q-3, Q-4 stand; Q-2 sharpened; two decisions this review made need the operator | Q-5 and Q-6 added |
