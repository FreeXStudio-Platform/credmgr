<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Import from other password managers

`CredMgr V2` · register rows M10 (this document) and F34 (the build) · `2026-11-27`

> **Status.** **Nothing in this document is built.** CredMgr imports two shapes today: a `.env` file
> (`credmgr import`, `credmgr import-env`, the app's Import .env dialog) and its own JSON array
> (`credmgr import --format json`), both written through `entry.create_batch` or `entry.import_env`
> into one existing node (`11_MIGRATION.md §5`, ADR-073, ADR-122). The operator-only V1 copier
> (`tools/v1-to-v2/migrate.js`, ADR-097) shows the pattern this document generalises: plan, show,
> ask, then write and verify. **This document decides** that exports from 1Password (1PUX and CSV),
> Bitwarden (unencrypted JSON and CSV), Apple Passwords (CSV), KeePass/KeePassXC (XML and CSV) and any
> CSV with a column mapping are parsed **in the client** (the CLI process or the desktop shell's Rust
> process) by a new pure crate that the broker never links; that every import is a dry-run plan the
> owner confirms; that it lands in **a new project node per source vault**, never Global, with agents
> shut out by default; that it reuses `entry.create_batch` with additive, owner-only parameters (the
> broker op count does not change); and that the whole import is undone by one tag. **It leaves open**
> the operator questions in §11 (Bitwarden's password-protected export, KDBX, the app's file route, the 2.0.0
> scope). Windows and Linux are
> not promised for 2.0.0; nothing here depends on macOS except the file-chooser path in the app.

---

## Scope and non-goals

**In scope.** Reading the export files listed above; mapping them into CredMgr's model (nodes, entries,
free-text field labels, TOTP seeds, tags, expiry); the plan, confirmation, write, report and undo; the
CLI and app surfaces; security of handling a plaintext export; tests and a work breakdown.

**Non-goals.**

- **No export to other managers** (the reverse direction is a separate decision; `ADR-174` item 3 keeps
  plaintext export out).
- **No live connection to another manager** (no API, no browser extension, no account sign-in). Files
  only. No network access during an import, by construction (the importing processes link no network
  code; `17_AIRLOCK_AND_LLM.md §1`).
- **No attachments, no passkeys, no password history, no icons** (§4).
- **No KDBX (encrypted KeePass database) in 2.0.0** (§3.6, §11 Q2).
- **No change to V1 migration.** `tools/v1-to-v2/migrate.js` stays the V1 path (ADR-097, ADR-147).
- **No agent path.** Importing is the owner's act; no MCP tool, and the new parameters are refused to
  agent scopes (§6.4).

## Today in code

| Fact | Where |
|---|---|
| `credmgr import <file\|-> --node <id> [--format json\|env] [--json]` reads at most 4 MiB, at most 500 entries, and sends **one** `entry.create_batch` | `v2/crates/cli/src/main.rs:2994` (`cmd_import`), `:2981` (`IMPORT_MAX_BYTES`), `:2985` (`IMPORT_MAX_ENTRIES`), `:3068` (the call) |
| It warns that the source file still holds plaintext, and does nothing else about it | `v2/crates/cli/src/main.rs:3130` |
| The format is chosen by `--format`, else `.json` → JSON, else `.env` | `v2/crates/cli/src/import_json.rs:135` (`Format::choose`) |
| A JSON import item carries exactly `name, value, label, fields, entryType, sensitivity`; per field `label, value, type, masked` | `v2/crates/cli/src/import_json.rs:29` (`ITEM_KEYS`), `:37` (`FIELD_KEYS`) |
| `entry.create_batch`: 1–500 items, at most 64 MiB in all, every name checked before the first write, a part-way failure reported as `complete: false`; one audit record per request | `v2/crates/brokerd/src/ops.rs:96` (`BATCH_MAX`), `:4904`; `v2/crates/brokerd/src/entry_doc.rs:46` (`BATCH_MAX_BYTES`); ADR-073 |
| A batch item cannot carry tags, aliases, expiry or notes | `v2/crates/brokerd/src/ops.rs:4904`–`4990` (the item body is `CreateBody`), `v2/crates/brokerd/src/entry_doc.rs:201` |
| Tags are set by `entry.tag_set`, owner sessions only, 1–32 characters, at most 16 per entry | `v2/crates/brokerd/src/ops.rs:5153`; ADR-167 |
| Expiry by `entry.set_expiry`; aliases by `entry.alias` (at most 8) | `v2/crates/brokerd/src/ops.rs:4232`, `:5126`; ADR-156, ADR-121 |
| `entry.undo` reverses a removal or a field edit, not a creation; `entry.remove` puts an entry in a 7-day archive | `v2/crates/brokerd/src/ops.rs:5627`, `:5457`; ADR-027 |
| A field typed `totp-seed` is withheld from every reveal; only codes leave the broker | `v2/crates/brokerd/src/entry_doc.rs:536` (`is_seed`); `10_API_AND_MCP.md §3.2` |
| Entry names: at most 200 characters, unique canonically in a node (names and aliases); labels at most 200 characters; a field document at most 16 MiB | `v2/crates/brokerd/src/ops.rs:382` (`ENTRY_NAME_MAX`); `v2/crates/core/src/fields.rs:61` (`LABEL_MAX_CHARS`), `:64` (`ENTRY_DOC_MAX_BYTES`); ADR-084, ADR-121 |
| Node ids are `[a-z0-9][a-z0-9_-]{0,15}` (at most 16 bytes, the envelope header width; S29) as `node.create` validates them; `node.create` needs `admin` on the parent; depth is capped at 2 | `v2/crates/core/src/registry.rs:25`, `:36-50`; `v2/crates/brokerd/src/ops.rs:6229-6245`; ADR-079 |
| **But** an envelope header holds a node id of at most **16 bytes** and refuses a longer one (`NodeIdTooLong`) | `v2/crates/core/src/envelope.rs:95`, `:104-116` |
| Tags may hold letters and digits of any script and `- _ . : /`; anything else is refused, not replaced | `v2/crates/core/src/tags.rs:1-14`, `:45-70` |
| Tag writes are refused to `Origin::Agent` only; a project login (`Origin::Cli`) may set tags; the owner's login is `Origin::HumanUi` | `v2/crates/brokerd/src/ops/tags_ops.rs:55`; `v2/crates/brokerd/src/state.rs:778-786` |
| `entry.list` and `search` already filter by one tag | `v2/crates/brokerd/src/ops.rs:4120`, `:4508` |
| No MCP tool maps to `entry.create_batch` | `v2/crates/mcp/src/tools.rs:451-640` |
| The main workspace's `deny.toml` allows MIT, Apache-2.0, BSD-2/3, ISC, Unicode-3.0, Zlib, CC0-1.0, 0BSD and crates.io only; no ZIP, CSV, deflate or XML crate is in its `Cargo.lock` today | `v2/deny.toml` `[licenses]`, `[sources]`; `v2/Cargo.lock` |
| The app's Import .env dialog reads a chosen file **in the page** (File API, 4 MiB), asks the shell to parse it (`env_preview`), and holds the pairs in page state until the dialog closes | `v2/apps/desktop/src/design/logic/names.js:115` (`openImportDlg`), `:137` (`importLoadFile`); `v2/apps/desktop/src/design/screens/dlg-names.html:20`; `v2/apps/desktop/src-tauri/src/env_preview.rs:45` |
| The Mac App Store CLI cannot open a named file; it reads stdin | `v2/crates/cli/src/main.rs:228` (`mas_limit`); ADR-162 |
| The broker already tells whether a folder is in iCloud Drive, a CloudStorage provider or Dropbox | `v2/crates/brokerd/src/state/machine_lock.rs:927`; ADR-174 item 11 |

---

## 1. Where parsing happens

**Recommended: the client parses; the broker never sees the export file.** A new crate,
`credmgr-import` (in the main workspace, within ADR-178's 1.89 minimum and its 1.94.1 pinned toolchain,
`#![forbid(unsafe_code)]`, no I/O: it
takes bytes and returns a typed `ImportSet`), holds every format parser, the mapping to CredMgr's model
and the plan builder. The CLI and the desktop shell link it; **`credmgrd` does not** (a drift guard
reads `crates/brokerd/Cargo.toml`). The client sends the broker only what it already accepts:
`node.create`, `node.policy`, and `entry.create_batch` items.

Reasons:

1. **Hostile bytes stay out of the key-holding process.** A ZIP inflater, a CSV reader and an XML reader
   are exactly the code that has parser bugs; in the broker such a bug runs next to unwrapped node keys
   (A8 in `05_THREAT_MODEL.md §2`). In the CLI or the shell, the same bug reaches values the user just
   handed over in a plaintext file, and nothing else.
2. **"No client holds key material" still holds.** Clients already carry values on their way in (every
   `credmgr set`, every `.env` import); they never hold a node or root key, and this changes neither.
3. **One implementation for both surfaces.** The shell already links `credmgr-core` for the bulk parser
   (`fields_preview`); it links `credmgr-import` the same way, so the CLI and the app plan identically.

Rejected: a broker op that takes the file's bytes (`import.file {format, bytes}`) — it moves every parser
into `credmgrd`, grows the broker's attack surface for a rare owner action, and the broker would hold the
whole plaintext export in its memory. Rejected: parsing in the page (JavaScript) — values would live in
the webview's heap, and there would be a second implementation to keep in step.

**Dependencies `credmgr-import` needs**, checked on 2026-11-27 against `v2/deny.toml` (licences and crates.io
only) and against ADR-178's 1.89 floor (toolchains pinned at 1.94.1). None of them is in the main `Cargo.lock` today.

| Need | Candidate (docs.rs, 2026-11-27) | Licence | `rust-version` | Recommendation |
|---|---|---|---|---|
| CSV (RFC 4180, quoted newlines, a per-field cap) | `csv` 1.4.0 (+ `csv-core`, `itoa`, `ryu`, `serde_core`) | Unlicense OR MIT (passes: MIT is allowed) | 1.73 | **Hand-written reader in `credmgr-import`** (about 200 lines, one fuzz target): it must enforce a per-field byte cap *while* reading (§7.2), which is simplest in our own state machine; `csv` 1.4.0 is the accepted fallback |
| ZIP central directory + inflate (1PUX) | `zip` 9.8.2 | MIT | **1.89** | **Rejected**: its MSRV equals the 1.89 floor, so its next minor release is likely to pass it, and its default features pull AES, bzip2, deflate64, LZMA, PPMd, XZ and zstd; with defaults off it still brings `flate2` and `zlib-rs` |
| | `miniz_oxide` 0.9.1 (inflate only) | MIT OR Zlib OR Apache-2.0 | not stated in its manifest — **check before adding** | **Recommended** under a hand-written central-directory reader (stored and deflate members only, the §7.2 caps enforced while inflating into a bounded buffer) |
| XML pull parser (KeePass XML) | `quick-xml` 0.42.0, `default = []` | MIT | 1.86 | **Recommended** (1.86 is within the 1.89 floor); the importer refuses the file at the first `DOCTYPE` event, so entity handling is never reached; whether `quick-xml` would expand custom entities is therefore not relied on |
| JSON | `serde_json` | already in the tree | — | as is |

All three paths build within the 1.89 floor (`miniz_oxide`'s MSRV is to be confirmed before it is added). Each
addition gets one line in the ADR that accepts this document.

## 2. The flow

```text
choose file ─► detect format ─► (generic CSV: map columns) ─► PLAN (dry run, nothing written)
     ─► owner confirms ─► create node(s) ─► write in batches ─► tag, expiry ─► report
     ─► advise on the export file ─► (later, if wanted) undo by tag
```

### 2.1 Detect

By `--format` when given; else by content, never by extension alone: a ZIP whose central directory names
`export.data` and `export.attributes` is 1PUX; a JSON object with an `items` array is Bitwarden; a JSON
array is CredMgr's own JSON (today's behaviour); a document whose root element is `KeePassFile` is
KeePass XML; a CSV is identified by its header row against each known header set (§3), else it is
generic CSV and the mapping step runs; anything else falls back to today's `.env` rule. An ambiguous
match (two header sets fit) asks rather than guesses.

### 2.2 The plan

The plan is computed in the client, and for name checks against the vault by the broker's existing
dry-run machinery (§6.2). It holds no value. It shows:

- **Source**: format, file name, item counts by kind (logins, notes, cards, identities, SSH keys, other).
- **Node tree to be created**: one project per source vault (§4.1), with each node's id, label and
  `agentAccess: none`; or the existing node chosen with `--node`.
- **Entries**: per node, the count; for the first 50, name and field labels (no values); the
  disambiguated names (§4.2) marked.
- **Duplicates within the file**: groups of items whose names and every field value are identical
  (collapsed into one entry — the only merge an import does, by ADR-174 item 25's rule that only
  identical values merge); groups with the same title but different values (kept, names disambiguated).
- **Conflicts with the vault** (only when importing into an existing node): names already taken there,
  look-alike names (`entry.similar`'s rule, ADR-121), names in the review tray.
- **Not imported**, by reason and count, with item names (titles only): attachments, passkeys, password
  history entries, archived items (unless included), trashed items, items with no value at all,
  unsupported item kinds.
- **Warnings**: the file sits in a synced folder (§7.3); TOTP fields that did not parse; fields over the
  size limits; values that look like a TOTP seed but were not typed as one in the source.

Cross-node duplicates by value (the same password already in another node) are **not** computed during
the import: comparing values across the vault is the doctor's job inside the broker (ADR-161), and the
report ends with "Run Tidy up to find values that now appear in more than one place." No new
value-comparison path is built for import.

### 2.3 Confirm

CLI: the plan, then `Import 412 entries into 2 new projects? [y/N]` on a terminal; without a terminal,
nothing is written unless `--yes` is given; `--plan` prints the plan and exits 0 (the pattern of
`credmgr doctor --scan --apply`, ADR-169). App: the plan screen's **Import** button, disabled while any
blocking problem remains (an unmapped required column, a refused name).

### 2.4 Apply, and what a crash leaves

1. Create the planned nodes (`node.create`), then narrow each to `agentAccess: none` (`node.policy`; a
   narrowing needs no presence proof). A node created by a previous, interrupted run of the same import is
   reused (the import id is in its label, §4.1).
2. Write entries in batches of at most 500 items and 32 MiB (`entry.create_batch`, with the additive
   parameters of §6.2: `tags` including the import tag, `expiresAt`, `source`). Each batch is validated
   whole by the broker before its first write.
3. Report progress per batch.

**There is no cross-batch atomicity**, and none is built (a multi-batch commit would need a new
crash-recovery protocol in the broker for a rare action; ADR-169 §5 rejected the same for the doctor).
Instead every imported entry carries the tag `imp:<id>` (`<id>` = 8 hex characters of randomness chosen
when the plan is made, shown in the plan). **Resume**: running the same import again (the CLI re-reads
the file; the app keeps the parsed set until the dialog closes) lists `entry.list {node, tag: "imp:<id>"}`
in the target nodes and skips every planned entry whose name is already there with that tag; the plan
says "312 already imported by an interrupted run, 100 to go". **A file that changes between the plan and the
apply** cannot change what is written: the CLI and the shell apply exactly the parsed set the plan was made from
(held in memory under the plan id; the file is not read again), and the plan shows the file's SHA-256. A resume is a
**new** plan over whatever the file holds now; the plan shows both the earlier and the current hash when they
differ, and entries are skipped by name and import tag only, never assumed identical. **A crash inside one batch** is the
existing `entry.create_batch` behaviour: what was created is written through and reported with
`complete: false` (ADR-073).

### 2.5 Report

Counts created per node; entries collapsed as identical; names changed for uniqueness (old → new, names
only); what was not imported and why; TOTP seeds stored; the import tag; and the two next steps: check a
few entries, then deal with the export file (§7.3). `--json` gives the same as one object, never a value.

### 2.6 Undo the whole import

**Recommended: undo by the import tag, through existing ops.** `credmgr import --undo imp:<id>` (and an
**Undo this import** button on the report and in Settings › Operations for 7 days) lists the tagged
entries **in the nodes the import wrote to** (named in the report; the CLI asks for `--node` when the report is not
at hand) and nowhere else, shows the count, asks, then calls `entry.remove` for each — so each is in its 7-day
removal archive and can be brought back one by one with `entry.undo` / `entry.restore`. Nodes the import
created are left in place, empty, and the report offers to remove them with the existing node removal
(which has its own confirmation). Entries edited after the import are still removed (they carry the tag);
the confirmation says how many were changed since. No batch-remove op is added; the client loops, and a
failure part-way leaves the rest tagged for a second `--undo`.

**Can the tag be forged or removed to subvert undo?** Agents cannot write tags at all (`tags_ops.rs:55` refuses
`Origin::Agent`), and imported nodes start with `agentAccess: none`. A login (the owner's, or a project login, which
is `Origin::Cli`) can add or remove an `imp:` tag, exactly as it can remove an entry outright; so removing the tag
hides an entry from undo only for someone who could delete it anyway, and adding the tag to a pre-existing entry
makes undo move it to the 7-day archive (recoverable), which the confirmation's count and per-node list show. Undo is
a convenience, not a security control.

Rejected: a broker-side "import transaction" with its own undo record (new state the broker must keep and
recover for a rare action); the doctor's plan/apply (ADR-169 moves entries, it does not remove them).

## 3. The source formats

Every structural statement below is either verified against the vendor's documentation on 2026-11-27
(cited in §15) or marked **unconfirmed**. An unconfirmed statement is checked against a real export by
hand (§9.4) before that parser ships, and the fixture is corrected to match.

**Robustness rule, because much here is unconfirmed.** Every parser recognises a format by its exact structure
(a CSV by its exact header row, compared as the vendor writes it; a JSON or XML file by its required keys or root
element) and **refuses** a shape it does not recognise, naming the closest known format and the generic CSV route;
it never guesses a column's meaning from position. A column, key or value kind the parser does not know is not
dropped silently: it is imported as a plain field labelled with the source's own name (masked when the source marks
it hidden or concealed) and listed in the plan. Fixtures are synthetic (§9.1) and corrected from the counts and
differences recorded in the by-hand check of a real export made on the operator's machine, which is never
committed.

### 3.1 1Password — 1PUX

A ZIP archive (per account, `<account UUID>.1pux`) containing `export.attributes` (JSON: `version`,
`description`, `createdAt`), `export.data` (JSON) and `files/` (document items, attachments and custom
icons, each file name beginning with its `documentId`). `export.data` holds `accounts[]` → each with
`attrs` (`accountName`, `name`, `email`, `uuid`, `domain`, …) and `vaults[]` → each with `attrs` (`uuid`,
`name`, `desc`, `type` = `P` personal, `E` everyone/shared, `U` user-created) and `items[]`. An item has
`uuid` (unique within its vault), `favIndex` (0 = not a favourite), `createdAt` and `updatedAt` (Unix
seconds), `state` (`active` or `archived`), `categoryUuid` (the item type), `overview` (`title`, `url`,
`urls[]` of `{label, url}`, `tags`, `subtitle`) and `details`: `loginFields[]` (`value`, `name`,
`fieldType`/`type`, `designation` = `username` or `password`), `notesPlain` (Markdown), `sections[]`
(`title`, `name`, `fields[]` of `{title, id, value}` where `value` is a one-key object naming its kind,
e.g. `{"concealed": "…"}`), `passwordHistory[]` (`value`, `time`) and `documentAttributes` (`fileName`,
`documentId`, `decryptedSize`) linking an item to a file. *(Verified, 1Password "1PUX format" page.)*

**Unconfirmed:** the full list of section value kinds (expected: `string`, `concealed`, `url`, `email`,
`phone`, `date`, `monthYear`, `totp`, `address`, `creditCardNumber`, `creditCardType`, `menu`,
`reference`, `sshKey`, `file`); that a one-time password is a section field whose value is
`{"totp": "otpauth://…"}` or a bare base32 secret; how passkeys appear, if at all; whether trashed items
are exported (the page names only `active` and `archived`); the `categoryUuid` table.

### 3.2 1Password — CSV

Exports only Login and Password items, with the columns Title, Website, Username, Password, One-time
password, Favorite status, Archived status, Tags and Notes; custom fields, security questions, linked
items and linked apps are not exported. Passkeys can be exported only from 1Password's iOS and Android
apps. *(Verified, 1Password "Export your data" page.)* **Unconfirmed:** the exact header strings, the tag
separator, and the encoding of favourite and archived (expected `true`/`false`).

### 3.3 Bitwarden — unencrypted JSON, and CSV

**JSON** (individual): `{"encrypted": false, "folders": [{id, name}], "items": [...]}`; organisation:
`collections` (`id`, `organizationId`, `name`, `externalId`) in place of `folders`. An item: `id`,
`organizationId`, `folderId`, `type` (1 login, 2 secure note, 3 card, 4 identity), `reprompt` (0/1),
`name`, `notes`, `favorite`, `fields[]` (`name`, `value`, `type`), `login` (`uris[]` of `{match, uri}`,
`username`, `password`, `totp` — an `otpauth://` URI in the example), `collectionIds`, `passwordHistory[]`
(`lastUsedDate`, `password`), and per type an object `login`, `secureNote`, `card` or `identity`.
*(Verified, Bitwarden "Condition a Bitwarden .csv or .json" page.)* **Unconfirmed:** the type number for
SSH keys (expected 5, object `sshKey`); `fido2Credentials` inside `login` (passkey metadata; expected not
to include a usable private key in a plain export); `creationDate`, `revisionDate`, `deletedDate`; the
`card` and `identity` field names; the `fields[].type` table (expected 0 text, 1 hidden, 2 boolean,
3 linked).

**CSV** (individual): `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`;
organisation: `collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`.
Header names are case-sensitive; the CSV carries only logins and secure notes. *(Verified, same page.)*
**Unconfirmed:** how `fields` packs several custom fields into one cell (the vendor page's only example is one
field, `PIN: 1234`; expected `name: value` lines) and how several URIs are packed into `login_uri`. The parser
splits `fields` on line breaks and each line at the first `: `; a line without `: ` keeps the whole cell as one
field labelled `fields` and is listed in the plan, so no value is lost whichever packing is real.

**Password-protected JSON** is a JSON file whose vault data is encrypted under a key derived from an
export password with the account's KDF settings, stretched with HKDF; it can be imported into any account.
**Account-restricted** encrypted exports use the account's own key and can be re-imported only into the
account that made them. *(Verified, Bitwarden "Encrypted exports" page.)* **Unconfirmed:** the field names
of the password-protected file and the cipher (expected AES-256-CBC with HMAC-SHA256, PBKDF2-SHA256 or
Argon2id). **Not supported in 2.0.0** (§11 Q1); an account-restricted export can never be supported (only
Bitwarden holds its key). Detection says which it is and what to export instead.

### 3.4 Apple Passwords (and Safari) — CSV

Apple's guide confirms an export of one or all passwords to a CSV file, that Wi-Fi passwords, passwords
shared with a group the user did not create, and Sign in with Apple accounts are not exported, and that
the file is not encrypted and should be deleted after import. *(Verified, Apple "Export passwords" page.)*
**Unconfirmed:** the columns (expected `Title,URL,Username,Password,Notes,OTPAuth`, the last an
`otpauth://` URI) and whether passkeys or verification codes are included (expected: verification codes
as `OTPAuth`, passkeys not). The guide does not list them.

### 3.5 KeePassXC — CSV, and KeePass XML

**KeePassXC CSV**: ten columns, each quoted, in this order: `Group, Title, Username, Password, URL, Notes,
TOTP, Icon, Last Modified, Created`; `Group` is the full path joined with `/`; `TOTP` is the entry's TOTP
settings string as stored; timestamps are ISO 8601. *(Verified, KeePassXC source `CsvExporter.cpp`.)*
**Unconfirmed:** the format of the TOTP settings string (expected an `otpauth://` URI for current
databases); that custom attributes, attachments, tags and history are absent from the CSV (expected).

**KeePass XML** (the "KeePass XML (2.x)" export of KeePass 2, and KeePassXC's XML export where offered):
**unconfirmed in full**, expected: root `KeePassFile` → `Meta` (with `RecycleBinUUID`) → `Root` → nested
`Group` (`Name`, `UUID`, `Entry`…); an `Entry` has `UUID`, `Tags` (separated by `;` or `,`), `Times`
(`CreationTime`, `LastModificationTime`, `ExpiryTime`, `Expires`), `String` pairs (`Key`, `Value`, with
`Protected="True"` on secret values; standard keys `Title`, `UserName`, `Password`, `URL`, `Notes`; any
other key is a custom attribute; TOTP as `otp` holding an `otpauth://` URI, or the older `TOTP Seed` and
`TOTP Settings`), `Binary` references to attachments in `Meta/Binaries`, and `History` with earlier
copies of the entry. In an exported XML file the protected values are expected in plaintext; the parser
refuses a file in which a `Protected="True"` value is not plaintext (an inner-stream-encrypted XML taken
out of a KDBX), saying so.

### 3.6 KDBX (encrypted KeePass databases)

**Recommended: not in 2.0.0; import KeePass data through its XML or CSV export.** Reading KDBX means
asking the owner to type their KeePass master password (and key file) into CredMgr, and implementing or
linking AES-KDF and Argon2 key derivation, three ciphers (AES, ChaCha20, Twofish), gzip, the inner
stream cipher and the XML above. The maintained Rust parser (`keepass` crate, published from the
`keepass-rs` project, KDB/KDBX3/KDBX4 reading; latest seen 0.9.x on docs.rs, 2026-11-27) is a large tree
whose build within ADR-178's 1.89 floor and maintenance pace are **unconfirmed**. Its one benefit — no plaintext file on
disk — is real, and is the case for a later version in the shell's newer-toolchain workspace (§11 Q2).

### 3.7 Near-free once generic CSV exists

Each is a preset mapping for the generic CSV step, not a parser. **All column lists here are
unconfirmed** and are checked against a fresh export before the preset ships.

| Source | Expected header | Notes |
|---|---|---|
| Chrome (and other Chromium browsers) | `name,url,username,password,note` | no TOTP, no folders |
| Firefox | `"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"` | times in milliseconds; no notes, no TOTP |
| LastPass | `url,username,password,totp,extra,name,grouping,fav` | `grouping` is the folder; `extra` is the notes; secure notes appear with `url` `http://sn` |

### 3.8 Generic CSV with a column mapping

RFC 4180: comma separator (semicolon and tab offered), double-quote quoting with doubled quotes, line
breaks inside quoted cells, a header row required. The owner maps each column to one of: **name**,
**field** (with a label, by default the column header), **TOTP**, **notes**, **tags** (with a separator),
**folder** (path separator), **expiry** (with a date format), or **ignore**. A mapping must name exactly
one name column (or a rule: "first non-empty of these columns") and at least one field. The CLI takes the
mapping as `--map 'name=Title,field:username=User,field:password=Pass,totp=OTP,notes=Notes,folder=Group,ignore=Icon'`
(a column header on the right; `field:<label>=<header>`), and `--map-file <path>` for a saved mapping; the
app shows a table of headers with a chooser per column and the first three rows with every value masked.

## 4. Mapping into CredMgr's model

### 4.1 Which node

**Recommended default: one new project node per source vault**, at depth 1 under Global:

| Source | One project per |
|---|---|
| 1PUX | vault (`vaults[].attrs.name`); several accounts → `<account> · <vault>` |
| Bitwarden JSON/CSV | the individual vault ("personal") and each organisation collection |
| Apple, Chrome, Firefox, LastPass, generic CSV | the whole file |
| KeePass XML/CSV | the whole database |

Node id `imp-<id>` for the first (or only) node and `imp-<id>-<n>` for the n-th (n from 2), e.g. `imp-1a2b3c4d-12`:
at most 15 bytes, because an envelope header holds at most 16 bytes of node id (`envelope.rs:95`, `:104-116`), even
though `node.create` accepts 64 (an inconsistency in today's code, reported outside this document; a longer id would
be created and then fail at the first entry write). The source and vault name go in the label, `<Source> · <vault
name> (imported <date>)`, cut to the label limit. Each is created with `agentAccess: none` (§2.4): a personal password collection is not
an agent's business until the owner says so, and the owner widens it later like any node.

**Folders become tags, not nodes.** A node is an access boundary in CredMgr; a folder in another manager
is an organising label, and making every folder a node would invent hundreds of boundaries and sibling
sharing rules nobody chose. The folder path becomes one tag, `f:<path>` normalised by ADR-167's rule with `/`
between levels; every character ADR-167 does not allow (anything but letters, digits and `- _ . : /`) is replaced by
`-` first, since `normalise_tag` refuses rather than replaces (`tags.rs:45-70`); if longer than 32 characters, whole
leading path levels are dropped until it fits (`f:clients/acme`), and a single level still too long is cut at 32. No
ellipsis is written (it is not an allowed character). The plan lists any two folders whose tags collide. This is a
decision the operator should own (§11 Q6). Option `--folders subnodes` (and a plan toggle) makes each **top-level** folder
a depth-2 sub-node of the vault's project instead, deeper levels still as tags — the depth cap of 2 allows
no more, and the plan says that depth-2 siblings under one project share with each other.

**Never Global by default.** Every agent can read Global (rule R3 in `06_ACCESS_GRAPH.md §1`); importing a
password collection there would hand it to every connected agent. `--node global` is accepted only with a
second confirmation naming that consequence. Rejected: one node per folder (above); everything into one
"imported" node across vaults (merges what the source kept apart, e.g. a shared family vault and a work
vault).

### 4.2 Entry names

The source title, trimmed, control characters removed, cut to 200 characters. Uniqueness is CredMgr's
canonical rule per node (names and aliases, ADR-084, ADR-121). Same title, different content →
`<title> (<username>)`, then `<title> (2)`, `(3)`…; the plan lists every rename. An empty title → the URL's
host, else the username, else `untitled <n>`.

### 4.3 Field labels — the import convention

Labels stay free text (ADR-078, `08_FIELD_MODEL.md §2`); the product gains **no** predefined field name,
and nothing in the broker or the inference treats these labels specially beyond what it does for any
label. The importer uses one documented, lower-case convention so imported entries look alike and so the
existing inference (`08_FIELD_MODEL.md §6.1`, which reads `user`, `pass`, `key`, `token` in labels) types
them well:

| Source meaning | Label | Type sent | Masked |
|---|---|---|---|
| username / login / email designation | `username` | inferred (`username`) | no |
| password | `password` | `password` | yes |
| first URL | `url` | inferred (`url`) | no |
| further URLs | `url 2`, `url 3`, … (or the source's URL label, e.g. `url (admin)`) | inferred | no |
| one-time password secret | `totp` | **`totp-seed`** | yes |
| notes | `notes` | `text`, explicit | **yes** (notes in password managers often hold secrets) |
| custom field / section field | `<section> › <field>` when the section has a title, else `<field>`; source label verbatim otherwise | from the source kind: concealed/hidden → `password` unless inference finds a stronger type; others inferred | concealed/hidden → yes |
| card number, security code, PIN | the source's labels (`card number`, `security code`, `pin`) | inferred, with `masked: true` forced for number, code and PIN | yes |
| identity fields | the source's labels | inferred | no |
| SSH private key | `private key`; public key `public key`; fingerprint `fingerprint` | inferred (`private-key` for the PEM) | private yes |

Where two fields would get the same label, the second gets ` 2`. A label over 200 characters is cut and
marked in the plan.

### 4.4 TOTP

A source TOTP value is normalised to what `totp.code` reads (an `otpauth://` URI or a bare base32 secret,
`entry_doc.rs:536`): a URI is kept as given after checking it parses (scheme `otpauth`, type `totp`, a
`secret` parameter of valid base32, optional `digits` 6–8, `period`, `algorithm` SHA1/SHA256/SHA512); a
bare secret is upper-cased with spaces removed and checked as base32; Steam (`steam://`) and HOTP
(`otpauth://hotp`) are **not imported** as seeds and are reported (they would produce wrong codes). The
field is sent with `type: "totp-seed"` explicitly, so it is withheld from every reveal and an agent can
only ever get a code (`10_API_AND_MCP.md §3.2`). A value that does not parse is not stored as a seed and
not stored as text either; it is listed in the report by entry name.

### 4.5 Notes, tags, favourites, expiry, timestamps, state

- **Notes** become the `notes` field of the entry (CredMgr notes, ADR-072, are per node, not per entry;
  an import does not write node notes). A notes-only item (a secure note) becomes an entry with that one
  field, which the inference types `note` (`08_FIELD_MODEL.md §6.2`, rule 0).
- **Tags**: source tags normalised by ADR-167's rule; invalid or over-long ones are dropped and listed.
  Added: the import tag `imp:<id>`, the folder tag (§4.1), `favourite` for a favourite item. At most 16 in
  all; the import tag is never the one dropped.
- **Expiry**: KeePass `Expires=True` with `ExpiryTime` → `expiresAt`. No other format carries a credential
  expiry (a card's expiry date is card data, kept as a field, not an entry expiry).
- **Created and modified times** are not imported: CredMgr's manifest times are the broker's own. The
  report says so once.
- **Archived** (1Password `state: archived`, Bitwarden archive if present): skipped by default, included
  with `--include-archived`, then tagged `archived`.
- **Trash** (Bitwarden `deletedDate`, KeePass recycle bin group): always skipped, counted.
- **Reprompt / "require master password"** flags: no equivalent; the owner can set the node's security
  level (ADR-140). Reported once if any item had it.

### 4.6 What is not imported, and why

| Not imported | Why |
|---|---|
| **Attachments** (1PUX `files/`, KeePass binaries; Bitwarden exports do not contain them) | CredMgr has no attachment store and a 16 MiB document limit; turning files into fields would hide binary data in text. Listed by item and file name; 1PUX `files/` members are never inflated. |
| **Passkeys** | Not exported by desktop 1Password (only from its mobile apps), not documented as exported by Apple's CSV, and Bitwarden's plain JSON is not known to carry a usable private key; CredMgr also has no passkey store or WebAuthn surface. Counted where the export shows them. |
| **Password history** | Old secrets with little value, more exposure. Counted. (Option for later; not 2.0.0.) |
| **Icons, linked items, linked apps, Wi-Fi items, Sign in with Apple** | No meaning in CredMgr or not in the export. |
| **Steam and HOTP one-time codes** | §4.4. |
| **Items with no value at all** | Nothing to store; listed. |

## 5. The surfaces

### 5.1 CLI

`credmgr import` is extended, not replaced; every existing invocation behaves as today.

```text
credmgr import <file|-> [--format <name>] [--plan] [--yes] [--json]
               [--node <id> | --into-new] [--folders tags|subnodes] [--include-archived]
               [--map <spec> | --map-file <path>] [--delete-source]
credmgr import --undo <imp:id> [--yes] [--json]
```

- `--format`: `env`, `json` (today's), `1pux`, `1password-csv`, `bitwarden-json`, `bitwarden-csv`,
  `apple-csv`, `keepass-xml`, `keepassxc-csv`, `chrome-csv`, `firefox-csv`, `lastpass-csv`, `csv`
  (generic, needs `--map`). Without `--format`, detection (§2.1).
- `--node` keeps today's meaning for `env` and `json` (required there). For the new formats the default
  is `--into-new` (§4.1); `--node <id>` imports everything into that existing node instead, with the
  conflict section of the plan.
- The new formats need the owner's login, not a project login, because they use owner-only parameters
  (§6.2); without one they stop with that instruction before reading the file. Under
  30_TOKENS_AND_AGENT_SCOPE.md §4.4 that means `credmgr session -- credmgr import …` (or a terminal where
  `credmgr unlock --export` ran), run from outside every project folder.
- Size limits: 64 MiB file, 50,000 items (§7.2). Over 500 items is no longer an error; it is several
  batches (today's `env`/`json` limit stays as it is for those two formats).
- `--delete-source` asks after a complete import, then unlinks the file (§7.3). Never with `-`.
- The MAS edition reads stdin only (ADR-162): `credmgr import - --format 1pux < export.1pux` works,
  including for the binary ZIP.
- Help text (`credmgr help import`, `docs/help`) is updated in the same change; `gen_help --check` keeps
  it in step.

### 5.2 The app

The existing Import dialog (`dlg-names.html`, "S6b Import .env") becomes **Import** with a first choice:
**A .env file** (today's flow, unchanged) or **From another password manager**. The second flow:

1. **Choose**: a native macOS open panel (`NSOpenPanel`) that **the shell** opens through the AppKit bindings it
   already links (`objc2`), reads the chosen file in Rust and keeps it under a handle. **No byte of the export enters
   the page** on any route; the page's File API is not used for this flow (the earlier draft's chooser route, which
   passed the bytes through the page once, is rejected: a JavaScript `ArrayBuffer` cannot be wiped, and the page
   would hold every secret of the export, most of which it never shows). A typed path is offered as well in the
   Developer ID edition; in the Mac App Store edition the sandbox lets the app read only what the user picks in the
   panel (the `com.apple.security.files.user-selected.read-only` entitlement, ADR-162's file to amend), so the typed
   path is not offered there.
2. **Detected**: format and counts; the synced-folder warning when it applies.
3. **Map** (generic CSV only): the column table of §3.8.
4. **Plan**: the tree, counts, renames, duplicates, not-imported list; toggles for folders as sub-nodes
   and archived items; the target choice (new projects, or an existing node).
5. **Import**: progress per batch.
6. **Report**: as §2.5, with **Undo this import** and the advice about the export file. With a typed path,
   a **Delete the export file** button (§7.3).

**Shell commands** (local, `SHELL_COMMANDS` rows, not broker ops): `import_open {path? , format?}` (no `path`
opens the panel; no `bytes` parameter exists) →
`{handle, format, counts, needsMapping, headers?}`; `import_plan {handle, options, mapping?}` →
the plan (runs the broker dry run, §6.2); `import_apply {handle, planId}` → the report; `import_undo
{tag}`; `import_discard {handle}`. The parsed set lives in the shell in `Zeroizing` buffers under an
opaque handle, is dropped on discard, on every lock, when the window closes and 15 minutes after the last
use; the page receives plans and reports only. Bridge-local codes `import_unreadable`,
`import_unsupported` (with the detected kind, e.g. `bitwarden-encrypted`) and `import_too_large`; no
broker error code is added.

## 6. Broker operations used, and the additive change

### 6.1 Ops used, unchanged

`node.create`, `node.policy` (narrowing to `agentAccess: none`), `entry.create_batch`, `entry.list`
(by tag, for resume and undo), `entry.similar`, `entry.remove`, `entry.set_expiry` only if §6.2's
`expiresAt` is not accepted. **The broker op count does not change.**

### 6.2 `entry.create_batch`, four additive parameters

| Parameter | Shape | Rule |
|---|---|---|
| per item `tags` | array of strings | normalised and limited exactly as `entry.tag_set` (ADR-167) |
| per item `expiresAt` | unix seconds | as `entry.set_expiry` |
| top-level `source` | `{kind, importId}` | `kind` from a closed list (`1pux`, `1password-csv`, `bitwarden-json`, … , `csv`); `importId` 8 hex; recorded in the request's audit record detail (`import <kind> <importId>, <n> entries`) — never a name, label or value |
| top-level `dryRun` | `true` | writes nothing; answers per item `new`, `exists`, `duplicate`, `similar` (up to three names), `tray`, as `entry.import_env`'s dry run does (ADR-122), plus counts |

**All four are owner-login only**: the broker accepts any of them only when `is_owner_session(scope)` holds
(`Origin::HumanUi` with a live session, `state.rs:778-786`) and refuses every other scope — an agent token, a
cwd-scoped agent, the token-less fallback **and a project login** — with `capability_not_held` (`admin`) before
anything is read, so importing stays a human act even through a login an agent inherited. The check is made once,
on the request, before item validation.

Everything else about the op is unchanged: validation before the first write, the 500-item and 64 MiB
limits, the tray on a locked node (an owner import runs unlocked), `complete: false` on a part-way
failure. Omitted parameters mean exactly today's behaviour, so every existing caller and test is
unaffected. Rejected: a new op `entry.import_batch` (a second write path to keep equal to the first);
setting tags afterwards with one `entry.tag_set` per entry (thousands of extra round trips and audit
records, and a window in which entries exist without their import tag, which breaks resume and undo).

### 6.3 Audit

One record per batch request (the existing generic record) whose detail names the source kind, the
import id and the count; the dry run is recorded like any request. Never a value, label, name, tag or file
name (ADR-134's rule). The client writes no log of the import except what it prints.

### 6.4 Human-only, and the MCP forbidden list

No MCP tool maps to an import, and none is added; no tool maps to `entry.create_batch` today
(`tools.rs:451-640`). The new parameters are refused to every scope except the owner's login (§6.2). Because no op is
added, `FORBIDDEN_OPS` does not change; I-13 gains one assertion that no tool maps to `entry.create_batch` and no
tool schema exposes `source`, `tags`, `expiresAt` or `dryRun` (`10_API_AND_MCP.md §3.2`, `13_TEST_PLAN.md §4`), and
the isolation suite gains **I-48**: an agent token, a cwd agent and a project login each sending any of the four
parameters are refused `capability_not_held` and nothing is written or read.
If a later revision adds a dedicated import op, it goes on the forbidden list the day it is dispatched,
which the list's construction already enforces.

## 7. Security of handling an export

### 7.1 Memory

Parsed values are held in `Zeroizing<String>` inside `ImportSet`, and the request buffers the client
builds are zeroised after sending where the transport allows. Stated limits: `serde_json`, the CSV and
XML readers and the ZIP inflater allocate intermediate buffers that are not all zeroisable; the importer
drops them as soon as a record is converted, and the process ends (CLI) or the handle is discarded (shell)
right after the import. In the app, the file is read by the shell (§5.2), so no value of the export ever exists in
the webview; the page receives counts, names, labels and the plan, never a value.

### 7.2 Hostile files

- **Sizes**: file ≤ 64 MiB; for 1PUX, `export.data` inflated ≤ 128 MiB, a compression ratio over 200:1 on
  any member refused, members other than `export.data` and `export.attributes` never inflated, at most
  100,000 central-directory entries, names with `..`, absolute paths or NUL refused; items ≤ 50,000;
  fields per item ≤ 200; any single value ≤ 1 MiB (an item whose field exceeds it is skipped and listed);
  JSON nesting ≤ 64.
- **Encodings**: UTF-8, with a leading BOM stripped; a UTF-16 BOM is decoded strictly (an unpaired surrogate
  is refused, never replaced with U+FFFD, since a replaced character would silently change a password);
  anything else refused with the byte offset of the first invalid sequence (never the text around it).
- **Caps are enforced while reading, not after**: a CSV cell, a JSON string or an XML text node that passes
  1 MiB stops the reader for that item at the cap without allocating the rest (a 2 GB field costs 1 MiB of
  memory and is reported as skipped); the 64 MiB file cap is checked from the file's size before reading and
  again while reading (a file that grows is cut off and refused).
- **CSV**: line breaks inside quoted cells are values, kept exactly; CRLF and LF both accepted; a row with
  the wrong number of cells is refused by row number. **Formula-looking values** (`=`, `+`, `-`, `@` at
  the start) are stored verbatim: CSV injection is an export-to-spreadsheet risk, not an import one, and
  rewriting a password would corrupt it.
- **XML**: the file is refused at the first `DOCTYPE` event, before any entity could be defined, so no internal or
  external entity is ever expanded and no external resource is read; only the five predefined XML entities and
  numeric character references are decoded.
- **Names that shadow**: imported entries go into new nodes by default, so they cannot collide with an existing
  entry. With `--node <existing>`, a planned name that `entry.similar` (ADR-121) reports as a look-alike of an
  existing entry or alias is **blocking** in the plan: the import does not run until the owner renames it in the plan
  or passes `--allow-similar` (CLI) or ticks "import look-alike names" (app); canonical duplicates are renamed as
  §4.2 says. A reference (33_USE_WITHOUT_REVEAL.md) is node-qualified, so a look-alike in a new imported node never
  answers for an entry of another node.
- **Errors never quote content**: they name a file member, a row, an item index or a JSON path, as the
  `.env` and JSON importers already do (`import_json.rs`).
- **Fuzzing**: every parser has a fuzz target (§9.3).

### 7.3 The export file on disk

An export is every secret in plaintext. The importer: reads it once and keeps no copy; never writes a
temporary copy; warns in the plan when the file is inside iCloud Drive, a CloudStorage provider or a
Dropbox folder (the same lexical test ADR-174 item 11 uses, moved to one shared function with row X04) —
"this file is being uploaded to a cloud service; delete it there too"; after a complete import offers to
delete it.

**What "delete" can honestly mean**: `unlink` the file, and say exactly this: "The file has been removed
from its folder. On an SSD with APFS, CredMgr cannot guarantee the data is gone from the disk: the file
system may keep the blocks until they are reused, local Time Machine snapshots may hold a copy, and a
synced or backed-up copy is outside CredMgr's reach. FileVault keeps the disk encrypted at rest. Empty the
Trash if you moved it there, and delete any synced copy." No overwriting pass is offered: on APFS
(copy-on-write, SSD wear levelling) it would not reach the original blocks and would only suggest a
guarantee that does not exist. The by-hand advice in `RELEASE.md`: export onto a RAM disk
(`hdiutil`-created) and import from there, so the plaintext never reaches the SSD.

### 7.4 No network

The CLI and the shell link no network code (`17_AIRLOCK_AND_LLM.md §1`, the shell's dependency policy
test); `credmgr-import` declares no network dependency and a drift guard refuses one in its
`Cargo.toml`. An import works with the network off.

## 8. Op count, errors, help — summary

| Surface | Change |
|---|---|
| Broker ops | none added (count unchanged); `entry.create_batch` gains four optional, owner-login-only parameters (§6.2) |
| Broker error codes | no new wire code from this document; refusals use `malformed_request`, `entry_exists`, `capability_not_held`, `node_locked`, `vault_locked`, `conflict` |
| MCP tools | none added; I-13 assertion added; isolation test I-48 |
| On-disk format | **no change, so nothing for format 3 or a later bump**: tags (ADR-167, including `imp:<id>` and `f:<path>`) and expiry already exist on disk; the four `entry.create_batch` parameters are wire-only; `source` is written only into the existing audit record's `detail`; node ids stay within today's rules |
| Paths and platforms | the client writes no state file; the synced-folder test and every state path it needs come from `credmgr_paths`; on Windows, under 32 §3's fail-closed rule, a missing mechanism (the open panel, the synced-folder test) is a named refusal, never a silent fallback |
| CLI | `credmgr import` gains formats and flags; `--undo`; no new top-level command |
| Shell commands | five `import_*` commands; three bridge-local codes |
| Help | `credmgr help import`, the app's help entries for the Import dialog, `docs/help` regenerated |

## 9. Test plan

### 9.1 Fixtures — synthetic only

**No real export is ever committed.** `tools/import-fixtures/gen.py` builds every fixture from one
synthetic model (three vaults, folders three deep, logins with several URLs, secure notes, a card, an
identity, an SSH key, custom fields of each kind, TOTP as URI and as bare secret, a Steam code, an archived
item, a trashed item, a favourite, duplicate titles with identical and with different values, an
attachment reference, a passkey record where the format has one, Unicode titles, a 1 MiB field, embedded
newlines, formula-looking values). Values are generated (`gen-<random hex>`), TOTP secrets are random
base32, and no value resembles a real credential pattern that the secret scanner flags. The generator
writes each format's structure exactly as §3 records it; when a vendor changes its format, the by-hand
check (§9.4) finds the difference, §3 and the generator are updated in one change, and the parser keeps
reading the old layout if both are in circulation. Fixtures are regenerated in CI and compared with the
committed ones (drift guard). Malformed fixtures are derived by the generator (truncated ZIP, bad central
directory, zip bomb, DOCTYPE with entities, wrong cell counts, invalid UTF-8, UTF-16, unknown 1PUX version).

### 9.2 Unit tests per parser

For each format: the full fixture maps to the expected `ImportSet` (names, labels, types, masked, tags,
expiry, TOTP normalisation, what is skipped and why); each malformed fixture is refused with the right
error and the error text contains no fixture value (asserted by searching every error for every generated
value). The plan builder: renames, identical-collapse, folder tags and the 32-character cut, collisions,
the node ids. The mapping parser for `--map`.

### 9.3 Fuzz targets (row T01)

One `cargo fuzz` target per parser (`fuzz_1pux`, `fuzz_bitwarden_json`, `fuzz_csv` with each preset,
`fuzz_keepass_xml`) and one for the TOTP normaliser, seeded from the fixtures; property: no panic, no
allocation beyond the stated caps, and every error is one of the typed variants. Run nightly on the
self-hosted lane, outside the 1.94.1 pin (fuzzing needs nightly).

### 9.4 End to end, and by hand

- **Journey** (`scripts/e2e-import.sh`, real `credmgrd` and `credmgr` on a throwaway vault): for every
  fixture, `--plan` writes nothing; the import creates the planned nodes with `agentAccess: none`; every
  value round-trips (checked by hash in memory, as `migrate.js` does); TOTP fields give codes and are
  withheld from `entry.reveal`; an agent token is refused the new parameters; an interrupted run (the
  script kills the CLI between batches) resumes without duplicates; `--undo` removes everything into the
  archive and `entry.undo` brings one back.
- **App**: the fixture-broker e2e drives both routes through the dialog; the real-broker suite runs one
  fixture.
- **By hand, on the operator's machine, never committed**: a real export from each manager into a RAM
  disk, imported into a throwaway vault; record only counts and the list of differences from §3 in
  `RELEASE_VERIFICATION.md`; delete the export and the throwaway vault.

## 10. Work breakdown (row F34)

| Step | Content | Size |
|---|---|---|
| I1 | `credmgr-import` crate skeleton, `ImportSet`, plan builder, label convention, TOTP normaliser; generic CSV with `--map`; CLI plan/confirm/apply/report; the four `entry.create_batch` parameters with tests; fixture generator; fuzz harness | M |
| I2 | Undo and resume by tag (CLI); `--delete-source`; synced-folder warning (with X04) | S |
| I3 | Bitwarden JSON and CSV parsers + fixtures | S |
| I4 | 1PUX parser (ZIP reader decision recorded) + fixtures | M |
| I5 | Apple Passwords, Chrome, Firefox, LastPass, 1Password CSV presets | S |
| I6 | App: Import dialog second flow, five shell commands, typed-path route | M |
| I7 | KeePass XML parser and KeePassXC CSV preset + fixtures | S–M |
| I8 | By-hand checks with real exports; §3 corrected where unconfirmed; corpus amendments (§12) | S |

Order after I1 by expected demand: Bitwarden and 1Password first, Apple next, KeePass last. Each step is
one reviewable pull request with its tests. Total about L (register row F34: L); roughly 6–8 agent sessions.

**The smallest variant that still delivers ADR-177's intent** (import from other managers in 2.0.0), offered as §11
Q7, not chosen: **I1 + I2 + I3** — generic CSV with a mapping (which already covers Chrome, Firefox, LastPass, Apple
and 1Password CSV by hand-made mappings, and the presets of I5 are cheap to add later), plus Bitwarden JSON as the
one named format, plus undo, resume and the export-file advice, in the CLI only. Loses until 2.0.x: the app's
Import flow (I6), 1PUX (I4, the ZIP reader), KeePass XML (I7, `quick-xml`), named presets. Size about M.

## 11. Open questions for the operator

| # | Question (answer by picking) | Recommendation | If answered otherwise |
|---|---|---|---|
| Q1 | Bitwarden's **password-protected** JSON in 2.0.0: yes / no | **No**: it needs Bitwarden's key derivation and AES-CBC in the client (not in the tree) and the export password typed into CredMgr; the user exports unencrypted JSON onto a RAM disk instead | yes: adds cipher and KDF crates to the client, to be checked against the pin and `deny.toml`; saves the user a plaintext file |
| Q2 | Read **KDBX** directly: 2.0.0 / 2.1 at the earliest | **2.1 at the earliest**, in the shell's workspace, after a review of the parser crate | 2.0.0: a large parser tree, AES-KDF/Argon2/Twofish, and the KeePass master password typed into CredMgr |
| Q3 | Default target: a new project per source vault with `agentAccess: none`, yes / no | **Yes** (§4.1) | no: everything into one chosen node; the owner must choose it every time |
| Q4 | Import password history as extra fields: yes / no | **No** for 2.0.0; counted in the report | yes: old secrets become live fields readable like any other |
| Q5 | The app's file route: (a) native open panel run by the shell, no bytes in the page; (b) the page's File API as the earlier draft had | **(a)** (§5.2): the page never holds the export; it is also what the App Store sandbox allows | (b): every secret of the export sits once in the webview's memory, unwipeable |
| Q6 | Folders: (a) tags `f:<path>`, (b) top-level folders as depth-2 sub-nodes by default | **(a)**, with (b) as an option (§4.1): a folder is a label, a node is an access boundary | (b) by default: sub-nodes share with their siblings (depth-2 rule), which a source folder never implied |
| Q7 | 2.0.0 scope: (a) all of §10, (b) the small variant (generic CSV + Bitwarden JSON, CLI only) | **(a)** if F34 fits the release window; otherwise **(b)** | (b) loses the app flow, 1PUX and KeePass until 2.0.x; saves about half of F34 |

## 12. Corpus sentences that become wrong when this is built

- `11_MIGRATION.md §5` heading "the only import in the product" and its first paragraph; `11_MIGRATION.md
  §1`'s "V2 ships empty" stays true (nothing is imported at install) but should point here.
- `10_API_AND_MCP.md §4.1`: `entry.create_batch`'s wire shape gains the four parameters; `§2.1`'s CLI
  table gains the formats and flags.
- `13_TEST_PLAN.md §4`: the I-13 assertion of §6.4.
- `PRIVACY.md` §2: no new stored data (the import keeps nothing), but §4 ("What CredMgr does with other
  applications") should say that CredMgr reads an export file only when the owner names it.

## 13. Per-OS notes

| Part | macOS | Windows | Linux |
|---|---|---|---|
| Parsers, plan, mapping (`credmgr-import`) | `planned`, pure Rust, portable | portable as is | portable as is |
| CLI import | `planned` | follows the CLI port (2.1) | follows the CLI port (2.1) |
| App import, typed path and chooser | `planned` | follows the shell port | follows the shell port |
| Synced-folder warning | `planned` (iCloud Drive, CloudStorage, Dropbox) | not designed (OneDrive, Dropbox) | not designed |
| "Delete" honesty text | `planned` (APFS, SSD) | not designed (NTFS) | not designed (ext4/btrfs) |

Nothing here promises Windows or Linux for 2.0.0 (ADR-147 item 3, ADR-176).

## 14. Connections

| Direction | Document | What flows |
|---|---|---|
| extends | `11_MIGRATION.md §5` | the existing `.env`/JSON import becomes one format among several |
| depends on | `08_FIELD_MODEL.md §6` | the inference the label convention is chosen to feed |
| depends on | `10_API_AND_MCP.md §3` | TOTP seeds withheld; no agent path; the forbidden list |
| depends on | `06_ACCESS_GRAPH.md §1` | why Global is never the default target |
| depends on | `05_THREAT_MODEL.md §2` | A8 (why the broker parses nothing) and A6 (what the plaintext file exposes) |
| depends on | `17_AIRLOCK_AND_LLM.md §1` | no network in the importing processes |
| feeds | `13_TEST_PLAN.md §4` | the I-13 assertion; the fuzz targets (T01) |
| sibling | `30_TOKENS_AND_AGENT_SCOPE.md` | how an owner later widens an imported node to an agent |
| sibling | `33_USE_WITHOUT_REVEAL.md` | imported secrets become usable by agents without being revealed, once the owner allows it |
| sibling | `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | the portable crate; where the fuzz lane runs |

## 15. Source

**Corpus read.** `08_FIELD_MODEL.md §2`, `§6`; `11_MIGRATION.md §1`, `§5`; `10_API_AND_MCP.md §3.2`;
`17_AIRLOCK_AND_LLM.md §1`; `05_THREAT_MODEL.md §2`; ADR-027, ADR-072, ADR-073, ADR-078, ADR-084, ADR-097,
ADR-121, ADR-122, ADR-134, ADR-140, ADR-147, ADR-161, ADR-162, ADR-166, ADR-167, ADR-168, ADR-169, ADR-174
(items 3, 11, 24–26), ADR-176, ADR-177 in `14_DECISIONS.md`; register rows M10, F34, T01, X04.

**Code read.** `v2/crates/cli/src/main.rs` (`cmd_import`, `mas_limit`, help text), `import_json.rs`;
`v2/crates/core/src/dotenv.rs`, `fields.rs`, `totp.rs`; `v2/crates/brokerd/src/ops.rs`
(`entry.create_batch`, `entry.tag_set`, `entry.set_expiry`, `entry.alias`, `entry.remove`, `entry.undo`,
`node.create`), `entry_doc.rs`, `state/machine_lock.rs`; `v2/apps/desktop/src/design/logic/names.js`,
`screens/dlg-names.html`, `src-tauri/src/env_preview.rs`; `tools/v1-to-v2/migrate.js`.

**Web (fetched 2026-11-27).**
- 1Password, "About the 1Password Unencrypted Export (.1pux) format", https://support.1password.com/1pux-format/
  — archive contents, `export.data` hierarchy, item and details fields.
- 1Password, "Export your data from 1Password", https://support.1password.com/export/ — 1PUX and CSV;
  CSV columns and exclusions; passkeys exportable only from the iOS and Android apps.
- Bitwarden, "Condition a Bitwarden .csv or .json", https://bitwarden.com/help/condition-bitwarden-import/
  — CSV headers (individual and organisation), JSON structure, item type numbers 1–4.
- Bitwarden, "Encrypted exports", https://bitwarden.com/help/encrypted-export/ — password-protected
  (portable) and account-restricted (not portable) exports.
- Apple, "Export passwords" (Passwords User Guide for Mac),
  https://support.apple.com/guide/passwords/export-passwords-mchl35b12625/mac — what is and is not
  exported; plaintext warning. Column names not stated.
- KeePassXC source, `src/format/CsvExporter.cpp`,
  https://raw.githubusercontent.com/keepassxreboot/keepassxc/develop/src/format/CsvExporter.cpp — the ten
  CSV columns and how group paths, TOTP and timestamps are written.
- docs.rs, `keepass` crate, https://docs.rs/crate/keepass/0.9.4 — a KDB/KDBX3/KDBX4 reader exists;
  maintenance and MSRV not established.
- docs.rs manifests (read 2026-11-27): `csv` 1.4.0, https://docs.rs/crate/csv/latest/source/Cargo.toml.orig
  (Unlicense/MIT, `rust-version` 1.73); `zip` 9.8.2, https://docs.rs/crate/zip/latest/source/Cargo.toml.orig
  (MIT, 1.89, default features listed in §1); `miniz_oxide` 0.9.1,
  https://docs.rs/crate/miniz_oxide/latest/source/Cargo.toml.orig (MIT OR Zlib OR Apache-2.0, no
  `rust-version` field); `quick-xml` 0.42.0, https://docs.rs/crate/quick-xml/latest/source/Cargo.toml.orig (MIT,
  1.86, no default features).

**Unconfirmed (to be checked against real exports, §9.4).** 1PUX section value kinds, TOTP
representation, passkeys and trashed items; 1Password CSV header strings; Bitwarden SSH key type, passkey
metadata, timestamps, card/identity fields, custom-field packing in CSV, password-protected file fields
and cipher; Apple Passwords CSV columns and verification-code column; KeePassXC TOTP string format;
KeePass XML structure in full; Chrome, Firefox and LastPass CSV headers; `miniz_oxide`'s minimum Rust version;
whether `quick-xml` expands custom entities (not relied on, §7.2). Each parser is built to refuse an unrecognised
shape (§3), so an unconfirmed header costs a refusal and a corrected fixture, never a wrong import.

**Confirmed since the first draft (2026-11-27).** Bitwarden's vendor page shows the CSV `fields` cell only as one
`name: value` pair (`PIN: 1234`) and item types 1–4, with no SSH key type, `fido2Credentials` or timestamps on that
page; crate facts in the list above; the node-id, tag and owner-session facts in "Today in code".

## Review record (2026-11-27)

Adversarial second pass by a reviewer who did not write the first draft. Citations sampled against the worktree:
`cli/src/main.rs:226-230`, `:2979-2996`, `:3066-3069`, `:3128-3132`; `ops.rs:96`, `:380-383`, `:4120`, `:4508`,
`:4902-4910`, `:5150-5168`, `:6229-6245`; `entry_doc.rs:44-47`, `:534-538`; `fields.rs:60-65`;
`registry.rs:25`, `:36-50`; `envelope.rs:95`, `:104-116`; `tags.rs:1-70`; `tags_ops.rs:55`; `state.rs:778-786`;
`tools.rs:451-640`. All held except where noted below.

| Challenged | Found | Changed |
|---|---|---|
| Node id `imp-<source>-<slug>-<id>` "within 64 characters" | `node.create` accepts 64, but an envelope header holds 16 bytes and refuses more: such a node would be created and then fail at its first entry | ids `imp-<8 hex>[-n]` ≤ 15 bytes; the code inconsistency reported to the register |
| Folder tags `f:…/clients/acme` | the ellipsis and most punctuation are not allowed tag characters; `normalise_tag` refuses, it does not replace | replace disallowed characters with `-`, drop whole leading levels, no ellipsis |
| "Three additive parameters" vs a table of four; `dryRun` agent-callable | inconsistent; `dryRun` returned names of similar entries to agents | four parameters, all owner-login only (`is_owner_session`), project logins refused too; I-48 |
| File chooser route through the page | every secret of the export once in the webview, unwipeable; the App Store sandbox would not allow the typed path anyway | native `NSOpenPanel` from the shell; no `bytes` parameter; Q5 recommendation reversed |
| `imp:<id>` as undo handle | agents cannot write tags; logins can, as they can delete entries | stands as a convenience; undo limited to the import's own nodes |
| Plan vs apply file change | apply could be read as re-reading the file | apply uses the parsed set only; resume is a new plan showing both hashes |
| Zip bomb, path traversal | caps, ratio, member allow-list, names refused | stands; caps enforced while inflating |
| A 2 GB CSV field | a cap checked after allocation would still allocate | caps enforced while reading |
| UTF-16 invalid surrogates | replacement would alter a password | strict decode, refused |
| XML entity expansion | `DOCTYPE` refused before any entity exists | stands, made explicit |
| Look-alike names shadowing a credential | new nodes by default; into an existing node only a warning | look-alikes blocking unless explicitly allowed |
| Import human-only | no tool maps to `entry.create_batch`; parameters refused below the owner's login | I-13 assertion widened; I-48 |
| ZIP / CSV / XML crates against ADR-178's 1.89 floor (unconfirmed) | `zip` 9.8.2 MSRV 1.89 with heavy defaults; `csv` 1.4.0 MSRV 1.73; `quick-xml` 0.42.0 MSRV 1.86; `miniz_oxide` licence fine, MSRV unstated | §1 table: hand-written CSV and ZIP directory over `miniz_oxide`; `quick-xml` |
| Unconfirmed vendor formats | parsers could mis-map a guessed column | §3 robustness rule: exact-shape detection, refuse unknown shapes, keep unknown columns as labelled fields |
| Owner login under 30's binding | `credmgr unlock` no longer exports a login | §5.1 names `credmgr session` |
| Counts and format | no op, no tool, no wire code, no on-disk change | stated in §8 |
| Silent decision: folders become tags | product choice | Q6 |
| Scope | — | §10 small variant; Q7 |
| Foundation review, applied 2026-11-27 | toolchain is ADR-178's 1.89 floor / 1.94.1 pin; paths from `credmgr-paths`; fail-closed rule (32 §3); broker error total 30 after 29 and 31 | every 1.78 assumption replaced (§1 table, §3.6, §9.3, §10); §8 rows for paths, platforms and format status. This document adds no wire error code and no on-disk change |
