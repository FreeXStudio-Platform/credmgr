<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Update and self-integrity — the signed release chain, the start-up check, and the opt-in updater

`CredMgr V2` · register rows M08 (this document) and R20 (the build) · `2026-11-27`

> **Status.** **Nothing in this document is built.** Today a release is an unsigned tarball, an
> ad-hoc sealed `CredMgr.app` (`.dmg` and `.app.zip`), CycloneDX bills of materials and a
> `SHA256SUMS` with no signature (`21_RELEASE_AND_INTEGRITY.md §8`, K-5); `scripts/sign-notarise.sh`
> exists and waits for the operator's Developer ID certificate (row R01). No binary checks its own
> signature, no helper is checked before it is trusted beyond its location and a variant string, and
> no part of CredMgr makes a network request: `PRIVACY.md §3` says "There is no update check", and a
> test fails if an HTTP client reaches the desktop shell. **This document decides** (a) one signature
> scheme for everything CredMgr itself verifies — ECDSA P-256, the verifier core already has — with
> two hardware-held release keys; (b) what each process checks about itself and its helpers at start,
> and what it does on failure; (c) an updater that is **off until the owner asks**, runs only in a
> small purpose-built helper inside the app bundle, contacts one static URL with a request identical
> for every install, and verifies four independent things before it replaces the app and never
> touches the vault. **It leaves open** the operator's choices in §9 (key hardware, manifest
> lifetime, the host). Windows and Linux are not promised for 2.0.0; the seams that would carry them
> are named in §8.

---

## Scope and non-goals

**In scope.** The integrity of what a user downloads (signatures, checksums, bills of materials);
the start-up self-check of the desktop app and the trust each process places in the helper programs
it starts; the desktop app's updater for the Developer ID edition on macOS; the changes all three
force in `21_RELEASE_AND_INTEGRITY.md`, `PRIVACY.md`, the airlock checks and the desktop shell's
dependency policy.

**Non-goals.**

- **No update code in `credmgrd`, ever** (ADR-153 item 4, ADR-177 item 4, assumption A-1). No update
  code in the `credmgr` CLI either: the CLI keeps "makes no network request" (§3.13).
- **No automatic install.** Nothing is downloaded or installed without the owner pressing a button
  in that session. No silent background install, no "install on quit".
- **No privilege escalation.** No `SMJobBless` helper, no authorisation prompt, no installer package.
  An app the user cannot write to is not updated; the user is told how to update it by hand.
- **No vault change.** The updater never opens, reads, writes, migrates, backs up or moves anything
  under the vault directory or the state directory. Vault-format upgrades are
  `31_FORMAT_VERSIONING_AND_UPGRADE.md`'s, run by the new broker after an explicit confirmation.
- **No updater in the Mac App Store edition** (ADR-162): the store updates that flavour; the updater
  is compiled out of it (§3.10).
- **No delta updates, no channels beyond one per edition, no staged roll-out percentages.** A
  percentage roll-out needs a per-install identifier or a server that decides, and both contradict
  §3.3.
- **Anti-debugging** (`05_THREAT_MODEL.md §6`, R-3) and reproducible desktop bundles (row R21) are
  not designed here.

## Today in code

| Fact | Where |
|---|---|
| A verify-only ECDSA P-256 check exists in core, used for Touch ID presence proofs | `v2/crates/core/src/presence.rs:116` (`verify`), `v2/crates/core/Cargo.toml:60` (`p256` 0.13, features `ecdsa`, `std`) |
| The same primitive signs and verifies licence certificates, domain-separated, `r‖s` encoding | `v2/crates/core/src/licence.rs:32` (imports), `:37` (`TOKEN_PREFIX`), `:39` (`DOMAIN`), `:297` (`issue`), `:320` (`verify`), `:397-400` (`from_sec1_bytes`, `Signature::from_slice`) |
| `p256` 0.13.2 turns on `ecdsa`'s `der` feature itself, so `Signature::from_der` is already available with the features core uses | `cargo tree --offline -e features -i ecdsa` (run 2026-11-27: `ecdsa feature "der"` ← `p256 v0.13.2`); `ecdsa-0.16.9/src/lib.rs:233-234` (`#[cfg(feature = "der")] fn from_der`) |
| The Mac App Store bundle ships `credmgrd` and `credmgr` only: no `credmgr-presence` | `v2/apps/desktop/src-tauri/tauri.mas.conf.json:7-11` |
| ADR-178: minimum Rust 1.89 for the security workspace, both workspaces' toolchains pinned at 1.94.1 (accepted 2026-11-30; nothing here relies on 1.78) | `14_DECISIONS.md` ADR-178; `v2/rust-toolchain.toml` |
| No updater plugin, no `plugins` key, no public key in the desktop configuration; the window's CSP allows only the Tauri IPC | `v2/apps/desktop/src-tauri/tauri.conf.json:30` (`csp`), `:36` (`connect-src`) |
| The desktop capability grants `core:default` and no plugin | `v2/apps/desktop/src-tauri/capabilities/default.json` |
| The shell's dependencies: Tauri, serde, base64, zeroize, `credmgr-core` (parser, fields, inference only), AppKit/Foundation bindings; no HTTP or TLS crate | `v2/apps/desktop/src-tauri/Cargo.toml:29`, `:36`, `:43`, `:61` |
| A test fails if `reqwest`, `hyper`, `rustls`, `openssl`, `native-tls` (and 13 more) reach a shipped macOS target of the shell | `v2/apps/desktop/src-tauri/tests/dependency_policy.rs:35` (`BANNED`), `:105` |
| The broker's binary scan (A-1) and socket scan (A-2) cover `credmgrd` only | `v2/scripts/airlock-check.sh:22`, `:32` (`SYMBOLS_RE`) |
| The Touch ID helper is trusted by location plus a `variant` string in its probe; a release build ignores the environment override; no code signature or team identifier is checked | `v2/apps/desktop/src-tauri/src/presence.rs:57` (`locate_helper`), `:89` (`is_production_variant`); `v2/crates/keystore/src/secure_enclave.rs:103` (`Helper::locate`); ADR-148 §P3 |
| The app bundle carries `credmgr-presence`, `credmgrd` and `credmgr` in `Contents/MacOS` | `v2/apps/desktop/src-tauri/tauri.conf.json:60` |
| The login agent starts the bundled broker with `KeepAlive` | `v2/apps/desktop/src-tauri/src/login_agent.rs:193` (`render_plist`), `v2/packaging/com.credmgr.brokerd.plist` |
| Signing: hardened runtime, secure timestamp, inside-out, notarised and stapled; `SHA256SUMS` re-written after signing; nothing signs `SHA256SUMS` | `v2/scripts/sign-notarise.sh:97` (`SIGN=`), `:135` (staple), `:149` (`SHA256SUMS`) |
| The Mac App Store flavour is a compile-time feature `mas` with identifiers in one file | ADR-162; `v2/apps/desktop/src-tauri/Cargo.toml` `[features] mas` |
| `PRIVACY.md` states there is no updater and no update check | `v2/PRIVACY.md:94`–`104` |

---

## 1. Release integrity chain

### 1.1 What is signed, with what, and who checks it

| Artefact | Signed with | Checked by | When |
|---|---|---|---|
| `CredMgr.app` and every executable inside it (`CredMgr`, `credmgrd`, `credmgr`, `credmgr-presence`, `credmgr-session-watch`, `credmgr-update`) | Developer ID Application certificate, hardened runtime, secure timestamp, inside-out (`sign-notarise.sh`) | macOS Gatekeeper at first launch; the app itself at start (§2); the updater before install (§3.5 step 4) | every release |
| Notarisation ticket | Apple, after `notarytool submit`; stapled to the `.app` and the `.dmg` | Gatekeeper, offline thanks to the staple; the updater (§3.5 step 4) | every release |
| `credmgr-<version>-<target>.tar.gz` (CLI + broker + helper) | its binaries Developer-ID signed and notarised (zip submission); the tarball itself is covered by `SHA256SUMS` | the user, by hand (§1.5); `credmgr verify-release` (§3.13) | every release |
| `SHA256SUMS` | **release key**, ECDSA P-256 over SHA-256, DER signature in `SHA256SUMS.sig` | the user with `openssl` (§1.5); `credmgr verify-release`; `release.sh --verify` | every release |
| `update-manifest.json` | **release key**, ECDSA P-256 over a domain-separated payload (§3.4) | the updater (§3.5 step 1) | every release, and re-signed before it expires |
| Bills of materials (`*.cdx.json`) | listed in `SHA256SUMS`, so covered by its signature | the user | every release |
| Licence certificates (ADR-154) | a separate **publisher key**, same primitive, different domain | the shell, when wired | not a release artefact |

Two independent keys protect what an update installs: the **release key** (who says "this file is
release N") and the **Developer ID key** (Apple's chain says "this code is from this team, and Apple
scanned it"). An attacker needs both to make the updater install code (§4, row "compromised signing
key"). The release key never signs code and the Developer ID key never signs a manifest.

### 1.2 The signature scheme

**Recommended: ECDSA P-256 with SHA-256, verify-only in the product**, the `p256` 0.13 verifier
core already links (ADR-098, ADR-154). Reasons, in order of weight:

1. **No new dependency.** The verifier is in `Cargo.lock` and builds within ADR-178's 1.89 floor and 1.94.1 pin. ADR-154 already
   signs licences with it, so `21_RELEASE_AND_INTEGRITY.md §2.3` rule 2 ("one primitive, up to three
   consumers") is met: licence, manifest, checksums.
2. **Hardware custody is ordinary.** P-256 is the algorithm every PIV smart card and the Secure Enclave
   support; the private key can be generated on the device and never exist anywhere else (§1.3).
3. **A user can verify with what the Mac already has.** `openssl dgst -sha256 -verify` checks a DER
   ECDSA signature with the LibreSSL `openssl` macOS ships; nothing needs installing (§1.5).

| Rejected | Why |
|---|---|
| **minisign / Ed25519** | A second signature primitive (`minisign-verify` or an Ed25519 crate) beside the P-256 the licence already uses, breaking "one primitive"; users must install `minisign` to verify by hand; minisign's secret key is normally a password-encrypted file, not a key born in hardware. Its format and tooling are good; it loses on all three reasons above. `04_CRYPTO_AND_KEYS.md §1.1`'s "target design Ed25519" predates ADR-154 and is superseded here. |
| **The Tauri updater's own format** | It is minisign underneath (`tauri-plugin-updater` depends on `minisign-verify` 0.3; Cargo.toml read 2026-11-27), so it inherits the row above, and the plugin brings an HTTP and TLS stack into the shell process (§3.1). |
| **Sigstore / cosign, keyless** | Verification needs the transparency log or a bundle plus a trust root fetched online; signing needs an OIDC login and the public Fulcio/Rekor services at release time, and the owner's network has broken Sigstore before; the Rust verifier tree is large and its build within ADR-178's 1.89 floor is not established. Keyless signing also ties release authority to a hosted identity account rather than to a key the operator holds. |
| **GPG detached signatures** (`SHA256SUMS.asc` in `21_RELEASE_AND_INTEGRITY.md §2.1`) | A third format to verify in-app (OpenPGP parsing is a large attack surface), and `gpg` is not on a stock Mac. |

**Domain separation.** The manifest signature is over `"credmgr/v2/update-manifest/v1\0" ‖ payload`.
The checksum signature is over the bytes of `SHA256SUMS` exactly, so that stock `openssl` verifies
it. The two message spaces are disjoint by grammar: a `SHA256SUMS` file the verifier accepts starts
with 64 lowercase hex digits and contains no NUL byte; a manifest message starts with `credmgr/` and
contains a NUL. The licence domain (`credmgr/v2/licence/v1\0`) is a third, disjoint space, and the
licence uses a different key in any case. A unit test signs one kind and presents it as each other
kind (§5.1).

**Encoding.** The checksum signature is DER (what `openssl` writes and reads). The manifest signature
is `r‖s`, base64url, as the licence token is (`licence.rs:398`). **Confirmed:** `p256` 0.13.2 enables
`ecdsa`'s `der` feature on its own, so `Signature::from_der` is available with core's existing features and
no feature change or converter is needed (see "Today in code"). The verifier refuses a DER signature that is
not minimal (`from_der` is strict) and a high-`s` value is accepted or refused as `p256` does, stated by test
(§5.1).

### 1.3 The release key: generation, custody, pinning

**Recommended custody: two hardware tokens with PIV, each generating its own P-256 key on-device,
PIN and touch required for every signature.** Key A is used for releases; key B is generated the same
day, sealed and stored offline in a different place, and used only if A is lost or revoked.

The ceremony, run once by the operator on a machine they control (never CI):

1. Two new tokens, firmware recorded. On each: set PIN, PUK and management key (stored in the
   operator's vault, never in the repository); generate an ECC P-256 key in a signature slot with
   PIN policy "always" and touch policy "always"; export the public key (PEM) and the token's
   **attestation certificate**, which proves the key was generated on that token and cannot be
   exported. Tool: the token vendor's CLI (`ykman piv keys generate --algorithm ECCP256 …`;
   exact syntax **unconfirmed**, checked in a dry run with a spare token first).
2. Compute each `keyId` = first 16 hex of `SHA-256(SEC1 compressed public key)`. Whether the token tool emits the
   signature as DER is not assumed: `sign-release.sh` converts nothing silently; it verifies the produced
   `SHA256SUMS.sig` with both the pinned key and stock `openssl` before writing it, and stops otherwise. Commit
   `v2/packaging/release-keys/<keyId>.pem` and its attestation chain. Both public keys go into
   `credmgr_core::release::RELEASE_KEYS` as `(keyId, SEC1 bytes, role)` constants — **pinned in every
   binary that verifies** (the shell, the CLI's `verify-release`); not read from disk, not from the
   environment, not from the manifest.
3. Publish both fingerprints in `RELEASE.md`, `SECURITY.md` and the release notes of the first signed
   release, so a user can compare them out of band.
4. Sign a test file with each key and verify with `openssl` and with `credmgr verify-release`; record
   the result (not the PIN) in `RELEASE_VERIFICATION.md`.

**Signing happens on the operator's Mac at release step 5 of `21_RELEASE_AND_INTEGRITY.md §8`**, by a
new `scripts/sign-release.sh` that hashes, asks the token to sign (touch), verifies the result with
the pinned key before writing it, and refuses to overwrite an existing signature. **The private key
cannot be on a CI runner the project does not control**, because it cannot be on any computer: it
lives in the token. CI produces unsigned artefacts only (`21_RELEASE_AND_INTEGRITY.md §2.2`).

**Rejected custody.** A key file encrypted with a passphrase (copyable, so its compromise is silent);
the maintainer Mac's Secure Enclave (non-exportable and tied to one Mac: a lost Mac is a lost key, and
backing it up is impossible by construction — acceptable as key B's home only if no second token is
bought; §9 Q1); a cloud KMS (a hosted account becomes release authority, and signing then needs the
network).

### 1.4 Rotation, revocation, and what a compromised key means

- **Adding a key** happens only by shipping a binary whose `RELEASE_KEYS` contains it, and that binary
  is itself installed through a manifest signed by an already-pinned key. A manifest can never add a
  key. **Rule: every release pins exactly the current signing key and the current standby**, so a build
  pinning {A, B} learns C only by installing a release signed by A or B that pins {B, C} (or {A, C}). A
  client that skips releases keeps working as long as one of its two pinned keys is not revoked.
- **Revoking a key**: the manifest carries `revokedKeyIds`. A client that verifies a manifest signed by
  a non-revoked pinned key records the revoked ids in its update state (§3.6) and from then on refuses
  any signature by them, including on `SHA256SUMS`. Revocation is sticky: a later manifest that omits
  the id does not un-revoke it.
- **Lost key A** (token broken or lost, not stolen): sign with B; the next release pins a new key C
  as standby and revokes A.
- **Compromised key A** (PIN and token both in an attacker's hands, or a signature appears that the
  operator did not make): sign an advisory release with B that revokes A; publish the advisory per
  `SECURITY.md`. What it means for users, stated plainly: **an attacker holding A alone cannot make
  the updater install code**, because the new bundle must also carry a valid Developer ID signature
  from the pinned team and a notarisation ticket (§3.5 step 4). With A alone they can (a) publish a
  fake `SHA256SUMS` that a user checking by hand would accept for a tampered tarball — so the hand
  check is not a substitute for Gatekeeper's check of the binaries inside, and `RELEASE.md` says so;
  (b) withhold updates from clients that have not yet seen the revocation, by serving a validly signed
  stale manifest (bounded by the manifest lifetime, §3.4). **Both keys compromised, or both
  revoked by manifests a client accepted**: that client can no longer verify any manifest; the updater
  says "No trusted release key remains in this copy; download CredMgr again from its release page" and
  stops for good. There is no in-band recovery, by design (a manifest that could add a key would make
  the release key replaceable by whoever holds the host); the advisory is out of band and users
  reinstall by hand from a release whose Developer ID signature Gatekeeper checks. **Developer ID compromised** (Apple revokes the certificate): the
  updater refuses bundles signed by it once macOS reports the revocation; the operator obtains a new
  certificate; a bundle with the new team identifier is a pinned-requirement change and therefore
  needs a binary that pins it (§2.2), delivered by hand.

### 1.5 `SHA256SUMS.sig`, and how a person checks a download

Published beside every release: `SHA256SUMS`, `SHA256SUMS.sig` (DER), and the release keys' PEM files
(also in the repository). `RELEASE.md` gains, as its first step:

```text
openssl dgst -sha256 -verify release-key-<keyId>.pem -signature SHA256SUMS.sig SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing
```

`Verified OK` from the first and `OK` from the second, with the key fingerprint compared against the
one in `SECURITY.md`. **Confirmed on 2026-11-27** with the `/usr/bin/openssl` a current macOS ships
(LibreSSL 3.3.6): exactly this invocation prints `Verified OK` for a P-256 DER signature over a file and
`Error Verifying Data` after one byte of the file changes (a throwaway software key, not a hardware token;
the ceremony's step 4 repeats it with the real keys). `release.sh --verify`
gains a check of `SHA256SUMS.sig` against the pinned keys when the file is present, and
`release-selftest.sh` gains three refusals (missing signature when `--signed` is asked, wrong key,
one byte changed in `SHA256SUMS`).

### 1.6 Bills of materials

The CycloneDX files `release.sh` already writes are listed in `SHA256SUMS`, so the signature covers
them; nothing else changes for 2.0.0. The SPDX form stays row R21. The updater neither downloads nor
reads them.

## 2. Self-integrity at start

### 2.1 What each process checks

| Process | Check | API (macOS) | When |
|---|---|---|---|
| **Desktop app** (`CredMgr`) | its own **dynamic** code: valid, strict, and satisfying the flavour's pinned requirement (§2.2) | `SecCodeCopySelf` + `SecCodeCheckValidity` with `kSecCSStrictValidate` | before the window loads the page |
| **Desktop app** | its own bundle on disk **statically, including nested code** — this covers `credmgrd`, `credmgr`, `credmgr-presence` and `credmgr-update`, and every resource sealed by `CodeResources` (icons, fonts, the bundled LaunchAgent plist) | `SecStaticCodeCreateWithPath` on the bundle URL + `SecStaticCodeCheckValidityWithErrors` with `kSecCSStrictValidate \| kSecCSCheckNestedCode \| kSecCSCheckAllArchitectures` against the same requirement | at start, on a background thread; the vault controls wait for the result |
| **Desktop app** | translocation: whether it runs from a randomised read-only path | path test for `/AppTranslocation/` (`SecTranslocateIsTranslocatedURL` exists in Security.framework's headers; its public status is **unconfirmed**, so the path test is the rule) | at start |
| **Broker** (`credmgrd`), **CLI** (`credmgr`), **Shell** | before spawning any helper in the table below: the helper's static signature satisfies "anchor apple generic, the expected identifier, and the same team identifier as me" (or, for a self-built build, today's variant check only) | `SecStaticCodeCheckValidity` with a requirement built from the caller's own `kSecCodeInfoTeamIdentifier` (`SecCodeCopySigningInformation` on self) | every spawn; for the long-running `credmgr-session-watch`, at each (re)start by its supervisor |

**Every helper, and who checks it before starting it:**

| Helper | Language, home | Started by | Developer ID bundle | Mac App Store bundle | Tarball |
|---|---|---|---|---|---|
| `credmgr-presence` (Touch ID; gains a device-key role in 29_DEVICE_KEY_AND_COUNTER_ANCHOR.md) | Swift, `Contents/MacOS` | shell, CLI, broker | yes | **no** today (`tauri.mas.conf.json:7-11`); if 29 needs it there, it is added with the same team check | yes |
| `credmgr-session-watch` (sleep / screen lock, 32_PLATFORM_SEAMS_AND_CI_MATRIX.md) | Swift, `Contents/MacOS` | broker (supervised) | yes | 32 decides; it is not in `tauri.mas.conf.json` today | yes |
| `credmgr-update` (this document) | Swift, `Contents/MacOS` | shell only | yes | **never** (compiled out, §3.10) | **never** |

The team-identifier check is the same function for all three (`helper_signed_like_me(path, identifier)`), so a
new helper cannot be added without naming its identifier. In the Mac App Store edition the code is re-signed by
Apple, and the team identifier in the signing information remains the developer's, which is why the check compares
`kSecCodeInfoTeamIdentifier` and not a certificate subject (§2.2); this is **unconfirmed until the first App Store
build** and is the first item of that build's verification.

**The resource manifest of `21_RELEASE_AND_INTEGRITY.md §3.1` step 3 is dropped.** Tauri compiles the
front end into the executable, so the UI is covered by the code signature; every other shipped file
is sealed by the bundle's `CodeResources`, which the static check with nested code verifies. A second,
release-key-signed hash list of the same files would add a verifier and prove nothing the code seal
does not. This also removes the second consumer `21_RELEASE_AND_INTEGRITY.md §2.3` listed for the
signature primitive.

**The broker does not check its own signature at start in 2.0.0.** A modified `credmgrd` would delete
that check (AR-19), an honest one inside a sealed bundle is already covered by the app's nested check,
and a broker that refused to start on failure would also stop the CLI and every agent — a large outage
for no protection. The broker's new check is the one on its helper, above.

**Where the code lives.** The calls are C APIs of Security.framework. The shell already calls AppKit
through `objc2`; for Security.framework the candidates are the `security-framework` crate (3.7.0,
MIT OR Apache-2.0, `rust-version = "1.85"`, read on docs.rs 2026-11-27; it has an
`os::macos::code_signing` module with `SecCode`, `SecStaticCode` and `SecRequirement`, but whether it
exposes `kSecCSCheckNestedCode`, `SecCodeCopySigningInformation`'s team identifier and
`SecAssessment` is **unconfirmed**) or a small `extern "C"` block. **The design does not depend on the
crate**: it needs only the one safe function per caller named below. Its MSRV (1.85) is within ADR-178's
1.89 floor, so it may be used in either workspace. In the broker and CLI workspace (`unsafe`
forbidden in some crates) the check goes in `credmgr-keystore`'s macOS module beside the existing
helper code, behind one safe function `helper_signed_like_me(path) -> Result<(), HelperTrust>`; if the
crate forbids `unsafe`, the binding goes in a new tiny crate that allows it with one audited block.
Decided at build time, recorded in the ADR.

### 2.2 The pinned requirement, per flavour

<!-- credmgr-allow: the dotted numbers below are Apple certificate-extension OIDs (1.2.840.113635.…) inside code-signing requirement strings, not IP addresses. -->

| Flavour | Requirement the app checks itself and its helpers against | Integrity state when it holds |
|---|---|---|
| Developer ID (`--features` default) | `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "<TEAM_ID>" and identifier "<id>"` | `verified` |
| Mac App Store (`mas`) | `anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] and identifier "<MAS_BUNDLE_ID>"`, **plus** `kSecCodeInfoTeamIdentifier == "<MAS_TEAM_ID>"` checked separately — Apple's re-signature, which is what the open item in ADR-162 ("must accept Apple's re-signature") asks. No `subject.OU` clause: the leaf of an App Store re-signature is Apple's certificate, not the developer's (earlier draft corrected) | `verified (App Store)` |
| Self-built / ad-hoc (no team identifier) | none: the app reads its signing information, finds no team, and does not compare | `self-built` |

<!-- credmgr-allow: the dotted numbers below are Apple certificate-extension OIDs (1.2.840.113635.…) inside code-signing requirement strings, not IP addresses. -->

The OIDs are from Apple's code-signing requirement language as commonly published; TN3127 did not
render when fetched on 2026-11-27. A published App Store application's designated requirement seen on
2026-11-27 reads `anchor apple generic and identifier "…" and (certificate leaf[field.1.2.840.113635.100.6.1.9]
/* exists */ or certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate
leaf[field.1.2.840.113635.100.6.1.13] /* exists */ …)`, which supports 6.1.9 as the App Store leaf marker and <!-- credmgr-allow: an Apple OID, not an IP address -->
6.2.6 + 6.1.13 as the Developer ID pair; that is **inference from one example, unconfirmed**. **Rule that makes
the design robust to it:** the requirement strings are not hand-written into code from this table; W8 takes
each flavour's designated requirement from `codesign -d -r-` of the first signed build, reviews it against this
table, and pins that string in `identity.conf`; `release-app.sh --strict` refuses a build whose own designated
requirement differs from the pinned one. `<TEAM_ID>`
comes from a new `packaging/release/identity.conf` (`DEVELOPER_TEAM_ID`, `IDS_FINAL`), the same
pattern as ADR-162's `packaging/mas/identity.conf`; `release-app.sh --strict` refuses a placeholder,
and a debug or `--dev` build accepts it and reports `self-built`.

**A build that should be signed but is not** — `IDS_FINAL=yes` compiled in, but no team identifier at
run time — is `FAILED`, not `self-built`: that is a release binary stripped of its signature.

**Can a tampered build claim `self-built` to skip checks?** Only by patching the binary (flipping the
compiled `IDS_FINAL`), which an attacker who can modify the binary can do to any check (AR-19, §2.4). What
`self-built` then gets is less, not more: the updater is disabled, About says "Self-built", the helper check
falls back to the variant string, and Gatekeeper refuses to open a downloaded, quarantined bundle whose
signature is ad-hoc unless the user overrides it by hand. No check in this document is skipped for a
`self-built` copy that would otherwise protect the user from that copy's author.

### 2.3 What happens on failure

| State | App | Broker / CLI | Updater |
|---|---|---|---|
| `verified`, `verified (App Store)` | normal | normal | allowed (Developer ID only) |
| `self-built` | normal; Settings › About says "Self-built: no release signature, none expected" | normal | **disabled**: a self-built app has no release identity to update to; About says so |
| translocated | normal; a banner: "CredMgr is running from a temporary location. Move it to Applications to keep settings and updates working." | — | disabled until moved |
| `FAILED` (signature invalid, requirement not met, nested code modified) | **the window shows only a failure screen and never asks the broker to unlock**: "This copy of CredMgr does not match its signature. `<what failed>`. Your vault has not been opened from this window. Download CredMgr again from its release page and check it (Settings shows how), then reinstall." Buttons: Quit, Copy the check commands. No "continue anyway". | unaffected (they are separate processes and are not checked by this window) | disabled |
| helper check fails (broker/CLI/shell) | Touch ID unavailable: existing `presence_failed` reason `unavailable`, with a log line naming the helper path and the reason (never a value) | same | an update never starts |

The failure screen names the file and the check that failed (`21_RELEASE_AND_INTEGRITY.md §3.2`'s
rule) because the first sentence decides whether the user reinstalls. It offers no network action.

### 2.4 What a self-check can and cannot prove

**It cannot stop an attacker who already runs as the user** (A6 in `05_THREAT_MODEL.md §2`). Such an
attacker can replace the whole app, patch out the check (AR-19), run their own broker against a copy of
the vault folder, or swap a helper after it was checked. Nothing in this section changes that.

**What it does buy:** (1) a damaged or partially overwritten bundle (a bad copy, a disk error, a
half-finished manual replacement) is caught before the vault is opened from it; (2) a naive
modification — a resource or helper swapped without re-signing — is caught, and the helper check
removes the cheapest substitution, a fake `credmgr-presence` beside a genuine broker, because a
same-user attacker must now also defeat the code signature rather than drop a file; (3) the updater has
a defined notion of "the code this team ships", used again at install (§3.5); (4) honest reporting:
`self-built` is not `FAILED`, so the word FAILED keeps its meaning (`21_RELEASE_AND_INTEGRITY.md §3.3`).
The control that resists a dishonest build remains Gatekeeper at first launch plus the trademark.

## 3. The updater

### 3.1 Where it runs, and the choice of implementation

**Recommended: a small purpose-built updater.** The decision logic and every verification live in the
desktop shell (Rust, `credmgr_core::release`, pure and unit-testable on Linux CI). The network fetch,
the Apple assessment, the unpacking and the atomic swap live in **`credmgr-update`**, a single-file
Swift helper in `Contents/MacOS`, built with `swiftc` like `credmgr-presence` (ADR-098), speaking one
JSON request on stdin and one reply on stdout, holding no state and no secret. It is started only by
the shell, only after a press of a button or the opt-in weekly timer (§3.2), and it exits after one
request. It is not started by the broker, the CLI or the MCP server, and it is not in the tarball.

| Helper command | Does | Refuses |
|---|---|---|
| `fetch {url, maxBytes, out}` | one HTTPS GET with an ephemeral `URLSession` (no cookies, no cache, no credential store, system proxy honoured), with the headers URLSession would otherwise fill from the system set to fixed values on the request: `User-Agent: CredMgr-Update/1`, `Accept: */*`, `Accept-Language: en`, `Accept-Encoding: identity` (URLSession adds `Accept-Language` from the user's languages and an OS-dependent `Accept-Encoding` unless they are set; the helper test asserts the exact header set on a loopback-free capture, §5.3 item 7); follows redirects only to hosts on the compiled allow-list; writes to `out` (created `O_CREAT\|O_EXCL`, mode 0600, inside a 0700 directory the shell created); answers `{bytes, sha256}` | any scheme but `https`; any host not on the allow-list (also after a redirect); more than `maxBytes`; an existing `out` |
| `unpack {zip, outDir}` | `/usr/bin/ditto -x -k` into an empty 0700 `outDir` | a non-empty `outDir`; symlinks escaping it |
| `assess {path, requirement}` | static code check with nested code against the requirement (§2.2), then a Gatekeeper assessment for execution (`SecAssessment`, the API behind `spctl --assess`) which checks the stapled notarisation ticket | anything that fails either |
| `swap {staged, installed}` | `renamex_np(staged, installed, RENAME_SWAP)` — one atomic exchange on APFS, so there is never a moment with no app | different volumes; a missing side |
| `probe` | `{variant}` as `credmgr-presence` does, so a release shell refuses a test helper | — |

**Why not the Tauri updater plugin** (rejected):

- It links `reqwest` 0.13, `rustls` 0.23, `tokio`, `tar`, `flate2` and `osakit` into the shell process
  (plugin Cargo.toml read 2026-11-27). That repeals the shell's tested "links no network stack"
  property (`dependency_policy.rs`) for the process that holds the owner's login token and renders
  revealed values. A helper keeps the network code in a process that holds neither.
- Its signature format is minisign (§1.2); its manifest has no expiry, sequence or revocation, so
  anti-freeze and anti-rollback-of-the-manifest would be built on top of it anyway.
- Its default comparison accepts any higher version but its downgrade protection is a comparator the
  caller may override; the four-step verification of §3.5 (notably the Developer ID and notarisation
  check of the unpacked bundle before the swap) is not in it and would be bolted on.
- It is a moving dependency under the separate desktop workspace that no `cargo deny` job audited
  until recently (`21_RELEASE_AND_INTEGRITY.md §7.3`).

**Why Swift for the helper, and not a Rust helper with its own Cargo workspace** (the ADR-153 item 4
pattern, rejected for macOS 2.0.0): URLSession uses the system TLS stack, trust store, proxy settings
and certificate revocation, and adds no crate to any Cargo workspace; a Rust helper would need
`rustls` or `native-tls` plus an HTTP client and its own audit job. The helper's JSON contract is
platform-neutral, so a Windows or Linux helper can be a Rust binary in its own workspace later
without changing the shell (§8).

### 3.2 Off by default; how the owner turns it on

**Recommended: updates are off until the owner chooses, and the choice is asked once.**

- **Always available:** Settings › About › **Check for updates** — a button. Each press is one check,
  explicitly asked for; it is shown with one line saying what the request reveals (§3.3).
- **Asked once, after the first successful unlock** (not during vault creation, which already asks
  enough): a small card with two equal buttons and no pre-selected default:

  > **Updates.** CredMgr can ask its release page once a week whether a newer version exists. The
  > request is the same for everyone: no account, no vault data, no identifier. The page's host sees
  > your IP address, as any website does. Nothing is downloaded or installed unless you say so.
  >
  > [ Check weekly ]  [ Only when I ask ]

  "Only when I ask" is what closing the card means. The choice can be changed in Settings › About.
- **Where the choice is stored:** in the shell's update state file (§3.6), **not** in the vault and not
  on the switchboard (ADR-155): the updater must work while the vault is locked, must never touch the
  vault, and an agent must not be able to switch on network contact. No MCP tool, CLI command or broker
  op reads or changes it.

Rejected: on by default (contradicts `PRIVACY.md`'s stance and the airlock's spirit, and the first
request would be made before the owner knew); never automatic, button only (honest but leaves people on
versions with known holes; the weekly opt-in costs one identical request per week to a host that is not
the project's).

### 3.3 What it contacts, and what the request reveals

**One static manifest URL, compiled in**: the latest-release asset `update-manifest.json` of the
project's public source repository on GitHub (`…/releases/latest/download/update-manifest.json`).
Artefact URLs inside the manifest must be on the same compiled allow-list: the repository host and the
host GitHub redirects release downloads to. **Measured 2026-11-27** with a HEAD request to a public
repository's assets: `…/releases/latest/download/<file>` answers `302` to `…/releases/download/<tag>/<file>`
on the same host, which answers `302` to `release-assets.githubusercontent.com` with a short-lived signed
query string. The allow-list is therefore {the repository host, `release-assets.githubusercontent.com`},
re-measured before W9 because the code host has changed this host before.

**Recommended host: the code host's release assets, not the vendor's website**, because the project
then runs no server that could see or log requests, keeping `PRIVACY.md`'s "has no servers" true. The
cost, stated: a third party (the code host) sees the requests. Rejected: the vendor site (the project
would hold access logs it could be asked for); a CDN the project configures (same, plus an account).

**What one check reveals to that host**, for `PRIVACY.md`: the device's public IP address (and so a
rough location), the time, that this IP runs some version of CredMgr with checks turned on, and the
TLS client's characteristics — **which differ between macOS versions** (the system TLS stack's offered
versions, cipher suites and extensions change with the OS), so the host can infer a rough range of the
macOS version. **It does not reveal** the installed CredMgr version, the architecture, a machine or
install identifier, anything about the vault, or a cookie: the URL and the HTTP headers are byte-identical
for every install (the `User-Agent`, `Accept-Language` and `Accept-Encoding` are fixed, overriding
URLSession's defaults, which would carry app, OS and language), the session is ephemeral, and the two
redirects follow the code host's own URLs, which do not depend on the client. **A download additionally
reveals** which artefact is fetched (the target version and architecture), at the moment the owner
presses Install. No request carries a counter, and the updater keeps no record of checks beyond the
state file on the Mac.

### 3.4 The manifest

`update-manifest.json` is a signed envelope, at most 64 KiB:

```json
{ "format": "CMUPD1", "keyId": "3f9a0c1d2e4b5a67", "payload": "<base64url of the payload bytes>",
  "sig": "<base64url r||s over 'credmgr/v2/update-manifest/v1\\0' || payload bytes>" }
```

The payload, canonical JSON:

```json
{
  "payloadVersion": 1,
  "edition": "developer-id",
  "channel": "stable",
  "sequence": 14,
  "issuedAt": 1767225600,
  "expiresAt": 1774915200,
  "minimumSafeVersion": "2.0.1",
  "revokedKeyIds": [],
  "release": {
    "version": "2.0.2",
    "publishedAt": 1767139200,
    "security": true,
    "summary": "Fixes a problem where … (plain text, at most 600 characters)",
    "notesUrl": "https://<repository>/releases/tag/v2.0.2",
    "vault": { "readsFormats": [3, 4], "upgradesTo": 4 },
    "artefacts": [
      { "target": "aarch64-apple-darwin", "kind": "app-zip",
        "url": "https://<repository>/releases/download/v2.0.2/credmgr-desktop-2.0.2-aarch64-apple-darwin.app.zip",
        "size": 41234567, "sha256": "<64 hex>" }
    ]
  }
}
```

Rules the parser enforces (`credmgr_core::release::parse_manifest`, pure, no I/O): unknown top-level or
payload keys refused; `format` and `payloadVersion` exact; `edition` must equal the running edition;
`channel` must equal the compiled channel; integers non-negative; `expiresAt > issuedAt`; at most
8 artefacts; `url` on the allow-list and `https`; `sha256` 64 lowercase hex; `size` ≤ 512 MiB;
`summary` plain text (no control characters but newline), shown as text, never as HTML; versions
SemVer 2.0.0 with pre-release ordering. `vault` is informational for the prompt
(`31_FORMAT_VERSIONING_AND_UPGRADE.md` owns its meaning); the updater does not act on it beyond warning.

**Lifetime.** `expiresAt` − `issuedAt` = 90 days (§9 Q2). The operator re-signs the manifest
(touch on the token) at least every 60 days even without a release; `scripts/sign-release.sh
--refresh-manifest` bumps `sequence` and the dates. An expired manifest is not an error the user must
act on: About says "Could not get a current update statement since <date>; your copy may be held
back. Check the release page." — the freeze attack made visible.

**The lifetime needs a clock, and the Mac's clock is not trusted.** A Mac whose clock is set back accepts a
manifest after it expired, so a freeze is bounded only on a Mac with a roughly right clock; a clock set
forward rejects a valid manifest (a visible, harmless failure). The updater adds one floor it can enforce
without a trusted clock: it stores the highest `issuedAt` it ever accepted (`lastManifestIssuedAt`, §3.6), and
if `now` is more than 24 hours **before** that value it treats the clock as wrong, makes no decision and says
"This Mac's clock looks wrong (it is earlier than a release statement already seen); updates are paused until
it is corrected." `sequence` monotonicity (§3.5 step 2) holds regardless of the clock.

### 3.5 Verification order

Each step must pass before the next starts; any failure stops the update, deletes the staging
directory and is reported with the step that failed. Nothing is prompted for on a failure: a prompt is
an invitation to click through the control that matters (`21_RELEASE_AND_INTEGRITY.md §4`).

1. **Manifest signature.** `keyId` in `RELEASE_KEYS`, not in the sticky revoked set; signature valid
   over domain ‖ payload. Then the payload rules of §3.4.
2. **Manifest freshness and monotonicity.** `sequence` ≥ the highest sequence ever accepted (equal only
   if the payload bytes are identical); `issuedAt` not more than 24 h in the future; `expiresAt` in the
   future (else: the stale notice of §3.4 and no offer); `now` not more than 24 h before the stored
   `lastManifestIssuedAt` (else the clock notice of §3.4). Record `sequence`, `issuedAt` and `revokedKeyIds`.
3. **Version decision.** `release.version` > running version and ≥ the highest version ever installed
   by the updater (the state file keeps it, so deleting the app and reinstalling an old one by hand does
   not let a stale manifest downgrade it later). **And never a build that cannot open this vault:** the
   offered release's `vault.readsFormats` (§3.4) must include the format on disk, read key-free from the
   vault's format hint (`vault.status.format`, 31_FORMAT_VERSIONING_AND_UPGRADE.md U2) through the broker;
   a build older than the vault's on-disk format would refuse it (31 F5) — or, before 31's error exists in
   that build, report a wrong passphrase — so such an offer is refused with "This release cannot open your
   vault (format N)". When the broker does not answer, no install is offered. If running < `minimumSafeVersion`, the prompt says the
   installed version has a known security problem. **The updater never downgrades.**
4. **Artefact.** Download (on the owner's press only); size equals `size`; SHA-256 of the file the shell
   holds open equals `sha256` (the helper's reported hash is compared too, and the shell re-hashes from
   its own open descriptor; §3.6). Then unpack into a fresh directory.
5. **Code signature and notarisation of the new bundle.** `assess` with the Developer ID requirement
   (§2.2) and the Gatekeeper execution assessment; plus: `CFBundleIdentifier` equals the running one,
   `CFBundleShortVersionString` equals `release.version` exactly (so a correctly signed *older* bundle
   cannot be passed off under a new manifest entry), and each helper inside satisfies the same
   requirement.
6. **Re-check after the swap.** After §3.7's swap, `assess` the bundle at its installed path once more;
   on failure, swap back immediately (§3.8).

### 3.6 Download, staging and the state file

- **Staging**: `~/Library/Caches/com.credmgr.desktop/update/<random 128-bit hex>/` (the cache root comes from
  `credmgr_paths`, the crate that owns every CredMgr path outside the vault, never built by hand), created 0700 by the
  shell; the download is `artefact.zip` created exclusively by the helper with mode 0600; unpacking goes
  to `unpacked/` in the same directory. The directory is deleted on success, on failure, on Cancel and at
  every app start (anything left from a crash).
- **Hashing what will be used**: the shell opens `artefact.zip` once, `fstat`s it (regular file, owner
  is the user, link count 1, size as expected), hashes from that descriptor, and passes the helper
  `unpack` the same path only after checking the path still names the same inode (`fstat` of the
  descriptor and `lstat` of the path agree on device and inode). The unpacked bundle is checked by
  §3.5 step 5 **after** unpacking, so a swap of the zip between hash and unpack yields a bundle that
  still has to pass the code-signature check. A same-user process can still race between step 5 and the
  swap; step 6 re-checks at the installed path, and §2.4 explains why a same-user attacker is not
  stopped by any of this.
- **The state file**: `~/Library/Application Support/com.credmgr.desktop/update-state.json` (path from
  `credmgr_paths`; it is the desktop shell's own file, not part of the vault-format state folder `StatePaths`
  describes, so 31's inventory does not list it), 0600,
  written atomically: `{choice: "weekly"|"manual", lastCheckAt, nextCheckAt, failures,
  highestSequence, revokedKeyIds, highestInstalledVersion, lastManifestIssuedAt, pendingRollback?}`.
  No identifier, no URL history, no vault data. Listed in `PRIVACY.md §2`.

### 3.7 Installing: lock, swap, restart, relaunch

Only after the owner presses **Install and relaunch** in the prompt (§3.9):

1. **Preconditions**, each refusing with a sentence: the app's own integrity is `verified`; not
   translocated; the bundle's parent directory is writable by the user and on the same volume as the
   staging directory can be made to be (the staged bundle is moved next to the installed one first, as
   `.CredMgr.app.update-<random>`, created 0700); no restore or import in progress in this window.
2. **Lock the vault** through the existing `vault.lock` broker op (the bridge's lock path, which also
   clears the clipboard as every lock does) and wait for the answer. If the broker does not answer, the
   update continues: a broker that cannot be reached holds nothing this window can lock, and it is
   restarted in step 5.
3. **Swap** with the helper's `swap` (atomic exchange). The old bundle is now at
   `.CredMgr.app.update-<random>`; rename it `.CredMgr.app.previous` (replacing an older one).
4. **Re-check** the installed bundle (§3.5 step 6).
5. **Restart the broker** if the login agent is installed: `launchctl kickstart -k
   gui/<uid>/com.credmgr.brokerd`, so `KeepAlive` starts the new `credmgrd` from the new bundle, locked.
   If the broker was started some other way (a terminal, Homebrew's binary), say so: "A broker started
   outside CredMgr is still running the old version; restart it."
6. **Relaunch** the app (`AppHandle::restart()`, which re-executes the same path, now the new bundle)
   and write `pendingRollback: {from, to, at}` to the state file before exiting.
7. **On the new version's first start**: if `pendingRollback` names this version, run the self-check;
   on success keep `.CredMgr.app.previous` until the first successful unlock with the new version, then
   delete it and clear `pendingRollback`.

**The vault is never touched.** If the new broker needs a vault-format upgrade, it asks for it after
unlock under `31_FORMAT_VERSIONING_AND_UPGRADE.md`'s rules; the updater has finished by then.

### 3.8 Failure and rollback

- **Before the swap**: nothing on disk changed outside the cache; the staging directory is deleted; the
  failure and its step are shown in About; the next automatic check backs off (§3.11).
- **Step 6 fails, or the new app fails its self-check on first start, or does not reach its window**
  (the old app is not running to notice; the next start of whichever bundle is at the path reads
  `pendingRollback`): offer **Go back to <old version>**, which swaps `.CredMgr.app.previous` back with
  the same atomic exchange and kickstarts the broker. This is the only "downgrade" the updater performs,
  it is to the exact bundle that was installed before, and it is offered **only while no vault has been
  unlocked by the new version** — after that, a format upgrade may have happened, and going back is
  `31_FORMAT_VERSIONING_AND_UPGRADE.md`'s question, not the updater's.
- **A crash at any point** leaves either the old app or the new one at the path (the swap is atomic)
  and possibly a hidden sibling; the next start cleans the cache and resolves `pendingRollback`.

### 3.9 What the owner sees

The offer, in Settings › About and as a banner after a check that found one (never over a dialog, never
on the Lock screen, never while revealing):

> **CredMgr 2.0.2 is available.** You have 2.0.1. *(Security fix.)*
> <summary, as plain text>
>
> Installing replaces the CredMgr app in Applications. It does not open, change or upload your vault.
> CredMgr will lock your vault, install, and reopen. <If `vault.upgradesTo` is newer than the current
> format: "After you unlock, the new version will ask to upgrade your vault's format; older versions
> cannot open it after that.">
>
> [ Install and relaunch ]  [ Not now ]  [ Copy release-notes link ]

The shell has no command that opens a browser (ADR-075 removed the opener), so the notes link is
copied with `copy_text`. After **Not now** the banner does not return for this version until the next
manual check. Failure text names the step: "The update was not installed: the download did not match
the release statement (step 4). Nothing was changed."

### 3.10 Managed switch, Homebrew, the App Store, translocation

- **Compiled out of the Mac App Store edition**: the updater is a cargo feature `updater` on the shell,
  enabled by `release-app.sh` for the Developer ID build and never with `mas` (a `compile_error!` refuses
  `updater` together with `mas`); `credmgr-update` is not bundled by `tauri.mas.conf.json`; About in the
  MAS build says "Updates come from the App Store." A test in `tests/mas_config.rs` asserts the helper is
  absent and the update commands are not registered. The MAS bundle's helper list is §2.1's table:
  `credmgrd` and `credmgr` today, plus whatever 29 and 32 add, each under the same team check; the
  self-check's nested-code pass covers whatever is there, so a helper added later is checked without a
  change here.
- **Managed Macs**: the updater is disabled, and its controls say so, when the managed preference
  `UpdatesDisabled = true` is set for `com.credmgr.desktop` (read with `CFPreferencesAppValueIsForced`
  so that only a configuration profile, not a user `defaults write`, counts as "managed"), or when the
  environment variable `CREDMGR_UPDATES=off` is set (disable only; no value enables anything).
- **Homebrew**: the prepared formula installs the CLI tarball, not the app, so the app's updater has no
  Homebrew case today. If a cask ever installs the app (its path resolves under a `Caskroom` directory),
  the updater defers: "This copy is managed by Homebrew; update it with `brew upgrade`."
- **Translocated or read-only location**: disabled with the move-to-Applications sentence of §2.3.

### 3.11 Frequency and backoff

With **Check weekly**: one check at app start if `nextCheckAt` has passed, otherwise none; `nextCheckAt`
= now + 7 days + a random 0–24 h (so installs do not all ask at the same minute). On a network or
verification failure: retry at the next start after 1, 2, 4, then 7 days; never more than one automatic
check per calendar day; no retry loop inside a session. A manual press always checks, and is the only
way a check happens with **Only when I ask**.

### 3.12 CSP, capabilities, dependency policy and the airlock checks

- **CSP: unchanged.** The page makes no request; `connect-src` stays `ipc: http://ipc.localhost`.
- **Capabilities: unchanged.** No Tauri plugin is added. Five shell-local commands (not broker ops, no
  session, no audit record): `update_status`, `update_check`, `update_install`, `update_rollback`,
  `update_choice_set`; each a `SHELL_COMMANDS` row with drift-guard coverage. **The broker op count is
  unchanged.** No broker error code is added; bridge-local codes `update_unavailable`,
  `update_refused` (with a `step` detail) and `update_failed` are added beside ADR-166's.
- **`dependency_policy.rs` and the shell's `deny.toml`: unchanged and still binding.** The shell links
  no HTTP or TLS crate; the network lives in the Swift helper, outside every Cargo graph.
- **Airlock (`17_AIRLOCK_AND_LLM.md §1`, `scripts/airlock-check.sh`)**: A-1 and A-2 stay exactly as they
  are for `credmgrd`. Added: the A-1 symbol scan also runs on `credmgr` and on the shell executable
  `CredMgr`, extended with the Apple network names (`NSURLSession`, `CFNetwork`, `nw_connection`,
  `CFStream`) matched in symbols and in strings (the shell reaches AppKit by class-name strings through
  `objc2`, so a symbol scan alone could miss a class looked up by name). `credmgr-update` is the one
  binary allowed those names; the check asserts it is present only in the Developer ID bundle and that
  it links no TLS library besides the system's. The strings scan of the shell is new and may meet
  false positives (the shell links WebKit through Tauri, whose own networking is held off by the CSP,
  not by absence): before it is made blocking, it is run on the current rc.3 shell and every name it
  finds is either removed or recorded with its reason, so the check starts green on purpose.

### 3.13 The CLI

**No `credmgr update` and no `credmgr update --check`.** A CLI check would make the CLI a networked
program, which `PRIVACY.md §3` says it is not, for a convenience the app's button already provides; and
tarball and Homebrew users already have their channel. **Added instead, offline:**
`credmgr verify-release <dir>` verifies `SHA256SUMS.sig` against the pinned keys and every listed file's
hash, and prints the key id used. It reads only local files. Rejected: a `--check` that spawns the app's
helper (a second entry point to the network for no new capability).

## 4. Threat model

| Threat | What the attacker can do | Control |
|---|---|---|
| **Compromised update host** (the code host account or its storage) | Serve any manifest and any file | The manifest must verify under a pinned, non-revoked release key (§3.5 step 1); the file must match the signed hash (step 4) and carry the pinned team's Developer ID signature and notarisation (step 5). The host can only withhold or delay (freeze, below). |
| **Compromised release key** | Sign manifests and `SHA256SUMS` | Developer ID requirement still applies to installed code (§1.4); revocation via key B; sticky revocation; manifest expiry bounds a freeze. A hand-checking user can be misled about a tarball: `RELEASE.md` tells them Gatekeeper's check of the binaries is the code check. |
| **Compromised Developer ID key** | Sign code Gatekeeper accepts | The release key must also sign the manifest naming the artefact's hash; Apple revocation; notarisation scanning. |
| **Downgrade** | Offer an older, vulnerable release | Version monotonicity against both the running and the highest-ever-installed version; the bundle's own version string must equal the signed one; the updater never downgrades. |
| **Freeze** | Keep serving an old, validly signed manifest | `sequence` monotonic; `expiresAt` 90 days; a visible "may be held back" notice; `minimumSafeVersion`. Bounded, not eliminated. |
| **Man-in-the-middle** | Alter traffic | HTTPS with system trust (confidentiality of the request, not its integrity, is what TLS adds here); every byte that matters is signature- and hash-checked regardless of transport; redirects only to allow-listed hosts. |
| **Hostile manifest** (validly signed by a stolen key, or malformed) | Exploit the parser; make the app fetch from elsewhere; inject UI text | Size cap; strict parser with unknown keys refused; `url` allow-list; summary as plain text; fuzz target (§5.1). |
| **Malicious same-user process swapping the staged file** (TOCTOU) | Replace the zip or the unpacked bundle between checks | Exclusive creation in a 0700 random directory; hash from the held descriptor with inode check; code-signature check after unpacking and again after the swap; atomic exchange. A same-user attacker who wins the race could equally replace the installed app directly (A6): the updater adds no capability they lack. |
| **Updater as persistence vector** | Use the update path to plant code that runs later | No privileged component, no installer, no LaunchAgent added by the updater, no code run from the download before step 5; the helper runs only when the shell starts it and exits; the state file holds no executable path. |
| **Updater as a tracking vector** | Fingerprint or count installs | Identical request for every install, fixed User-Agent, no version, no identifier, ephemeral session, opt-in (§3.3). |
| **Agent switches updates on** | Make the machine contact a server | The choice is in the shell's state file, not on the switchboard; no MCP tool, CLI command or broker op reaches it. |
| **Helper substitution** (fake `credmgr-presence` or `credmgr-update`) | Get a forged presence proof or a malicious install | Team-identifier check before each spawn (§2.1); release builds ignore environment overrides (ADR-148). |

## 5. Test plan

### 5.1 Unit (core, runs on Linux CI)

`credmgr_core::release`: manifest parse — valid; every unknown key; each wrong type; oversize; too many
artefacts; non-https or non-allow-listed URL; bad hex; summary with control characters. Signature —
good; one payload byte changed; wrong domain; licence-domain signature presented as a manifest;
`SHA256SUMS` signature presented as a manifest and the reverse; unknown `keyId`; revoked key (and
revocation stays sticky after a manifest omitting it); malformed DER and `r‖s`; high-`s` signature
behaviour stated by test. Decisions — sequence lower, equal-but-different, equal-and-identical;
`issuedAt` far future; expired; version equal, lower, lower than highest-installed; pre-release
ordering (`2.0.0-rc.3` < `2.0.0`); `minimumSafeVersion`. `SHA256SUMS` strict grammar (two spaces, binary
marker, CRLF refused, duplicate names refused, path traversal names refused). Test keys are generated
in the test; no private key is committed. **Fuzz targets** (row T01): `parse_manifest`,
`verify_sha256sums`, the DER converter if built.

### 5.2 Shell and helper

- Shell unit tests: the state machine with a fake helper (each helper answer and each failure maps to
  the right state and text); the state file round-trip and atomic write; backoff arithmetic; the managed
  switch; the `mas` build registers none of the five commands (`tests/mas_config.rs`).
- Helper tests (`swiftc` debug build, macOS CI or by hand): `fetch` refuses `http`, a host off the list,
  a redirect off the list, an oversize body, an existing `out`; `swap` exchanges two directories
  atomically and refuses across volumes; `probe` names the variant.
- **Integration, never leaving the machine**: the debug helper variant (refused by a release shell,
  exactly as the presence test helper is) additionally accepts `file://` URLs under a test root and an
  ad-hoc requirement. A test builds two ad-hoc-signed stand-in bundles (versions N and N+1), a manifest
  signed with a test key compiled only into debug builds, and runs check → download → verify → unpack →
  assess → swap into a temporary "Applications" directory → re-check → `pendingRollback` → rollback.
  Negative runs: tampered zip, wrong version string inside the bundle, manifest sequence rollback,
  expired manifest, revoked key. No socket is opened; the test asserts it by running under the same
  socket check `airlock-check.sh` uses.

### 5.3 By hand, on signed builds (needs R01)

Recorded in `RELEASE_VERIFICATION.md`: (1) install signed N from the `.dmg`; About shows `verified`;
(2) corrupt one resource in a copy; the copy shows the failure screen and never unlocks; (3) publish a
signed N+1 to a **test** release location with a manifest on a test channel compiled into a test-channel
build; check, install, relaunch; the broker restarted; the vault opens; `.previous` removed after unlock;
(4) repeat with a deliberately unnotarised N+1: refused at step 5, nothing changed; (5) run from the
`.dmg` without copying: translocation banner, updater disabled; (6) a managed profile with
`UpdatesDisabled`: controls disabled; (7) a packet capture of one check shows one TLS connection to the
manifest host and no other.

## 6. Work breakdown

| Step | Row | Size | Before the Developer ID certificate? |
|---|---|---|---|
| W1 `credmgr_core::release`: manifest and `SHA256SUMS` verifiers, key ring, decision functions, unit tests, fuzz targets | R20 | M | **Yes** (test keys) |
| W2 Release keys: buy two tokens, ceremony, commit public keys and attestations, pin them | R20 | S | **Yes** (needs only the tokens — an operator purchase) |
| W3 `scripts/sign-release.sh` (sign `SHA256SUMS`, write and refresh the manifest), `release.sh --verify` and `release-selftest.sh` additions, `RELEASE.md` hand-check text, `credmgr verify-release` | R20 | S–M | **Yes** |
| W4 `credmgr-update` helper (fetch, unpack, swap, probe; `assess` written against the API) and its tests | R20 | M | **Yes**, except `assess` against a real Developer ID requirement |
| W5 Shell: state machine, state file, five commands, first-run card, About UI, banner, failure screen, feature `updater`, MAS exclusion | R20 | M | **Yes** |
| W6 Start-up self-check (app dynamic and static; helper team check in shell, broker and CLI) with `self-built` path | R20 | M | **Partly**: the `self-built` and ad-hoc paths and the failure screen yes; the `verified` path no |
| W7 Airlock scan extension (CLI, shell, helper allow-list) | R20 | S | **Yes** |
| W8 `identity.conf` team id and requirement strings confirmed with `codesign -d -r-`; `verified` path; notarisation assessment; §5.3 by-hand | R20, R01 | S after R01 | **No** |
| W9 First signed release that pins the keys; first manifest published; a test-channel N→N+1 run | R20, R01, R03 | S | **No** |
| W10 Corpus amendments (§7) and the ADR | M08 | S | **Yes** (with the code that makes them true) |

**Bootstrap fact:** clients older than the first release that contains the updater (every rc today)
cannot update themselves; they install that release by hand. The first signed release must already
carry both pinned keys.

**Sizes, honestly.** W1–W10 sum to about L (two M-sized Swift/shell pieces, the core verifier, and the
by-hand signed-build passes), matching register row R20's L. Agent sessions for 2.0.0: roughly 6–8, of which
W8–W9 cannot start before the Developer ID certificate (R01).

**The smallest variant that still delivers ADR-177 item 4's integrity half, offered (§9 Q6), not chosen:**

| Phase | Steps | Delivers | Loses until phase 2 |
|---|---|---|---|
| 1 (2.0.0) | W1 (checksum verifier and key ring only), W2, W3, W6, W7 | a signed `SHA256SUMS`, `credmgr verify-release`, the hand check in `RELEASE.md`, the start-up self-check and helper team checks, the extended airlock scan | any in-app update: users learn of releases from the release page as today, and `PRIVACY.md` keeps "There is no update check" word for word |
| 2 (2.0.x or 2.1) | W1 (manifest half), W4, W5, W8 (updater part), W9, W10 | the opt-in updater | — |

Phase 1 alone is about M. ADR-177 item 4 says the updater is "in 2.0.0", so choosing phase 1 alone needs the
operator's explicit word and an ADR line.

## 7. Amendments this design requires

### 7.1 Sentences in `21_RELEASE_AND_INTEGRITY.md` that become wrong

| Where | Sentence (abridged) | Why wrong |
|---|---|---|
| Status | "There is no … update channel … and no self-integrity check" | becomes false when W5/W6 land (true until then) |
| §2.1 | `SHA256SUMS.asc  detached signature over SHA256SUMS` | the file is `SHA256SUMS.sig`, ECDSA P-256 DER, not OpenPGP |
| §2.1 | the `.msi`, `.AppImage`, `.deb`, `.rpm` rows | listed as release artefacts; not for 2.0.0 (ADR-147 item 3) |
| §2.3 (a)/(b) | "the shipped-resource manifest (§3 step 3), signed into the binary" | dropped (§2.1 here) |
| §2.3 | "the commercial-licence certificate … would be Ed25519" | ADR-154 chose P-256 |
| §2.3 | "`crates/core` cannot do this today … nothing else in the signature family" | already false since ADR-098 (verify-only P-256); ADR-153 lists the stale twin sentences in `04_CRYPTO_AND_KEYS.md §1.1` and `05_THREAT_MODEL.md §9.3` |
| §2.3 rule 2 | "whichever lands first should record the crate selection as an ADR" | ADR-154 already selected `p256`; this document's ADR applies it |
| §3.1 step 3 | "hash the shipped resource set … compare against the resource manifest" | replaced by the static nested-code check |
| §3.1 | "refuse to unlock" | precisely: this window never asks the broker to unlock; the CLI is unaffected |
| §3.3 | four states | adds `verified (App Store)` and translocated; `unverified (repackaged)` is non-macOS only |
| §4 | "The app will not check for updates on its own" | an opt-in weekly check exists |
| §4 | "The check will therefore run in the shell or CLI process, which is also the only outbound connection the product will ever make" | it runs in `credmgr-update`, started by the shell, never by the CLI |
| §4 | "A downgrade will be permitted only while `vault_fmt` still matches" | the updater never downgrades; the only reversal is the rollback of §3.8 here |
| §8 steps 5, 7, 8 | `SHA256SUMS.asc` | `SHA256SUMS.sig`; the manifest is signed by `sign-release.sh` |
| §10 | row "`16_CROSS_PLATFORM.md §8.3` … updater" | that table says "Tauri updater"; superseded |

**Replacement text for `21_RELEASE_AND_INTEGRITY.md §4`** (the section's design paragraphs; its
"What exists today" paragraph stays until W5 lands):

> **Opt-in.** The desktop app (Developer ID edition only) checks for updates when the owner presses
> Settings › About › Check for updates, and once a week only if the owner chose "Check weekly" when
> asked after the first unlock. Nothing is downloaded or installed without a press of Install. The
> request is identical for every install and carries no identifier (`34_UPDATE_AND_SELF_INTEGRITY.md
> §3.3`).
>
> **Signed, four ways.** The manifest is signed with a pinned P-256 release key; the download must match
> the signed hash; the new bundle must carry the pinned team's Developer ID signature and a notarisation
> ticket and name the signed version; it is checked again after an atomic swap
> (`34_UPDATE_AND_SELF_INTEGRITY.md §3.5`). A failure changes nothing and is not prompted about.
>
> **The app, never the vault.** The updater locks the vault, replaces the app bundle and restarts the
> broker; it never reads or writes the vault or state directory. A vault-format upgrade is the new
> broker's, after unlock, with confirmation (`31_FORMAT_VERSIONING_AND_UPGRADE.md`). This discharges A-6.
>
> **Never in the broker, never in the CLI.** The network fetch runs in `credmgr-update`, a helper inside
> the app bundle that the shell starts per request; `credmgrd` and `credmgr` link no network code (A-1
> and the extended binary scan). The updater never downgrades; the Mac App Store edition has none.

**Replacement text for `21_RELEASE_AND_INTEGRITY.md §3.1`'s sequence:**

> 1 read the embedded build stamp · 2 check the running code (`SecCodeCheckValidity`) and the bundle on
> disk with nested code (`SecStaticCodeCheckValidityWithErrors`) against the flavour's pinned
> requirement · 3 on a mismatch, show only the failure screen and never ask the broker to unlock ·
> a build with no team identifier and none expected reports `self-built`.

### 7.2 `PRIVACY.md` replacement text

**§1, second paragraph's last sentence, replaced by:**

> … the vault process contains no HTTP client at all. It is not a setting you could flip — the
> capability is absent, and the build checks it: `cargo deny` bans every HTTP client, HTTP server and
> TLS binding in both Cargo workspaces, a test in the desktop shell fails if one reaches the macOS
> build, and a binary scan checks `credmgrd`, `credmgr` and the app for network code. The one exception
> is the optional update helper described in §3.

**§3, from "The **desktop shell** makes no network request either" to the end of the paragraph, replaced
by:**

> The **desktop shell** makes no network request either: its window content policy allows only the Tauri
> IPC, it links no HTTP client, and it has no plugin that opens a browser. **One optional exception: the
> update check** (direct-download edition only; the App Store edition has none). It is off until you
> choose it. Settings › About › Check for updates asks once when you press it; if you chose "Check
> weekly" when asked after your first unlock, it also asks once a week. Each check is one HTTPS request
> made by a small helper inside the app, `credmgr-update`, to the release page of CredMgr's public source
> repository, which is hosted by a third party (the code host), not by us. The request is the same for
> every copy of CredMgr: it carries no account, no identifier, no CredMgr version number, no vault data and
> no cookie. The host sees your IP address and the time, as any website does, and the technical details of
> the encrypted connection, which differ between macOS versions and so hint at which one you run. If an update exists and you
> press Install, the helper downloads that release's app archive (which tells the host which version you
> are fetching), and CredMgr checks its signatures before anything is replaced; the vault is locked first
> and never read or changed. A managed Mac can switch the check off with a configuration profile; the
> environment variable `CREDMGR_UPDATES=off` switches it off too. The broker, the CLI and the MCP server
> never make a request, update or otherwise.

**§2 table, new row:**

> | Update choice and history (only if you use the update check) | `~/Library/Application Support/com.credmgr.desktop/update-state.json` | No: plaintext `0600`; your weekly/manual choice, when it last checked, the highest release statement and version it accepted, and revoked release keys. No identifier, no vault data. |

### 7.3 Other corpus sentences that become wrong

- `17_AIRLOCK_AND_LLM.md §1`, row A-6 "Enforced by `21_RELEASE_AND_INTEGRITY.md`" → "by
  `34_UPDATE_AND_SELF_INTEGRITY.md §3` (helper outside the broker, four-step verification, no vault
  access), `21_RELEASE_AND_INTEGRITY.md §4`"; and the diagram line "NO auto-update of the vault" stays
  true.
- `04_CRYPTO_AND_KEYS.md §1.1`, heading and "target design … Ed25519" → P-256 verify-only is the one
  public-key signature primitive, used by presence, licences and releases.
- `05_THREAT_MODEL.md §9.2`: unchanged in intent; its "reproducible builds" clause stays R21.
- `02_ARCHITECTURE.md §6.4`: "hash the shipped resource set against a manifest signed into the binary"
  and "no signature primitive at all" are wrong (§2.1 here; ADR-098).
- `16_CROSS_PLATFORM.md §8.3`, row "Updates: Tauri updater, signed manifest, opt-in" → "a purpose-built
  updater (`34_UPDATE_AND_SELF_INTEGRITY.md §3`)"; and "a detached signature" means `SHA256SUMS.sig`.
- `10_API_AND_MCP.md §5`: the shell-command list gains the five update commands and `app_integrity()`
  becomes `update_status`'s integrity field (or stays its own command; decided in W6).

## 8. Per-OS notes

| Part | macOS (Apple Silicon) | Windows | Linux |
|---|---|---|---|
| `SHA256SUMS.sig` and `verify-release` | `planned` (W1, W3) | `planned`, portable as is | `planned`, portable as is |
| Manifest verifier, decision logic | `planned` (core, pure) | portable as is | portable as is |
| Self-check | `planned`: Security.framework | not designed: `WinVerifyTrust` on the executable, Authenticode publisher pinned | not designed: AppImage signature when present, else `self-built` / `unverified (repackaged)` |
| Updater helper | `planned`: Swift, URLSession, `renamex_np` swap | not designed: a Rust helper in its own Cargo workspace or WinHTTP; MSI or replace-on-restart semantics | not designed: distribution packages update themselves; the updater would defer as for Homebrew |
| App Store flavour | compiled out (ADR-162) | Microsoft Store would be the same rule | — |

Nothing here promises Windows or Linux for 2.0.0 (ADR-147 item 3, ADR-176). Under 32 §3's fail-closed rule a
missing mechanism there (the self-check, the helper check) is a named refusal and the binaries refuse to start; no
part of this design falls back to "unchecked" on another platform. The seams that keep them possible: the verifier is pure core; the helper contract is JSON and platform-neutral; the pinned
requirement is a per-platform value behind one function; the state file's path comes from the shell's
path module.

## 9. Open questions for the operator

| # | Question (answer by picking) | Recommendation | If answered otherwise |
|---|---|---|---|
| Q1 | Release-key hardware: (a) two hardware security keys with PIV, (b) one key plus the release Mac's Secure Enclave as standby | **(a)**: a standby stored away from the Mac survives losing the Mac. It is an operator purchase of two devices | (b): one purchase; losing the release Mac loses the standby, and the next release must pin a new standby |
| Q2 | Manifest lifetime: 30, 90 or 180 days (re-signed at two thirds of it) | **90 days**: re-signing every 60 days is six touches a year | 30: a shorter freeze, eighteen touches a year; 180: three touches, a freeze of up to half a year. On a Mac with a wrong clock none of these bounds holds (§3.4) |
| Q3 | Manifest host: (a) the code host's release assets, (b) the vendor website | **(a)**: the project runs no server and holds no logs | (b): the project holds access logs it could be asked for; `PRIVACY.md`'s "no servers" becomes false |
| Q4 | First-run question: (a) ask once, two equal buttons, (b) button only, never asked | **(a)**: otherwise most people never learn of security releases | (b): no network contact unless pressed; fewer people on fixed versions |
| Q5 | `minimumSafeVersion`: warn only, or refuse to unlock below it? | **Warn only**: a local vault must open offline | refuse: an offline owner with an old copy is locked out of their own vault |
| Q6 | 2.0.0 scope: (a) everything here, (b) phase 1 of §6 only (signed checksums, `verify-release`, self-check), updater later | **(a)** if R01 (Developer ID) arrives in time for W8–W9; otherwise **(b)**, which ADR-177 item 4 must then be amended to allow | (b) loses the in-app update until phase 2 and saves about half of R20 |
| Q7 | Drop `21_RELEASE_AND_INTEGRITY.md §3.1` step 3's separately signed resource manifest (this document's decision, §2.1)? | **Yes**: the code seal already covers every shipped file | keeping it adds a second verifier and a release step that proves nothing the seal does not |

---

## 10. Connections

| Direction | Document | What flows |
|---|---|---|
| amends | `21_RELEASE_AND_INTEGRITY.md §2`, `§3`, `§4`, `§8` | signature format, self-check, updater design, runbook signing step (§7.1) |
| amends | `PRIVACY.md` §1, §2, §3 | the one optional network contact and its state file (§7.2) |
| discharges | `17_AIRLOCK_AND_LLM.md §1` | A-6; extends the A-1 binary scan to the CLI and the shell |
| depends on | `04_CRYPTO_AND_KEYS.md §1` | the P-256 verify primitive (ADR-098) |
| depends on | `05_THREAT_MODEL.md §2` | adversary A6 bounds what §2.4 and §4 can promise |
| depends on | `27_APP_STORE.md §9` | the MAS identifiers the store-flavour requirement needs |
| supersedes in part | `16_CROSS_PLATFORM.md §8.3` | "Tauri updater" |
| sibling | `31_FORMAT_VERSIONING_AND_UPGRADE.md` | vault-format upgrades after an update; when going back is allowed |
| sibling | `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | where Windows/Linux self-check and helper seams sit; the macOS CI leg the helper tests need |
| sibling | `28_IPC_AND_PEER_IDENTITY.md` | the broker's check of its clients (this document checks helpers, not clients) |
| feeds | `13_TEST_PLAN.md §6` | new drift guards (shell commands, MAS exclusion) |

## 11. Source

**Corpus read.** `21_RELEASE_AND_INTEGRITY.md` (all), `17_AIRLOCK_AND_LLM.md §1`, `05_THREAT_MODEL.md §2`,
`§6`, `§9.2`, `04_CRYPTO_AND_KEYS.md §1.1`, `02_ARCHITECTURE.md §6.4`, `16_CROSS_PLATFORM.md §8.3`,
`10_API_AND_MCP.md §3.2`, `v2/PRIVACY.md`; ADR-019, ADR-025, ADR-075, ADR-096, ADR-098, ADR-147, ADR-148
(§P3), ADR-153, ADR-154, ADR-155, ADR-162, ADR-166, ADR-176, ADR-177 in `14_DECISIONS.md`; register rows
M08, R01, R20, R21, T01.

**Code read.** `v2/crates/core/src/presence.rs`, `licence.rs`, `Cargo.toml`;
`v2/apps/desktop/src-tauri/tauri.conf.json`, `Cargo.toml`, `capabilities/default.json`, `deny.toml`,
`tests/dependency_policy.rs`, `src/presence.rs`, `src/login_agent.rs`;
`v2/crates/keystore/src/secure_enclave.rs`; `v2/scripts/airlock-check.sh`, `release.sh`,
`sign-notarise.sh`; `v2/packaging/com.credmgr.brokerd.plist`.

**Web (fetched 2026-11-27).**
- Tauri updater plugin documentation, https://v2.tauri.app/plugin/updater/ — manifest fields
  (`version`, `notes`, `pub_date`, `platforms.<target>.url|signature`), signing mandatory, default
  "greater version only" with an overridable comparator, macOS artefact is a `.app.tar.gz`.
- `tauri-plugin-updater` 2.14.1 manifest,
  https://raw.githubusercontent.com/tauri-apps/plugins-workspace/v2/plugins/updater/Cargo.toml —
  depends on `reqwest` 0.13, `rustls` 0.23 (default feature), `tokio`, `minisign-verify` 0.3, `tar`,
  `flate2`, `osakit` on macOS.
- Apple TN3127, https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements
  — **did not render**; the requirement strings in §2.2 are therefore **unconfirmed** and are to be
  checked against `codesign -d -r-` on the first signed build.
- An App Store application's published designated requirement, https://appcatalog.cloud/apps/mace (seen
  2026-11-27 through a web search result) — the 6.1.9 / 6.2.6 + 6.1.13 pattern of §2.2; one example only.

**Confirmed on 2026-11-27.** `p256` 0.13.2 enables `ecdsa`'s `der` feature (`cargo tree --offline -e features
-i ecdsa`; `ecdsa-0.16.9/src/lib.rs:233-234`), so DER parses with today's features (§1.2). macOS's
`/usr/bin/openssl` (LibreSSL 3.3.6) verifies a P-256 DER signature with the §1.5 invocation and refuses a
changed file (local run with a throwaway key). The release-download redirect goes to
`release-assets.githubusercontent.com` (HEAD requests to a public repository, §3.3). `security-framework` 3.7.0:
MIT OR Apache-2.0, `rust-version = "1.85"`, has an `os::macos::code_signing` module
(https://docs.rs/crate/security-framework/latest/source/Cargo.toml.orig and
https://docs.rs/security-framework/latest/security_framework/os/macos/code_signing/index.html, read
2026-11-27).

**Still unconfirmed, and how the design copes.** The exact requirement strings and the App Store leaf OID
(§2.2: pinned from `codesign -d -r-` of the first signed build, not from this text); whether the App Store
re-signature keeps the developer's team identifier in the signing information (§2.1: first item of the first
MAS build's checks); the token vendor's CLI syntax and signature encoding (§1.3: `sign-release.sh` verifies
before writing); the public status of `SecTranslocateIsTranslocatedURL` (§2.1: the path test is the rule);
which `security-framework` methods cover nested-code checks, the team identifier and `SecAssessment` (§2.1: the
design needs only one safe function and allows an `extern "C"` block); the exact TLS fingerprint differences
between macOS versions (§3.3: disclosed as a hint, not measured).

---

## Proposed decision record

**ADR-NNN · Release integrity, the start-up self-check and the opt-in updater (2026-11-27; number
assigned at merge)**

**Context.** ADR-177 item 4 decided that a signed, opt-in updater is built in the desktop app and never
in `credmgrd`; register row R20 adds a detached signature on `SHA256SUMS` and a self-check at start.
`21_RELEASE_AND_INTEGRITY.md` held a `planned` design that assumed an Ed25519 primitive, a separately
signed resource manifest, GPG for the checksums and the Tauri updater. `34_UPDATE_AND_SELF_INTEGRITY.md`
is the design.

**Decision.**
1. **One signature primitive:** ECDSA P-256 verify-only (`p256`, already in core since ADR-098, used by
   ADR-154). Two release keys generated on two hardware tokens, both pinned in every verifying binary;
   key A signs, key B is the offline standby. The keys sign `SHA256SUMS` (DER, `SHA256SUMS.sig`,
   checkable with stock `openssl`) and the update manifest (domain `credmgr/v2/update-manifest/v1\0`).
   Keys are added only by a new binary; revocation is by manifest and sticky.
2. **Self-check at start:** the app checks its running code and its bundle with nested code against the
   flavour's pinned requirement (Developer ID team, or Apple's App Store signature for `mas`); on failure
   the window shows only a failure screen and never asks the broker to unlock; a build with no team and
   none expected reports `self-built`. The separately signed resource manifest is dropped (the code seal
   covers the resources). The broker, the CLI and the shell check a helper's team identifier before
   spawning it. The broker does not check itself.
3. **Updater:** in the Developer ID edition only (`updater` feature; never with `mas`), off until the
   owner chooses; a button always, and a weekly check only if chosen when asked once after the first
   unlock; the choice lives in the shell's state file, not on the switchboard. Network, unpacking,
   Apple assessment and atomic swap in a Swift helper `credmgr-update` started by the shell per request;
   verification and decisions in `credmgr_core::release`. One static URL on the code host; the request is
   identical for every install. Verification: manifest signature → freshness and sequence → version
   (never down, never one that cannot read the vault's on-disk format) → artefact hash → Developer ID and notarisation and bundle version → re-check after swap.
   The vault is locked first and never touched; rollback only to the previous bundle and only before the
   new version has unlocked a vault.
4. **No CLI update command**; `credmgr verify-release` verifies a download offline.
5. **Unchanged:** the broker op count (no op from this document), the broker error codes (no new wire code
   from this document), the MCP tool list, the CSP, the Tauri capability, the shell's dependency policy, A-1
   and A-2 for `credmgrd`. No on-disk vault-format change: the only new file is the shell's update state file
   outside the vault and state folders (31_FORMAT_VERSIONING_AND_UPGRADE.md §3 does not list it). Added: five shell commands,
   three bridge-local codes, the A-1 scan over `credmgr` and the app executable.

**Rejected.** minisign/Ed25519 (second primitive, no hardware birth, tool to install); the Tauri updater
plugin (HTTP and TLS stack in the shell process, minisign, no freshness or revocation); Sigstore keyless
(online verification, hosted identity, fragile on the owner's network, heavy verifier); GPG (parser
surface, not on a stock Mac); updates on by default; a `credmgr update --check`; a broker self-check that
refuses to start; a vendor-hosted manifest.

**Consequence.** `21_RELEASE_AND_INTEGRITY.md` §2–§4 and §8, `PRIVACY.md` §1–§3, `17_AIRLOCK_AND_LLM.md`
§1 (A-6), `04_CRYPTO_AND_KEYS.md` §1.1, `02_ARCHITECTURE.md` §6.4 and `16_CROSS_PLATFORM.md` §8.3 are
amended with the code that makes the new text true. Operator items: two hardware tokens and the key
ceremony; the Developer ID certificate (R01) for the `verified` path and the first signed release.

**Tests.** `crates/core/src/release.rs` unit tests and fuzz targets; shell state-machine and MAS-exclusion
tests; helper tests; the loopback-free integration test with ad-hoc stand-in bundles; `airlock-check.sh`
extensions; the by-hand list in `RELEASE_VERIFICATION.md`.

## Review record (2026-11-27)

Adversarial second pass by a reviewer who did not write the first draft. Citations sampled against the worktree:
`presence.rs:116`, `core/Cargo.toml:60`, `licence.rs:32-40`, `:297`, `:320`, `:397-400`, `tauri.conf.json:30-36`,
`:58-62`, `tauri.mas.conf.json:7-11`, `dependency_policy.rs:35`, `airlock-check.sh:22-32`, desktop `presence.rs:57`,
`:89`, `secure_enclave.rs:103`, `login_agent.rs:193`, `sign-notarise.sh:97`, `:135`, `:149`, `PRIVACY.md:94-104`,
desktop `Cargo.toml` `[features] mas`. All held except the licence line numbers (corrected).

| Challenged | Found | Changed |
|---|---|---|
| DER parsing in `p256` (unconfirmed) | `p256` 0.13.2 enables `ecdsa/der`; `from_der` available | §1.2: confirmed; fallback converter removed |
| LibreSSL verifying ECDSA DER (unconfirmed) | verified locally, LibreSSL 3.3.6 | §1.5 confirmed |
| Key rotation: how does a {A,B} build learn C; what after both revoked | rule unstated; dead end unstated | §1.4: "pin current + standby" rule; explicit terminal state and message |
| Compromised host / release key / Developer ID alone | each alone cannot install code (§3.5 steps 1, 4, 5) | stands |
| Freeze bound without a trusted clock | expiry depends on the Mac's clock | §3.4, §3.5: honest statement; a clock-floor check from `lastManifestIssuedAt` |
| Downgrade | never downgrades; bundle version must equal the signed one | stands |
| TOCTOU on the staged zip and bundle | a same-user racer can win between checks | stands, with step 6's re-check and A6 stated (§3.6, §4) |
| "Self-built" as a bypass | only reachable by patching the binary; gives less, not more | §2.2 paragraph added |
| App Store requirement string | `subject.OU` of the developer cannot be in an Apple-re-signed leaf | MAS row corrected; team id compared from signing info; strings pinned from `codesign -d -r-` |
| Helper coverage (presence, session-watch, update; MAS) | MAS bundles no presence helper today; session-watch from 32 not covered | §2.1 helper table; §3.10 MAS list; one check function for all helpers |
| `security-framework` MSRV and coverage | 1.85 (within ADR-178's 1.89 floor); module exists; method coverage unknown | §2.1: design independent of the crate |
| "Request identical for every install" | URLSession adds `Accept-Language` and an OS-dependent `Accept-Encoding`; TLS handshake differs by macOS version | headers fixed; disclosure of the TLS hint in §3.3 and in the `PRIVACY.md` replacement text |
| Redirect host (unconfirmed) | measured: `release-assets.githubusercontent.com` | §3.3 allow-list |
| A-1 strings scan of the shell | could be red on day one through WebKit/Tauri strings | §3.12: measured and recorded before it blocks |
| Network stack in `credmgrd` / CLI | none added; helper is the only networked binary; MAS compiles it out (`compile_error!` on `updater` + `mas`) | stands, strengthened |
| Counts and format | no op, no tool, no wire code, no vault-format change | stated in the ADR text |
| Scope | updater and integrity are separable | §6 minimal variant; Q6 |
| Silent decisions | dropping doc 21's resource manifest; two tokens to buy | Q7; Q1 now states the purchase |
| Foundation review, applied 2026-11-27 | toolchain is ADR-178's 1.89 floor / 1.94.1 pin; `credmgr-session-watch` (32) is started by the broker; paths owned by `credmgr-paths`; 31's newer-vault rule; 32's fail-closed rule; broker error total 30 after 29 and 31 | every 1.78 assumption replaced; session-watch in the §1.1 signing list and §2.1's helper table and per-spawn team check; staging and state-file paths from `credmgr_paths`; §3.5 step 3 refuses a release that cannot read the on-disk vault format; §8 fail-closed sentence. This document adds no wire error code |
