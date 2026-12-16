<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-176 and ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Device key, counter anchor and the keystore-backend contract

**Status (2026-11-27): design, nothing in it is built.** It specifies register rows M02 and X06 (the traits, the
start-up probe, a backend identifier and a format version in every wrap file) and gives F03 (a machine-lock device
key sealed in the Secure Enclave) and S02 (a rollback counter anchored in hardware) the contract they build on.
What exists today: a `PlatformKeystore` trait whose passphrase half is used and whose counter half has no caller, a
Secure Enclave helper that the broker and the command line call directly, a machine-lock key that is a file, and a
rollback counter that is an HMAC'd file in the state folder. `2.0.0` is macOS on Apple Silicon only (ADR-147 item 3,
ADR-177 item 7); every Linux and Windows row below is `planned` for `2.1` and states only what the traits must not
rule out. The wrap-file change is a vault-format change; its upgrade is the worked example in
`31_FORMAT_VERSIONING_AND_UPGRADE.md`.

---

## 1. Scope and non-goals

**In scope.**

- Three platform-neutral traits in `crates/keystore`: `DeviceKey` (a non-exportable P-256 key: probe, enrol, sign,
  ECDH, ephemeral), `MachineSeal` (what seals the passphrase wrap to one machine) and `CounterAnchor` (a monotonic
  rollback counter). Their Rust signatures, error taxonomy, owners and callers.
- The Secure Enclave helper as the first `DeviceKey` implementation; the ADR-165 key file as the first `MachineSeal`
  implementation; software implementations for CI.
- The start-up probe (the unbuilt `16_CROSS_PLATFORM.md §4.5`), the record of the achieved tiers in the signed
  registry, downgrade detection, and the tier names `keystore.status` reports.
- The wrap-file format: a `keystore` identifier and a version in `keys/root.wrap.pass`, `keys/root.wrap.recovery` and
  `keys/root.wrap.se`, authenticated, with a fail-closed rule for an unknown backend or a newer version.
- A per-OS table, the security analysis (K-5 and K-8 restated), and the refactor plan in reviewable steps.

**Non-goals.**

- The Linux and Windows keystore ports (register X11, X12; designs M03, M04). This document names only what the
  traits must not preclude for them.
- The transport and peer identity (`28_IPC_AND_PEER_IDENTITY.md`), tokens (`30_TOKENS_AND_AGENT_SCOPE.md`), the CI
  matrix (`32_PLATFORM_SEAMS_AND_CI_MATRIX.md`).
- The upgrade machinery itself (journal, backup, fixtures): `31_FORMAT_VERSIONING_AND_UPGRADE.md`.
- Changing what the passphrase or recovery-code wraps protect. They stay as they are (`04_CRYPTO_AND_KEYS.md §2`); a
  device key is always an extra door or an extra seal, never the only way in.
- A hardware wrap of the orphan cold key (`16_CROSS_PLATFORM.md §3`, kind `0x02`). Out of scope here.

---

## 2. Today in code

Read on 2026-11-27 at `ab1b878`. Every statement carries the file and line it was read from (paths under
`v2/crates/` unless stated).

### 2.1 The trait, and what actually goes through it

- `keystore/src/lib.rs:36-44` declares `KeystoreId { MacosSecureEnclave, WindowsHello, WindowsDpapi, LinuxTpm,
  LinuxSecretService, Software }`; `:48-53` `Tier { Hardware, OsProtected, Software }`; `:59-69` `Capabilities`;
  `:91-110` `PlatformKeystore { id, capabilities, wrap_root, unwrap_root, verify_presence, read_counter,
  write_counter }`.
- **The passphrase wrap does go through the trait.** Every passphrase check builds a request-scoped
  `SoftwareKeystore` and calls `PlatformKeystore::unwrap_root` / `wrap_root` on it: `brokerd/src/state/durable.rs:248-249`
  (`root_from_passphrase`), `brokerd/src/state/rotate.rs:703-704` (rotation's new pass wrap),
  `brokerd/src/state/machine_lock.rs:1155-1156` (a machine-lock bind's new root key), `brokerd/src/state.rs:1039-1041`
  (`begin_init`). *This corrects the brief's "the real path does not go through it": the software half does; the
  Secure Enclave half does not.*
- **The Secure Enclave does not go through the trait.** `keystore/src/secure_enclave.rs:334-430` has a
  `SecureEnclaveKeystore` that implements `PlatformKeystore`, but nothing outside its own tests constructs it (a
  workspace search for `SecureEnclaveKeystore` finds only its definition and a field type). The broker and the CLI
  call `secure_enclave::Helper` directly:
  - `brokerd/src/state/presence.rs:362-368` `presence_helper()` → `Helper::locate`;
    `:445` `device_enrol` (helper `enroll`, then `secure_enclave::seal_to_public` at `:455`);
    `:479` `resealed_device_wrap` (`seal_to_public` at `:510`, called by rotation at `brokerd/src/state/rotate.rs:865`);
    `:538` `unlock_with_device` (`open_with_helper` at `:555`).
  - `brokerd/src/ops.rs:3102-3117` `presence.status` calls `helper.probe()`.
  - `cli/src/main.rs:772` (answering `presence_required`), `:807` (`touch_id_ready`), `:1121` (`credmgr presence
    enrol`), all through `keystore/src/presence_client.rs`, which keeps the presence key at
    `<state>/se/presence.key.json` (`presence_client.rs:23-24`).
  - The desktop shell has its **own** helper client and deliberately does not depend on `credmgr-keystore`
    (`apps/desktop/src-tauri/src/presence.rs:8-12`, ADR-035); a drift guard pins the key-file layout.
- **The counter half has no caller.** `read_counter` / `write_counter` are implemented by
  `keystore/src/software.rs:174-209` (an Argon2id-sealed `<name>.swcounter`) and `keystore/src/secure_enclave.rs:410-428`
  (a plain-text `<name>.secounter`, not sealed at all) and called only by those files' tests.
- **The broker starts on an inert placeholder.** `brokerd/src/main.rs:198-209` builds `SoftwareKeystore` from an
  empty passphrase and passes it to `BrokerState::new`. It is not a way in: on a disk-backed vault both paths that use
  it refuse (`brokerd/src/state.rs:1310-1316`, `:2451-2453`); it is what in-memory test fixtures unlock with.

### 2.2 The helper protocol

`native/macos/presence/main.swift:101-161` answers five commands, one JSON object in, one out: `probe`, `enroll`
(`purpose` `presence` or `wrap`), `sign`, `ecdh`, `ephemeral`. Errors are `cancelled`, `locked_out`, `unavailable`,
`failed`, `bad_request` (`main.swift:47-61`, `:97`, `:117`), plus `timed_out` added on the Rust side
(`keystore/src/secure_enclave.rs:41`, `:166-176`). The shape is OS-neutral: nothing in a request or a reply names
CryptoKit. A release build refuses a helper whose `probe` does not name the production variant
(`secure_enclave.rs:103-121`). The ephemeral ECDH runs in the helper so that no secret P-256 scalar is handled in Rust
(`core/src/presence.rs:140-143`, RUSTSEC-2026-0387).

### 2.3 The wrap files and the device-key file

| File | Bytes today | Version marker | Backend marker | Authenticated by | Writer | Reader |
|---|---|---|---|---|---|---|
| `<vault>/keys/root.wrap.pass` | **binary, not JSON.** Plain: 76 bytes `salt(16) ‖ nonce(12) ‖ ct(32) ‖ tag(16)` (`keystore/src/software.rs:45-69`). Machine-locked: 120 bytes `CMMLOCK1 ‖ keyId(8) ‖ nonce(12) ‖ ChaCha20-Poly1305(device key, plain wrap)` (`keystore/src/machine_lock.rs:1-8`, `:35-47`) | none; the form is inferred from the magic and the length (`machine_lock.rs:122-133`) | none; the reader assumes `KeystoreId::Software` (`brokerd/src/state/durable.rs:225-229`, `:585-588`) | the AEAD tag(s) only | init `state.rs:1125-1128`; rotation `rotate.rs:1075`; bind/unbind/recover `state/machine_lock.rs` | `durable.rs:216-262` |
| `<vault>/keys/root.wrap.recovery` | **binary**, 60 bytes `nonce(12) ‖ ct+tag(48)` (`core/src/recovery.rs:90-121`) | none | none (needs no backend) | the AEAD tag | init `state.rs:1129-1132`; rotation `rotate.rs:1072` | `state/recover.rs:162-181`, `durable.rs:979-981`, `scripts/emergency-decrypt.mjs` |
| `<vault>/keys/root.wrap.se` | JSON `{v:1, keystore:"macos-secure-enclave", wrapBlob, wrapPublic, sealed, createdAt, tag?}` (`store/src/presence_file.rs:141-156`); `sealed` is `CMSE ‖ 1 ‖ ephPublic(65) ‖ nonce(12) ‖ ct(32) ‖ tag(16)`, 130 bytes (`core/src/presence.rs:125-131`) | `v` (`v != 1` refused, `presence_file.rs:257-262`) | `keystore`, a string | `tag` = HMAC under a root-derived key over `(v, keystore, wrapBlob, wrapPublic, createdAt)` (`presence_file.rs:182-198`, ADR-148 P1-1) | `presence.rs:445`, `:479` | `presence.rs:538` |
| `<state>/machine/lock.key` | 32 raw bytes, mode 0600 (`keystore/src/machine_lock.rs:156-300`) | none | none | — | `DeviceKey::load_or_create` (`machine_lock.rs:253`) | the same |
| `<state>/se/presence.key.json` | the Secure Enclave presence key's opaque blob and public point (`keystore/src/presence_client.rs:23-66`) | — | — | — | CLI, desktop shell | CLI, desktop shell |

So the gap the register names ("a keystore field in the wrap files") is real for the passphrase and recovery wraps
and already closed for the Touch ID wrap, which carries an authenticated `keystore` string since ADR-148.

### 2.4 The rollback counter

`store/src/generation.rs:37-111`: `<state>/vaultGeneration.counter`, JSON `{value, hmac}`, the HMAC under
`HKDF(RK, "generation-counter/vaultGeneration")` over the big-endian value. Read and checked at unlock
(`brokerd/src/state/durable.rs:446-526`); a missing counter is refused unless `CREDMGR_ACCEPT_MISSING_ROLLBACK_COUNTER=1`
or a restore marker verifies (`durable.rs:451-506`); advanced **after** the registry write
(`durable.rs:713-730`), so the on-disk generation is never behind the counter. The counter is **not keyed by vault**:
its path is `<state>/<name>.counter` (`generation.rs:61-63`), while the machine lock already supports several vaults
per state folder (`brokerd/src/state/machine_lock.rs:441-447`). Inferred from the code, not tested: a second vault
opened against the same state folder meets the first vault's counter, whose HMAC is under another root key, and is
refused as tampered. Restoring a whole-disk snapshot restores this file with the vault, which is K-8
(`PHASE8_AUDIT_REPORT.md` §4).

### 2.5 What the user is told

`keystore.status` (`brokerd/src/ops.rs:3258-3266`) reports the machine lock only: `tier` `"file"` or `"off"` and
`secureEnclave: false`, hard-coded (`ops.rs:743-746`). `presence.status` reports what the helper's probe says
(`ops.rs:3102-3117`). Nothing reports the tier of the rollback counter, and no start-up probe exists
(`16_CROSS_PLATFORM.md §4.5` is `planned`).

---

## 3. The contract

Numbered statements are normative and each is tested (§7). "MUST" is used only where a test can fail.

### 3.1 Crates, owners and callers

**R1.** The traits, their error types and every backend live in `crates/keystore`. No other crate defines a backend.

**R2.** Callers, exhaustively:

| Crate | May call | Why |
|---|---|---|
| `crates/brokerd` | `DeviceKey` (probe, enrol `Wrap`, ecdh, ephemeral), `MachineSeal`, `CounterAnchor` | the root wrap, the machine lock and the rollback anchor are broker decisions |
| `crates/cli` | `DeviceKey` (probe, enrol `Presence`, sign) | the Touch ID prompt for a presence proof is shown by the client the person is using; the broker only verifies (`core::presence::verify`) |
| `crates/mcp` | nothing | it holds no key and never prompts |
| `crates/core`, `crates/store` | nothing | pure / storage; values computed with a backend are passed in |
| `apps/desktop/src-tauri` | its own helper client, unchanged (ADR-035) | held to the same protocol by a shared vector file (§7, test `devkey_protocol_vectors`) |

**R3.** `crates/core::presence::verify` remains the only signature verifier for presence proofs. A backend never
decides whether a person was present; it produces a P-256 signature the broker checks against an enrolled public key.

### 3.2 `DeviceKey`

```rust
// crates/keystore/src/device.rs

/// Stable wire names. The first is the string `root.wrap.se` already carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendId {
    MacosSecureEnclave, // "macos-secure-enclave"
    LinuxTpm2,          // "linux-tpm2"        (planned, 2.1)
    WindowsPcp,         // "windows-pcp"       (planned, 2.1)
    TestSoftware,       // "test-software"     (feature `test-utils` only; never in a release build)
}

impl BackendId {
    pub fn as_str(self) -> &'static str;
    /// `None` for a name this build does not know — callers fail closed (R22).
    pub fn parse(s: &str) -> Option<BackendId>;
}

/// What the person is told. Ordered strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Hardware,    // "hardware":     non-exportable key inside a chip on this machine
    OsProtected, // "os-protected": an OS store bound to this user's login (keychain, DPAPI, Secret Service)
    File,        // "file":         a key or counter in a file in the state folder
}

/// Which kind of key; the access policy follows from it and is not a separate knob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    Presence,    // signs presence proofs; every use asks for the person (biometric or device password)
    Wrap,        // the Touch ID unlock wrap; every ECDH asks for the person
    MachineSeal, // seals the passphrase wrap to this machine; no prompt; usable only on this machine
}

/// Opaque, persistable, device-bound. Not secret, but useless off the machine that made it.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyHandle { pub backend: BackendId, pub blob: Vec<u8> }

/// A SEC1 uncompressed P-256 point.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; 65]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    pub backend: BackendId,
    pub tier: Tier,
    pub available: bool,
    pub production: bool,                 // false for a test helper or the test backend
    pub presence: PresenceKind,           // Biometric { kind: "touchid" | ... }, Password, None
    pub purposes: Vec<KeyPurpose>,        // which `enrol` purposes this machine can satisfy
}

pub struct Enrolled { pub handle: KeyHandle, pub public: PublicKey }

pub trait DeviceKey: Send + Sync {
    fn backend(&self) -> BackendId;
    /// Never prompts. Cheap enough to run at every broker start.
    fn probe(&self) -> Result<DeviceProbe, DeviceKeyError>;
    /// Create a key. Never prompts.
    fn enrol(&self, purpose: KeyPurpose) -> Result<Enrolled, DeviceKeyError>;
    /// ECDSA P-256 over a 32-byte digest, raw r ‖ s. Prompts for `Presence` keys.
    fn sign(&self, key: &KeyHandle, digest: &[u8; 32], reason: &str) -> Result<[u8; 64], DeviceKeyError>;
    /// Raw ECDH x-coordinate. Prompts for `Wrap` keys; never for `MachineSeal` keys.
    fn ecdh(&self, key: &KeyHandle, peer: &PublicKey, reason: &str)
        -> Result<secrecy::SecretBox<[u8; 32]>, DeviceKeyError>;
    /// A throwaway key does ECDH against `peer` and is dropped. Never prompts.
    fn ephemeral(&self, peer: &PublicKey)
        -> Result<(PublicKey, secrecy::SecretBox<[u8; 32]>), DeviceKeyError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceKeyError {
    Unavailable(String),     // no backend, no helper, no chip, helper not the production variant
    Unsupported(&'static str), // this backend cannot do this op or purpose
    Cancelled,               // the person dismissed the prompt, or it timed out (counted as a dismissal)
    LockedOut,               // the OS locked biometry after failures
    WrongDevice,             // the handle was made on another machine, or the key is gone
    Malformed(String),       // a handle, point or reply that does not parse
    Failed(String),          // anything else the backend reported
}
```

**R4.** `probe` and `enrol` never show a prompt; `ephemeral` never shows a prompt; `sign` with a `Presence` key and
`ecdh` with a `Wrap` key show one every time; `ecdh` with a `MachineSeal` key never does.

**R5.** The helper's codes map exactly: `cancelled` and `timed_out` → `Cancelled`; `locked_out` → `LockedOut`;
`unavailable` → `Unavailable`; `bad_request` → `Malformed`; `failed` → `Failed`; a helper that cannot be spawned →
`Unavailable`. This is the mapping `brokerd/src/state/presence.rs:598-615` performs today, moved into the backend.

**R6.** `Debug` on `KeyHandle`, `Enrolled` and every error prints no blob and no shared secret.

**R7.** A `MachineSeal`-purpose key is a new helper purpose (`enroll {purpose: "seal"}`): a Secure Enclave
key-agreement key with access control `privateKeyUsage` only. It is the only protocol addition; the reply shape is the
same as `wrap`. The helper is started by the broker under the same rules as for its other purposes: from its own
directory only, with the team-identifier check of `34_UPDATE_AND_SELF_INTEGRITY.md §2.1` before each spawn (the
inventory of helpers is `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §4.7`).

**R8.** The test backend (`TestSoftware`) exists only with the `test-utils` feature. It reports `production: false`,
`tier: File`, `presence: None`. The broker MUST refuse to enrol a presence key or a Touch ID wrap made by a backend
whose probe says `production: false` in a release build (the same rule as the test helper today,
`secure_enclave.rs:111-118`).

*Recommended:* no production software `DeviceKey`. A P-256 key in a file proves nothing about presence, and its
`ephemeral` and `ecdh` would put secret P-256 scalars in Rust, which `core/src/presence.rs:140-143` avoids on purpose.
Machines without a chip get the file-tier `MachineSeal` (built) and the file counter (built), honestly reported as
`file`. *Rejected:* a production software `DeviceKey` so that every machine "has" one: it would make the presence
gate a formality and is exactly the mock tier ADR-046 forbids.

### 3.3 `MachineSeal`

```rust
// crates/keystore/src/machine_seal.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealBackend {
    File,               // "file"                 ADR-165, built
    MacosSecureEnclave, // "macos-secure-enclave" F03, planned
    LinuxTpm2,          // "linux-tpm2"           planned, 2.1
    WindowsDpapi,       // "windows-dpapi"        planned, 2.1
}

pub trait MachineSeal: Send + Sync {
    fn backend(&self) -> SealBackend;
    fn tier(&self) -> Tier;
    /// First 8 bytes of a domain-separated SHA-256 of the key's public or secret material. Not secret.
    fn key_id(&self) -> [u8; 8];
    fn seal(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError>;
    fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, SealError>;
}

#[non_exhaustive]
pub enum SealError { KeyMissing, KeyUnreadable(String), WrongKey, Damaged, Unavailable(String), Io(String) }
```

**R9.** `SealBackend::File` is `keystore/src/machine_lock.rs` unchanged: the same 32-byte key at
`<state>/machine/lock.key`, the same `CMMLOCK1` bytes. `SealError` maps one-to-one onto today's `MachineLockError`
reasons, so the wire error `machine_lock_refused` and its `reason` words do not change.

**R10.** `SealBackend::MacosSecureEnclave` seals with ECIES to a `MachineSeal` device key: `ephemeral` → HKDF-SHA256
→ ChaCha20-Poly1305, the construction of `core/src/presence.rs:144-175` with its own magic and HKDF label
(`CMSL`, `credmgr/v2/machine-seal/v1`) so a Touch ID wrap and a machine seal can never be confused. Opening calls
`ecdh` without a prompt. The key's handle lives in the state folder (`<state>/machine/seal.key.json`), never in the
vault folder.

### 3.4 `CounterAnchor`

```rust
// crates/keystore/src/anchor.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnchorBackend {
    MacosKeychain, // "macos-keychain"  candidate only (§4); needs a measurement and a signed build
    LinuxTpmNv,    // "linux-tpm-nv"    planned, 2.1
    WindowsTpmNv,  // "windows-tpm-nv"  planned, 2.1
    TestFile,      // "test-file"       feature `test-utils` only
}

#[derive(Clone, PartialEq, Eq)]
pub struct AnchorHandle { pub backend: AnchorBackend, pub id: Vec<u8> }

/// Which rollbacks the anchor survives, stated so the UI can say it in words.
pub struct Resists { pub folder_copy: bool, pub state_folder_restore: bool, pub disk_snapshot: bool }

pub trait CounterAnchor: Send + Sync {
    fn backend(&self) -> AnchorBackend;
    fn tier(&self) -> Tier;
    fn resists(&self) -> Resists;
    /// A new counter for one vault; returns its handle and starting value (not necessarily 0).
    fn create(&self, vault_id: &str) -> Result<(AnchorHandle, u64), AnchorError>;
    /// The anchor this machine holds for `vault_id`, if any — learned from the backend, never from the registry
    /// being checked (R14a).
    fn find(&self, vault_id: &str) -> Result<Option<AnchorHandle>, AnchorError>;
    fn read(&self, h: &AnchorHandle) -> Result<u64, AnchorError>;
    /// Raise by exactly one, only if the current value is `expected`. Returns the new value.
    /// There is no "set": a TPM NV counter cannot be set, and neither can this.
    fn increment(&self, h: &AnchorHandle, expected: u64) -> Result<u64, AnchorError>;
    fn destroy(&self, h: &AnchorHandle) -> Result<(), AnchorError>;
}

#[non_exhaustive]
pub enum AnchorError { NotFound, Mismatch { current: u64 }, Unavailable(String), Tampered, Failed(String) }
```

**R11.** An anchor never decreases. `increment` MUST fail with `Mismatch` and change nothing when the current value
is not `expected`. The broker calls it only while it holds the vault's exclusive lock (the `VaultLock` rotation uses,
`brokerd/src/state/rotate/vault_lock.rs`), so read-then-increment cannot race another writer on a backend with no
compare-and-increment of its own.

**R12. The anchor is an epoch, not a second generation counter.** `vaultGeneration` keeps doing what it does today,
on every write (§2.4). The anchor holds an **epoch** that moves on fewer, chosen writes, so a hardware counter is not
worn by every entry edit (TPM NV writes can be rate-limited). The signed registry records `keystore.anchor.epoch`
(§3.6). The epoch advances on:

- every commit that changes a security decision: a gate enrolled or removed (vault or node), a grant created,
  revoked or expired, a node policy changed, a node sealed, restored or destroyed, a presence key or Touch ID wrap
  enrolled or removed, a machine-lock bind or unbind, a root rotation, a passphrase change, a recovery unlock, a
  vault-format upgrade, an agent token issued, rotated or revoked (`30_TOKENS_AND_AGENT_SCOPE.md` A-2), a switchboard
  setting moved in its stronger direction (ADR-155; for example `vault.folderScope` to `recognise`,
  `vault.loginBinding` to `strict`);
- the first registry write after each unlock.

**R13. Advancing (write order).** Holding the vault lock, with `E = registry.keystore.anchor.epoch`:

1. `H = anchor.read()`; if `H != E` stop (the load check below should already have refused).
2. Write the registry with `epoch = E + 1` (and `vaultGeneration + 1`), durably.
3. `anchor.increment(h, E)` → `E + 1`.
4. Advance the file counter as today.

A crash after 2 and before 3 leaves `epoch = H + 1`; the load rule rolls it forward.

**R13a. Step 3 fails without a crash** (review 2026-11-27; a busy or absent backend). The commit of step 2 stands
and the operation answers success. The broker retries the increment once at once; if that fails it marks the vault
`anchorBehind` in memory, refuses every further epoch-advancing write with `rollback_refused` reason
`anchor_unavailable` (ordinary writes, which do not touch the epoch, continue), retries on the 30-second tick, and
clears the mark when an increment succeeds. Without this rule a second epoch-advancing write would find `H != E` at
step 1 and stop — correct — but nothing stated what the first operation and the owner see. Never write `E + 2` while
the anchor holds `E`: that state is `anchor_ahead` (R14) and would need the recovery code.

**R14. Loading.** After the registry verifies under RK, with `H = anchor.read()` and `E` from the registry:

| Case | Meaning | Action |
|---|---|---|
| `E == H` | current | open |
| `E == H + 1` | a crash between R13 steps 2 and 3 | `increment(h, H)`, audit `keystore.anchor_rolled_forward`, open |
| `E < H` | a rolled-back registry (a restored snapshot or an older copy) | refuse: `rollback_refused`, reason `rolled_back` |
| `E > H + 1` | the anchor was reset or replaced (TPM cleared, another machine) | refuse: `rollback_refused`, reason `anchor_ahead` |
| `NotFound` | a vault moved to another machine, or the anchor deleted | refuse: `rollback_refused`, reason `anchor_missing`, unless R15 applies |
| `Unavailable` | the backend is not here now | refuse: `rollback_refused`, reason `anchor_unavailable` |

**R14a. Whether a vault is anchored is not read from the registry being checked** (review 2026-11-27). An attacker who
restores a registry from before the anchor existed (an older copy, a format-2 registry, the pre-upgrade copy of
`31_FORMAT_VERSIONING_AND_UPGRADE.md §6.3`) would otherwise carry `anchor: null` past R14. So, after the registry
verifies, the broker asks `CounterAnchor::find(vault_id)` on every backend this build has, with `vault_id` taken from
the **registry's** signed `vaultId` member (new in format 3, written by `credmgr init` and the upgrade; it must equal
`<vault>/vault.id`, else integrity refusal). A registry whose record says `anchor: null`, or that has no `vaultId`
(format ≤ 2), meeting **any** anchor this machine holds for the vault id named by `vault.id` is `rollback_refused`
reason `rolled_back`. A format-≤2 registry has no signed id, so an attacker who also edits `vault.id` escapes `find`;
that residual is closed only where `find` can enumerate (a TPM can list its NV indices): the Linux design (M04) must
say whether "any CredMgr anchor exists on this machine and none matches" refuses too. **Open risk, owner: the X11
design; test that detects it: `anchor.rs::a_pre_anchor_registry_with_an_edited_vault_id_is_refused` (2.1).** On macOS
2.0.0 no anchor backend exists, so the case does not arise.

**R15. No silent re-anchoring, no silent acceptance of an older copy** (rewritten in review, 2026-11-27). The first
draft re-anchored on a verifying restore marker or on `CREDMGR_ACCEPT_MISSING_ROLLBACK_COUNTER=1`. Both can be
produced by same-account code without any secret: the variable by restarting `credmgrd`, and a marker from any
restore ticket left in the clear (the first draft of `31_FORMAT_VERSIONING_AND_UPGRADE.md` put one in every
pre-upgrade copy). So on a format-3 build:

1. Every case where freshness cannot be affirmed answers `rollback_refused` **after** the passphrase and the second
   factor have verified (so a stranger learns nothing), with `reason` and `confirmable`:
   `counter_missing` (the file counter is absent — a moved vault, a restored backup), `anchor_missing`,
   `anchor_ahead`, `anchor_unavailable` (not confirmable: retry later) and `rolled_back` (not confirmable at an
   ordinary unlock).
2. A confirmable refusal is accepted only by the same unlock repeated with `params.acceptRollback: true`, which a
   client sends only after showing the owner the consequence in words — *"This vault is an older copy than the one
   this Mac last opened, or it was moved here. Opening it accepts that: changes made since — including revoked
   grants and agent tokens — may come back. If you did not restore or move this vault, cancel."* — and, where a
   presence key is enrolled, with a fresh presence proof for that request.
3. `rolled_back` is accepted only by a recovery-code unlock carrying the same confirmation (the code proves the owner,
   as ADR-165 rule 4 lets it move the machine lock).
4. A verifying restore marker and the environment variable no longer accept anything on their own. A marker only
   changes the sentence the client shows (it names the backup's date); the variable is ignored by format-3 builds,
   and a broker started with it says so on stderr.
5. Acceptance creates a new anchor (where a backend exists), writes the file counter, and is audited
   (`keystore.rollback_accepted`, with the reason and `keystore.anchor_created` when an anchor was made).

This changes the ADR-148 amendment's one-shot silent acceptance of a restore marker into a confirmed one, and retires
the variable for format-3 vaults: the operator decides it (§9 Q-6).

**R16. Counters are per vault.** The file counter moves to `<state>/vaults/<vault id>/vaultGeneration.counter` (the
path comes from `credmgr_paths::StatePaths`, `28_IPC_AND_PEER_IDENTITY.md §4.4` P-0) and every anchor is created with
the vault id, so two vaults can share a state folder. `vault.id`
(`<vault>/vault.id`, today written only by a machine-lock bind) is written by `credmgr init` and by the format upgrade
(`31_FORMAT_VERSIONING_AND_UPGRADE.md`) for every vault.

**R17.** `PlatformKeystore::read_counter` and `write_counter` are deleted, with `SecureEnclaveKeystore` and the
`*.swcounter` / `*.secounter` files. Nothing reads them, no release ever wrote them (no caller, §2.1), so no vault
holds one and no upgrade step is needed. `store::generation::GenerationCounter` stays as the file counter's
interface.

### 3.5 Backend discovery: the start-up probe

**R18.** `credmgrd` probes once at start, before it listens, and never prompts:

1. For each `DeviceKey` backend compiled for this OS, in order of tier: `probe()`, then a prompt-free self-test:
   `ephemeral` against a fixed test point twice (two different public points, two different shared secrets). For
   `SealBackend::MacosSecureEnclave`, if a seal key exists: `seal` and `open` 32 random bytes.
2. A backend that constructs but fails its self-test is reported `failed`, not degraded, and is not used
   (`16_CROSS_PLATFORM.md §4.5` step 2).
3. For each `CounterAnchor` backend: availability only (creating a counter is an owner action, R15/R19).
4. The result, a `ProbeReport { device, seal, anchor }`, is kept in memory and in the diagnostic log (backend names
   and outcomes only, ADR-159). It is not written to the vault: the registry records what the vault was **bound to**
   (§3.6), the probe says what this machine **can do now**.

**R19.** Nothing changes tier on its own. Binding a stronger machine seal, enrolling a Touch ID wrap and creating an
anchor are owner actions (`keystore.bind`, `device.enrol`, and the bind for an anchor, below); the probe only reports.

*Recommended:* the anchor is created by `keystore.bind` when an anchor backend is available, and removed by
`keystore.unbind`, so "tie this vault to this machine" is one decision with one dialog. *Rejected:* a separate
`keystore.anchor` op (one more weakening path to guard, I-13) and creating an anchor silently at unlock (a vault
would then refuse to open on the next machine with no decision the owner remembers making).

### 3.6 The record in the signed registry, and downgrade detection

**R20.** `registry.json` (format 3, `31_FORMAT_VERSIONING_AND_UPGRADE.md`) carries:

```json
"keystore": {
  "v": 1,
  "machineLock": { "backend": "file", "tier": "file", "keyId": "0123456789abcdef" },
  "deviceWrap":  { "backend": "macos-secure-enclave", "tier": "hardware" },
  "anchor":      { "backend": "linux-tpm-nv", "tier": "hardware", "id": "<hex>", "epoch": 12 }
}
```

Each member is `null` when not set up. The registry is HMAC'd (`registry.sig`), so the record is as trustworthy as the
registry, and the generation counter and anchor cover it. Format 3 also adds a top-level `"vaultId": "<32 hex>"`
(R14a), equal to `<vault>/vault.id`. The `keystore` record is version 1 (`"v": 1`) in the per-artefact table of
`31_FORMAT_VERSIONING_AND_UPGRADE.md §4` F3; it shares the registry with `30_TOKENS_AND_AGENT_SCOPE.md`'s
`agentTokens` and `agentTokenTombstones` without overlap.

**R21.** After every successful unlock the broker compares what it found with the record:

| Found | Record | Action |
|---|---|---|
| pass wrap's `lock` weaker than `machineLock` (absent, or a lower tier) | `machineLock` set | if this machine holds the recorded seal key: re-seal in place under the vault lock, audit `keystore.resealed`; otherwise warning `keystore_downgraded` in `vault.status` and `keystore.status`, nothing refused |
| no `root.wrap.se`, or one whose backend differs | `deviceWrap` set | warning `keystore_downgraded`; Touch ID unlock is off until `device.enrol` |
| anchor | — | R14 decides (refusal, not warning) |
| a stronger form than recorded | — | refused as an integrity error: only a committed owner action writes a stronger form, and that action writes the record in the same commit |

The re-seal case exists because a CredMgr backup carries the pass wrap unsealed inside its own encryption (ADR-165
addendum): restoring one on the bound machine must come back bound, not quietly unbound. A warning, not a refusal,
for the machine lock and the device wrap: a weaker wrap that still opens the vault can only be an older wrap of the
same root key, which the holder of the passphrase could make anyway; refusing would lock out an owner who restored a
backup on a new machine.

**When the attacker is the one who weakened it** (review 2026-11-27). A same-account attacker who holds an old,
unsealed pass wrap of the current root key (from a copy made before the bind) and deletes this Mac's seal key can make
the bound vault open with the passphrase alone, unbound, so that later copies of the folder open anywhere. The
attacker gains nothing they did not already hold (the old wrap opens those copies with the passphrase regardless),
but the owner must not miss it. So the warning is **sticky**: `keystore_downgraded` is audited
(`keystore.downgraded`, naming which member) at the first unlock that finds it; the record in the registry is **not**
changed by the warning, so every later unlock finds it again; the app shows it on the Lock screen after unlock and in
the Security panel, and the CLI prints it on stderr after `credmgr unlock`, until the owner either binds again
(`keystore.bind`, which rewrites the record) or accepts the weaker state (`keystore.unbind`, an owner op under its
existing gates, which sets the member to `null`).

### 3.7 The wrap-file format, version 2

**R22.** Every root wrap file is JSON, version 2, with this header. Unknown members are refused, not ignored.

`keys/root.wrap.pass`, unbound (the body is today's 76-byte file, unchanged):

```json
{
  "v": 2,
  "kind": "pass",
  "keystore": "software",
  "scheme": "argon2id-m262144-t3-p4/chacha20poly1305",
  "lock": null,
  "body": "<152 hex digits>",
  "createdAt": 1764201600,
  "tag": "<64 hex digits>"
}
```

`keys/root.wrap.pass`, machine-locked (file tier; the body is today's 120-byte `CMMLOCK1` file, unchanged):

```json
  "lock": { "backend": "file", "keyId": "0123456789abcdef", "scheme": "cmmlock1" },
  "body": "<240 hex digits>",
```

and with F03 (`"backend": "macos-secure-enclave"`, `"scheme": "cmsl1"`, body per R10).

`keys/root.wrap.recovery` (the body is today's 60-byte file, unchanged; it is never locked, ADR-165 rule 4):

```json
{
  "v": 2,
  "kind": "recovery",
  "keystore": "none",
  "scheme": "hkdf-sha512/chacha20poly1305",
  "lock": null,
  "body": "<120 hex digits>",
  "createdAt": 1764201600,
  "tag": "<64 hex digits>"
}
```

`keys/root.wrap.se` (today's v1 with `sealed` renamed `body`; the body is the 130-byte `CMSE` blob, unchanged):

```json
{
  "v": 2,
  "kind": "device",
  "keystore": "macos-secure-enclave",
  "scheme": "p256-ecies-hkdf-sha256/chacha20poly1305",
  "lock": null,
  "wrapBlob": "<hex>",
  "wrapPublic": "<130 hex digits>",
  "body": "<260 hex digits>",
  "createdAt": 1764201600,
  "tag": "<64 hex digits>"
}
```

**R23. Authentication.** `tag` = `HMAC-SHA256(HKDF(RK, "wrap-header/v2"), canonical_json(H))`, where `H` is the file's
object with `tag` removed and `body` replaced by `"bodySha256": <hex SHA-256 of the body bytes>`; canonical JSON is
`credmgr_core::presence::canonical_json`, the form ADR-148 P1-1 already uses. The tag therefore covers `v`, `kind`,
`keystore`, `scheme`, `lock` (all of it), `createdAt`, `wrapBlob`, `wrapPublic` and the body. It is ADR-148's
construction extended to every wrap; the body's own AEAD stays exactly as it is.

*Recommended:* an HMAC under the root key over the header, not the header in the AEAD's associated data. *Why:* RK is
in hand at every unlock, so the upgrade can tag existing wraps without the passphrase or the recovery code; binding
the header into the AEAD would need the recovery code to re-encrypt `root.wrap.recovery`, which the owner does not
type at an ordinary unlock, so the upgrade could never finish. *Cost:* the tag can be checked only after the body has
opened (opening yields RK). R24 closes the gap that leaves.

**R24. Order of checks when opening a wrap** (each refusal changes nothing and is never counted in the guessing
back-off, ADR-165 rule 3):

1. Parse. `v > 2` → `vault_format_unsupported` (component `keys/root.wrap.<kind>`, `found`, `supported`).
2. `kind` matches the file name, else integrity refusal.
3. `keystore`, `scheme` and `lock.backend` are names this build knows (`BackendId::parse`, `SealBackend` names), else
   `vault_format_unsupported` naming the field and value.
4. The body's form agrees with the header: `lock: null` ⇔ the body is not `CMMLOCK1`/`CMSL`; the body length is the
   scheme's length. A disagreement is `machine_lock_refused` reason `sealed_wrap_damaged` for the pass wrap and an
   integrity refusal otherwise. This step is what stops a header edit from steering the open into a wrong-passphrase
   count.
5. Open the lock (`MachineSeal::open`), then the body.
6. Verify `tag` under the RK just obtained. A missing or bad tag on a v2 file is an integrity refusal: the vault is
   not opened and RK is dropped.

**What a writer of the wrap file without the root key can cause** (review 2026-11-27). Denial only, and one misleading
outcome that exists today and stays: (a) any header edit is refused at steps 1-4 or 6 without counting a guess;
(b) a **body** replaced by random bytes of the right length, with a consistent header, fails the AEAD at step 5 —
indistinguishable from a wrong passphrase — so the owner's correct passphrase is reported as `wrong_passphrase` and
counted in the in-memory back-off. Nothing opens and nothing is learned; the recovery-code wrap is a separate file and
still works unless it was damaged too. Recorded as a residual in §5.2 rather than "fixed": telling a damaged body
from a wrong passphrase needs a value only RK can check. A tier downgrade is R21's case; a stronger form is refused
(R21, last row).

**R25. Version 1 files.** A version-1 file (raw binary pass or recovery wrap, `root.wrap.se` with `v: 1`) is read in a
format-2 vault, which the upgrade then converts. In a format-3 vault: a v1 pass or recovery wrap that opens is
rewritten as v2 in the same unlock (audit `keystore.wrap_rewritten`) and R21 then compares it with the record; an
untagged v1 `root.wrap.se` (written before ADR-148) is left as v1, still unlocks, and a rotation still refuses it until
Touch ID unlock is turned off and on again (ADR-148 P1-1: re-tagging it would bless a planted point).

**R26.** Every writer of a wrap (init, rotation, passphrase change, recovery, bind, unbind, `device.enrol`) writes v2.
No code path writes v1 after the upgrade lands.

### 3.8 What `keystore.status` reports

**R27.** Additive fields; every existing field keeps its name and meaning, so the app and `credmgr keystore status`
keep working before they read the new ones:

```json
{
  "bound": true, "tier": "file", "secureEnclave": false,
  "machineLock": { "backend": "file", "tier": "file", "keyId": "0123456789abcdef", "opensHere": true },
  "deviceWrap":  { "backend": "macos-secure-enclave", "tier": "hardware", "available": true },
  "rollback":    { "anchor": null, "counter": "file",
                   "resists": { "folderCopy": true, "stateFolderRestore": false, "diskSnapshot": false } },
  "probe":       { "device": "ok", "seal": "ok", "anchor": "unavailable" },
  "downgraded":  []
}
```

`tier` and `secureEnclave` become derived: `secureEnclave` is `true` exactly when `machineLock.backend` is
`macos-secure-enclave`. The words the app shows come from one table in `crates/core` (pure), so the CLI, the app and
the LLM knowledge base say the same thing: "hardware" → "a key in this Mac's Secure Enclave", "file" → "a key file
in CredMgr's state folder on this Mac", and for the rollback row "an older copy of the vault folder is refused; a
restored backup of the whole disk is not" while no anchor exists.

---

## 4. Per-OS mapping

`built` = in the code and tested; `partial` = some of it built; `planned` = not built. Nothing for Linux or Windows
is part of `2.0.0` (ADR-147 item 3, ADR-176, ADR-177 item 7).

| Piece | macOS (Apple Silicon) — `2.0.0` | Linux — `2.1` | Windows — `2.1` |
|---|---|---|---|
| Presence signing (`DeviceKey::sign`, `Presence`) | **`built`** through direct helper calls (ADR-098); through the trait **`planned`** (step 1) | **`planned`**: TPM2 key; no biometric standard, so presence only with an optional FIDO2 token | **`planned`**: Windows Hello key (signs only) |
| Touch ID unlock wrap (`ecdh` + `ephemeral`, `Wrap`) | **`built`** direct (ADR-098); through the trait **`planned`** | **`planned`**: `TPM2_ECDH_ZGen` on a TPM key, or a TPM sealed object (then `scheme` names it) | **`planned`**: NCrypt Platform Crypto Provider; Hello keys cannot do ECDH, so the wrap key is a PCP key |
| Machine seal | file tier **`built`** (ADR-165); Secure Enclave tier **`planned`** (F03) | **`planned`**: TPM2 sealed object (`hardware`) or Secret Service (`os-protected`) | **`planned`**: DPAPI, user-bound (`os-protected`), or PCP (`hardware`) |
| Rollback anchor | **`planned`**, and no hardware option known: see below | **`planned`**: TPM NV counter index (`hardware`) | **`planned`**: TPM NV counter through TBS (`hardware`), to be confirmed in design M03 |
| File rollback counter | **`built`** (`store/src/generation.rs`) | the same code | the same code |
| Start-up probe, registry record, downgrade check | **`planned`** | **`planned`** | **`planned`** |
| Wrap files v2 | **`planned`** (step 6) | the same format | the same format |
| `keystore.status` tiers | **`partial`**: machine lock only (ADR-165) | **`planned`** | **`planned`** |

**macOS rollback anchor.** To our knowledge no public macOS API gives a third-party program a monotonic counter in the
Secure Enclave. The candidate is a data-protection keychain item marked this-device-only, read and raised under the
vault lock. Whether that is `os-protected` or merely `file` depends on two things nobody has measured here: whether
a Time Machine restore onto the same Mac brings the item back (if it does, it resists nothing a disk snapshot
defeats), and whether the data-protection keychain works for an ad-hoc-signed program or needs a keychain-access-group
entitlement and so a Developer ID build (R01). Until both are measured, S02 cannot be called hardware on macOS, and
K-8 on macOS is unchanged (§5.2). This is open question 1.

**What the traits must not preclude (Linux, Windows).** Blocking calls (Windows Hello's API is asynchronous; the
backend blocks on it). A backend with no ECDH (Hello keys): `probe().purposes` omits `Wrap`. A backend with no
presence at all (Linux without FIDO2): `presence: None`, and the broker keeps refusing presence-gated ops as it does
today. Handles that are persistent names rather than blobs (an NCrypt key name, a TPM persistent handle):
`KeyHandle.blob` is opaque bytes, so either fits. Counters that can only be incremented by one (TPM NV): R11 has no
"set". Creating an anchor that needs owner authorisation the user cannot give: `create` fails `Unavailable` and the
tier is reported as it is. A seal whose scheme is not ECIES (a TPM sealed object, DPAPI): the wrap header names
`scheme`, and R24 step 3 refuses one this build does not know.

---

## 5. Security analysis

### 5.1 What each tier protects

| Threat (`05_THREAT_MODEL.md §2`) | Passphrase only | + machine lock, file tier (ADR-165) | + machine lock, Secure Enclave tier (F03) | + Touch ID wrap (ADR-098) | + hardware anchor (Linux 2.1) |
|---|---|---|---|---|---|
| **Copied vault folder** (synced folder, USB disk, a copy of the folder) | offline guessing of the passphrase at Argon2id cost; the recovery code opens it | the passphrase alone opens nothing elsewhere; the recovery code still does (by design) | the same, and copying the state folder too does not help: the key never leaves the chip | adds nothing: an extra door, not a seal | adds nothing against reading |
| **Whole-disk image or Time Machine copy, opened on another machine** | as above | **not protected**: the key file is on the same disk (unless it was born excluded from Time Machine, ADR-174 O-2) | protected: the image holds only a handle the other machine's chip cannot use | adds nothing | adds nothing against reading |
| **Disk snapshot rolled back on the same machine** (K-8) | the counter is restored with the vault: rollback succeeds with the passphrase | the same | the same | the same | refused across epochs (R14); see §5.2 |
| **Same-user malware** (A6) while the vault is locked | reads the vault folder; must still guess the passphrase | can read the key file and the folder: no gain over "passphrase only" | can ask the chip to unseal (no prompt, by design of a `MachineSeal` key): no gain over "passphrase only" | a `Wrap` key prompts every time; a disguised prompt the person approves would yield RK | no effect |
| **Same-user malware** while unlocked | reads the broker's memory if it can (K-5) | the same | the same | the same | the same |
| **Offline guessing of the passphrase** | Argon2id (256 MiB, t=3, p=4) per guess | needs the machine's key first | needs this machine's chip, online, per guess | not applicable | not applicable |

Two statements the product must make in words, never by an icon: a Secure Enclave machine seal protects copies taken
**off** the Mac, not the Mac; and on macOS in `2.0.0` nothing stops a restored backup of the whole disk from rolling
the vault back for someone who also has the passphrase.

### 5.2 K-5 and K-8, restated with the residual after this change

**K-5 (the passphrase is the key).** Unchanged by the traits and the wrap format: they move code and add a header,
not a door. With F03 built, the residual narrows to: anyone holding the passphrase (or the recovery code) **and**
either this Mac or a copy of the vault folder made before the bind opens the vault; a whole-disk image of a bound Mac
no longer opens with the passphrase alone off the Mac. The recovery code stays a complete key on any machine.

**K-8 (rollback).** On macOS in `2.0.0`, unchanged: an attacker with the passphrase and same-user write access to the
vault and state folders, or a restored disk snapshot, can roll the vault back to an older state, including one before
a gate was enrolled or a grant revoked. On a platform with a hardware anchor (Linux TPM NV, `2.1`), the residual
becomes: a rollback is possible only to a state with the **current epoch**, that is, a state written since the last
security-relevant commit and within the current unlock. It can lose ordinary writes made in that window (an entry
added, a value changed); it cannot reinstate a revoked grant, remove a gate, loosen a policy or undo a seal, because
each of those advanced the epoch (R12). The file counter still refuses an older vault folder against an unrestored
state folder, as today. On every platform, R15 removes the silent paths by which same-account code could make an
older copy accepted (a restore marker built from a ticket in the clear, the environment variable): acceptance now
needs the owner's confirmation at an unlock they make themselves.

**Residual added in review:** a writer of the vault folder can make a correct passphrase fail as
`wrong_passphrase` by replacing the pass wrap's body (§3.7, after R24) — denial and a misleading message, as today.

### 5.3 Text ready for `05_THREAT_MODEL.md §9.1`

> ### 9.1 Device keys, machine seals and rollback anchors — `partial` (macOS), `planned` (Linux, Windows)
>
> Built on macOS: a Secure Enclave presence key and an optional Secure Enclave wrap of the root key (Touch ID unlock,
> ADR-098), and the machine lock's file tier (ADR-165). Planned: the Secure Enclave machine seal (F03), any hardware
> rollback anchor (S02; none is known to be available to a third-party program on macOS), and every Linux and Windows
> backend (`2.1`). The threat statement when a hardware tier is present: an attacker holding a copy of the vault
> folder, the state folder or the whole disk, but not the machine, gains nothing from the machine-bound wrap; with a
> hardware anchor, a restored older copy is refused unless it carries the current epoch. What no tier changes: the
> recovery code opens the vault on any machine; software running as the user can use the machine's chip without a
> prompt for a machine seal; the broker's memory while unlocked is out of reach of none of these. Every tier is
> reported by name in `keystore.status` and in the Security panel, and a weaker form than the one recorded in the
> signed registry is reported as a downgrade, never accepted silently (`29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`).

---

## 6. Compatibility and migration

- **Wire protocol.** `keystore.status` gains fields (additive). **Two new error codes for the whole foundation, and
  only these two** (28 adds none, 30 and 32 add none): `vault_format_unsupported`, defined and added by
  `31_FORMAT_VERSIONING_AND_UPGRADE.md §4` F5; and `rollback_refused`, defined and added here, with `reason`
  `rolled_back`, `counter_missing`, `anchor_ahead`, `anchor_missing`, `anchor_unavailable` and `confirmable` (R15).
  Both are needed: a client must be able to tell the owner "this vault is newer than this app" and "this vault is an
  older copy" — today both surface as `internal` with "the vault on disk failed its integrity check"
  (`brokerd/src/ops.rs:2945-2948`, from `StoreError::RegistryFormatTooNew` and `GenerationRolledBack`), which tells
  the owner their vault is damaged when it is not, and gives a client nothing to act on. A missing file counter, today
  an integrity error with a hint to set an environment variable, becomes `rollback_refused` reason
  `counter_missing`. **The wire error count rises from 28 to 30**; the endpoint index, `bridge.ts`, the app's error
  table and the LLM knowledge base change with it. The product-set documents (33–35) add none.
- **No new broker op.** Anchors are created by `keystore.bind` (R19); re-anchoring is a side effect of a confirmed
  acceptance at unlock (R15), which is a new parameter (`acceptRollback`) of `vault.unlock`, `vault.gate_verify` and
  `vault.recover`, not an op.
- **Windows and Linux.** Every backend that does not exist on a target follows `32_PLATFORM_SEAMS_AND_CI_MATRIX.md
  §3.1`: on Windows a named refusal (`DeviceKeyError::Unavailable`, `SealError::Unavailable`,
  `AnchorError::Unavailable`), never a stub that reports success.
- **Vault format.** The wrap files (R22), the registry's `keystore` record (R20), per-vault counters (R16) and
  `vault.id` for every vault move the vault from format 2 to format 3. The upgrade, its backup, its crash rules and
  its tests are `31_FORMAT_VERSIONING_AND_UPGRADE.md` §6 and §10.
- **Older binaries meeting an upgraded vault.** Any build up to `2.0.0-rc.3` reads a v2 JSON `root.wrap.pass` as a
  plain Argon2id wrap (`machine_lock.rs:122-125`), fails the AEAD, and reports **`wrong_passphrase`**. This cannot be
  fixed in builds already made; it is said in the release notes and in the upgrade's own message, and it is one more
  reason the change lands before `2.0.0`, while those builds are few (ADR-176).
- **`scripts/emergency-decrypt.mjs`** reads `root.wrap.recovery` raw today. It MUST accept both the 60-byte v1 file
  and the v2 JSON in the same change (it ignores `tag`: it has no RK until the body opens, and it is an offline last
  resort). `crates/cli/tests/emergency_decrypt.rs` covers both.
- **Desktop shell.** Unchanged code; its presence client keeps working because the helper protocol gains only the
  `seal` purpose, which the shell never asks for.

---

## 7. Test plan

Gates: **local-fast** = the pre-push hook; **PR** = the GitHub pull-request gate; **release** = the release runbook
(`21_RELEASE_AND_INTEGRITY.md §8`), run on an Apple Silicon Mac.

### 7.1 The conformance suite (register X13)

One generic suite in `crates/keystore/tests/conformance/`, instantiated per backend. The software fakes run it in
local-fast and PR; the Secure Enclave runs it at release through the unattended test helper
(`target/native/credmgr-presence-test`) and once by hand with the production helper; `swtpm` runs the Linux one in
`2.1` (X16).

`DeviceKey`:

| Test | Asserts |
|---|---|
| `dk_probe_never_prompts` | probe answers with no prompt (the test helper fails if asked to prompt) and names its backend |
| `dk_probe_is_honest` | `production` false for the test helper and the test backend; `tier` matches the backend |
| `dk_enrol_returns_a_valid_point` | 65 bytes, uncompressed, on the curve; two enrolments give two keys |
| `dk_sign_verifies_with_core` | `core::presence::verify` accepts it; a different digest does not |
| `dk_ecdh_matches_ephemeral` | ECIES round trip: `ephemeral(public)` then `ecdh(handle, eph)` give the same secret |
| `dk_ephemeral_is_fresh` | two calls, two public points, two secrets |
| `dk_foreign_handle_is_refused` | a handle from another instance → `WrongDevice` or `Malformed`, never a panic |
| `dk_corrupt_handle_is_refused` | flipped and truncated blobs → an error |
| `dk_cancel_maps_to_cancelled` | a cancelled prompt and a timeout both → `Cancelled` |
| `dk_unsupported_purpose_is_refused` | a purpose not in `probe().purposes` → `Unsupported` |
| `dk_debug_leaks_nothing` | `Debug` output of handles and errors contains no blob byte and no secret |
| `devkey_protocol_vectors` | the CLI client and the desktop shell parse the same recorded helper replies identically (shared JSON vector file) |

`MachineSeal`: `ms_round_trip`, `ms_wrong_aad_fails`, `ms_other_key_fails`, `ms_key_id_is_stable`,
`ms_tamper_and_truncation_fail`, `ms_file_tier_bytes_unchanged` (the file tier produces bytes the ADR-165 code opens,
and the reverse).

`CounterAnchor`: `ca_create_then_read`, `ca_increment_by_one`, `ca_stale_expected_is_mismatch_and_changes_nothing`,
`ca_never_decreases` (property test over random operation sequences), `ca_persists_across_instances`,
`ca_two_vaults_are_independent`, `ca_destroy_then_not_found`, `ca_file_tamper_detected`,
`ca_interrupted_increment_is_old_or_new` (fault injection, test backend).

### 7.2 Broker tests

| Test (file) | Gate |
|---|---|
| `tests/presence.rs` (existing 11) unchanged and green after step 1 | PR (skips without the test helper), release |
| `tests/machine_lock.rs` (existing 14) unchanged and green after step 3 | PR |
| `tests/anchor.rs::epoch_advances_on_each_listed_event_and_on_the_first_write_after_unlock` | PR |
| `tests/anchor.rs::crash_between_registry_and_anchor_rolls_forward` | PR |
| `tests/anchor.rs::an_older_registry_is_refused_rolled_back` | PR |
| `tests/anchor.rs::anchor_ahead_and_anchor_missing_are_refused_and_recovery_reanchors` | PR |
| `tests/anchor.rs::two_vaults_share_a_state_folder` (per-vault counters, R16) | PR |
| `tests/anchor.rs::a_failed_increment_after_commit_blocks_epoch_writes_until_it_succeeds` (R13a) | PR |
| `tests/anchor.rs::a_registry_without_an_anchor_record_meeting_an_anchor_is_refused` (R14a, test backend) | PR |
| `tests/rollback.rs::a_restore_marker_alone_accepts_nothing_and_confirmation_does` (R15) | PR |
| `tests/rollback.rs::the_env_override_is_ignored_by_a_format_3_vault` (R15 item 4) | PR |
| `tests/rollback.rs::rolled_back_is_accepted_only_by_the_recovery_code_with_confirmation` (R15 item 3) | PR |
| `tests/downgrade.rs::a_downgrade_warning_stays_until_bind_or_unbind` (R21, sticky) | PR |
| `tests/wrap_v2.rs::header_edit_is_refused_before_the_passphrase_is_tried` (R24 step 4; back-off unchanged) | PR |
| `tests/wrap_v2.rs::unknown_backend_and_newer_version_are_vault_format_unsupported_and_write_nothing` | PR |
| `tests/wrap_v2.rs::bad_tag_refuses_after_open_and_drops_the_root_key` | PR |
| `tests/wrap_v2.rs::kind_swap_between_files_is_refused` | PR |
| `tests/wrap_v2.rs::v1_wrap_in_a_format_3_vault_is_rewritten_and_audited` | PR |
| `tests/downgrade.rs::restored_backup_on_the_bound_mac_is_resealed` | PR |
| `tests/downgrade.rs::weaker_wrap_elsewhere_is_a_warning_not_a_refusal` | PR |
| `tests/downgrade.rs::stronger_form_than_recorded_is_refused` | PR |
| `tests/probe.rs::a_backend_failing_its_self_test_is_reported_failed_and_unused` | PR |
| `tests/probe.rs::test_backend_cannot_enrol_presence_in_a_release_build` | PR (`--release` leg) |
| `scripts/e2e-presence.sh` against the real `credmgrd` + `credmgr` | release |

The isolation suite (I-13): `keystore.*` stays on `FORBIDDEN_OPS`; no MCP tool maps to anything here.

---

## 8. Work breakdown

Each step is one reviewable change. Steps 1 to 3 change no behaviour and are proved by the existing suites alone.

| Step | What | Rows | Size | Blocks | Proof |
|---|---|---|---|---|---|
| 1 | `DeviceKey` trait and `SecureEnclaveDeviceKey` over today's `Helper`; route `presence.rs:362`, `:445`, `:479`, `:538`, `ops.rs:3102`, `cli/src/main.rs:772`, `:807`, `:1121` and `presence_client.rs` through it | X06 | S | 4–8 | existing `tests/presence.rs`, `e2e-presence.sh`, CLI presence tests, byte-identical helper requests |
| 2 | Delete `read_counter`/`write_counter`, `SecureEnclaveKeystore`; the passphrase wrap becomes plain functions; `BrokerState` no longer takes a keystore for durable vaults; the placeholder in `main.rs:198-209` goes; test fixtures get a `test-utils` constructor | X06 | S | 6 | full workspace suite unchanged |
| 3 | `MachineSeal` trait; `FileMachineSeal` from `machine_lock.rs`; route `state/machine_lock.rs` through it | X06, F03 | S | 7 | `tests/machine_lock.rs` unchanged; `ms_file_tier_bytes_unchanged` |
| 4 | `CounterAnchor` trait, the test backend, the conformance suite (all three traits) | X06, X13 | M | 5, 8 | §7.1 |
| 5 | Start-up probe; additive `keystore.status`; the words table in `crates/core` | X06 | M | 6 | `tests/probe.rs`; status examples in the fixture broker and drift guards |
| 6 | Wrap v2, registry `keystore` record and `vaultId`, per-vault counters, `vault.id` for all, `vault_format_unsupported` and `rollback_refused`, the confirmation path of R15 (CLI prompt, app dialog), the sticky downgrade warning, `emergency-decrypt.mjs` v2, and the format-3 upgrade | X06, M09, T12 | M–L | F03, S02, X11, X12 | §7.2 and the upgrade tests of `31_FORMAT_VERSIONING_AND_UPGRADE.md` §10 |
| 7 | F03: helper purpose `seal`, `EnclaveMachineSeal`, bind choosing the Secure Enclave when the probe says so | F03 | M | — | conformance on the Secure Enclave; `tests/machine_lock.rs` repeated per tier; a measurement of ad-hoc vs signed (open question 2) |
| 8 | S02 on macOS: a measurement first (keychain item vs a Time Machine restore; ad-hoc vs signed); build only if it measures `os-protected`; otherwise record "no anchor on macOS" in `04` and `05` | S02 | M | — | the measurement record in `RELEASE_VERIFICATION.md`; `tests/anchor.rs` against it |

Steps 1–6 are the X06 foundation and come before `2.0.0` (ADR-177 item 1). Steps 7 and 8 are macOS finishing work
inside `2.0.0` if their measurements allow it; neither is required for the Linux or Windows ports.

---

## 9. Open questions for the operator

1. **The macOS rollback anchor.** No hardware counter is known to be available to CredMgr on macOS. *Recommendation:*
   accept that for `2.0.0`, run the two-part measurement in step 8, and ship the keychain anchor only if it resists a
   Time Machine restore; otherwise state in the release notes that rollback protection on macOS is the file counter
   (K-8 unchanged). The alternative, labelling a keychain item "hardware", is the overstatement this project forbids.
2. **Does F03 need a Developer ID?** ADR-165 and register F03 say sealing the machine-lock key in the Secure Enclave
   needs a signed build; `16_CROSS_PLATFORM.md §4.2` records a measurement that a non-permanent Secure Enclave key works
   in an ad-hoc-signed binary, and a `MachineSeal` key would be the same kind. *Recommendation:* measure it on the
   rc build; if it works ad hoc, drop R01 from F03's dependencies.
3. **The anchor's lifecycle.** *Recommendation:* created by `keystore.bind`, removed by `keystore.unbind`, re-created
   by a recovery unlock (§3.5, R15). The alternative, a separate op, adds a weakening path.
4. **Downgrade policy.** *Recommendation:* a weaker machine-lock or device wrap is a warning (and re-sealed on the
   bound machine), never a refusal; only the anchor refuses (§3.6). The warning is sticky and audited until the
   owner binds again or unbinds (R21, added in review). The alternative, refusing, locks out an owner who restored a
   backup on a new machine.
5. **ADR-035 boundary.** The desktop shell keeps its own helper client. *Recommendation:* keep it, held by the shared
   protocol vector test, rather than linking `credmgr-keystore` into the shell's separate workspace. If answered
   "link it": the shell gains the keystore crate's crypto dependencies, which `28_IPC_AND_PEER_IDENTITY.md §5` keeps
   out of the shell.
6. **Should opening an older or moved copy of a vault always need your explicit confirmation?** (Added in review.)
   Today, after `credmgr restore`, the first unlock silently accepts the restored copy once, and starting the broker
   with `CREDMGR_ACCEPT_MISSING_ROLLBACK_COUNTER=1` accepts a vault whose rollback counter is missing. Any program
   running as you can trigger the second, and the first draft of the upgrade design made the first triggerable too.
   *Recommendation:* **yes** — from format 3, the unlock stops and asks ("this is an older copy; changes since, such
   as revoked access, may come back") and continues only on your confirmation (with Touch ID where enrolled); an
   older copy than the one this Mac last opened needs the recovery code as well (R15). Cost: one extra confirmation
   after each restore or move; the environment variable is retired for new vaults. If answered no: same-account code
   can make an older copy open silently, and K-8 keeps that path.

---

## 10. Connections

| Document / ADR | Relation |
|---|---|
| `04_CRYPTO_AND_KEYS.md §2`, §5, §6, §9 | the wraps, the device wrap, the counter (6a), residuals; §2.1's table and §6 (6a) change when this is built |
| `05_THREAT_MODEL.md §9` | §9.1 is replaced by §5.3 here |
| `16_CROSS_PLATFORM.md §3`, §4 | the trait it describes is replaced; §4.5's probe is specified here |
| `02_ARCHITECTURE.md §6`, §7 | §6.3 (keystores and presence) and §7 (on-disk layout) change |
| `31_FORMAT_VERSIONING_AND_UPGRADE.md` | the format-3 upgrade that carries the wrap change |
| `28_IPC_AND_PEER_IDENTITY.md` | the opaque owner identity; nothing here depends on the transport |
| `32_PLATFORM_SEAMS_AND_CI_MATRIX.md` | where the conformance suite runs per OS |
| ADR-046, ADR-098, ADR-144, ADR-148, ADR-163, ADR-165, ADR-166, ADR-176, ADR-177 | decisions this builds on |
| `PHASE8_AUDIT_REPORT.md` §4 (K-5, K-8) | the residuals restated in §5.2 |
| `OPEN_WORK_REGISTER.md` rows X06, X13, S02, F03, M02 | the work this specifies |

---

## 11. Source

Read for this document (2026-11-27, `ab1b878`): `v2/crates/keystore/src/{lib,software,secure_enclave,machine_lock,presence_client,backup_passphrase,error}.rs`;
`v2/crates/store/src/{generation,paths,presence_file,registry_file,restore_marker,backup,manifest,atomic}.rs`;
`v2/crates/core/src/{presence,recovery,cold,keys,envelope}.rs`;
`v2/crates/brokerd/src/{main,state,ops,protocol,maintenance}.rs` and `state/{durable,presence,rotate,machine_lock,recover}.rs`;
`v2/crates/cli/src/main.rs`; `v2/apps/desktop/src-tauri/src/presence.rs`; `v2/native/macos/presence/main.swift`;
`v2/docs/{02,04,05,11,14,16,21}_*.md`, `v2/docs/PHASE8_AUDIT_REPORT.md` §4; `OPEN_WORK_REGISTER.md` (rows X01–X16,
S02, F03, T12, M02, M09, M15, section B); `v2/CHANGELOG.md`. ADR-177 was read from the working copy of
`v2/docs/14_DECISIONS.md` where it is recorded.

## Review record (2026-11-27)

| Challenged | Found | Changed |
|---|---|---|
| Citations (15 sampled at `97ae7d3`: `state/presence.rs:362`, `:367`, `:446`, `:456`, `:480`, `:511`, `:539`, `:556`; `ops.rs:745`, `:3102`, `:3113`, `:3258`; `generation.rs:61-62`; `secure_enclave.rs:44`, `:103`, `:116`, `:334`, `:363`, `:367`, `:410`, `:419`; `software.rs:131`, `:174`, `:196`; `lib.rs:108-109`; `machine_lock.rs:120-131` (`classify`); `durable.rs:216-262`, `:446-506`) | All hold (several are one line later than cited); `SecureEnclaveKeystore` is constructed nowhere outside its file; `classify` sends any non-`CMMLOCK1` file to the Argon2id open, so an rc.3 build reports `wrong_passphrase` for a v2 JSON wrap, as §6 says | none needed |
| Header authentication without RK (probe iii) | Header edits are refused uncounted (R24 steps 1-4, 6). A **body** replaced by random bytes still counts as a wrong passphrase — denial plus a misleading message, as today | Stated after R24 and in §5.2 as a residual; not fixable without RK |
| "Warn, never refuse" on a weaker wrap when the attacker weakened it | No new reach (the attacker already holds an old wrap that opens copies), but a one-time warning could be missed and the vault stays unbound | R21: the warning is sticky, audited, shown after every unlock until bind or unbind |
| The anchor / epoch crash table | (1) A step-3 failure without a crash had no stated behaviour; a careless implementation could write `E + 2` and brick the vault (`anchor_ahead`). (2) A restored registry from before the anchor existed carries `anchor: null` and skipped R14. (3) The `.prev` registry fallback after a later disk error meets an advanced anchor and is refused — correct, recorded | R13a; R14a with `CounterAnchor::find` and a signed `vaultId` in the registry; the residual for a format-≤2 copy with an edited `vault.id` is an explicit open risk with an owner (X11 design) and a named 2.1 test |
| Re-anchoring on a restore marker or the environment variable (R15) | Both can be produced by same-account code with no secret: the variable by restarting the broker, a marker from a restore ticket in the clear (the first draft of 31 put one in every pre-upgrade copy). That defeats the anchor and K-8's file counter alike | R15 rewritten: no silent acceptance; `rollback_refused` with `confirmable`, accepted only by `acceptRollback` after the passphrase, the second factor, a shown consequence and presence where enrolled; `rolled_back` only with the recovery code; the variable ignored for format 3; §9 Q-6 |
| Wire error codes (contradiction c) | 28 said none, 29 and 31 said two, the counts agreed (28 → 30) but ownership was loose; "is `internal` acceptable?" — no: it tells the owner the vault is damaged | §6 states the total once: 30, two new codes, which document adds which; `counter_missing` added as a reason |
| Registry members across 29 and 30 (contradiction f) | `keystore` and `agentTokens` do not collide; R12 did not list token or setting changes, so a rollback could revive a revoked token on an anchored machine | R12 extended; R20 states the members side by side and the record's version |
| Helpers (contradiction h) | The `seal` purpose goes to the existing helper; it must be started and checked like the others | R7 points to 34 §2.1 and 32 §4.7 |
| Fail-closed form for missing backends | Not stated | §6 points to 32 §3.1 |
| Sizes (X06 L in the register) | Steps 1-6: S, S, S, M, M, M–L (step 6 grew with R15 and the sticky warning) — still L | Step 6 re-sized |
| Open questions | Q-1…Q-5 stand; the rollback-confirmation decision is the operator's | Q-4 and Q-5 sharpened; Q-6 added |
