//! `credmgr-keystore` — what protects the root key on this machine, behind platform-neutral traits
//! (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §3, register row X06).
//!
//! * [`device::DeviceKey`] — a non-exportable P-256 key (the Secure Enclave today,
//!   [`secure_enclave::SecureEnclaveDeviceKey`]): presence proofs and the Touch ID unlock wrap.
//! * [`anchor::CounterAnchor`] — a monotonic counter outside the vault folder; no production backend yet, the
//!   test backend and the conformance suite only.
//! * [`probe`] — the start-up probe: which of the above work on this machine now (R18).
//! * [`software`] — the passphrase wrap of the root key (Argon2id), plain functions over a request-scoped
//!   passphrase: the escrow wrap present on every platform (`16 §4.4`), not a hardware tier.
//! * [`machine_seal::MachineSeal`] — what seals the passphrase wrap to one machine; the file tier,
//!   [`machine_seal::FileMachineSeal`], is the ADR-165 key file of [`machine_lock`], unchanged.
//!
//! Until X06 step 2 a `PlatformKeystore` trait carried the passphrase wrap and a monotonic counter half that
//! nothing called; both went (design 29 R17). The rollback counter that is used is the store's
//! (`credmgr_store::generation`).
//!
//! Platform FFI is the one place this workspace's crates may need `unsafe`. None exists here — the Secure
//! Enclave is reached through a separate helper process — so the blanket forbid stays on; a future platform
//! module that genuinely needs `unsafe` must scope it with `#[allow(unsafe_code)]` on that module alone,
//! justified in a comment.
#![forbid(unsafe_code)]

pub mod anchor;
pub mod backup_passphrase;
pub mod device;
pub mod error;
mod kdf;
#[cfg(feature = "test-fast-kdf")]
pub use kdf::use_shipped_parameters_in_this_process;
pub mod machine_lock;
pub mod machine_seal;
pub mod presence_client;
pub mod probe;
pub mod secure_enclave;
pub mod software;
#[cfg(feature = "test-utils")]
pub mod test_software;

pub use error::{KeystoreError, Result};

pub use device::Tier;

/// Which concrete implementation produced a wrapped root key. Only `Software` (the passphrase wrap) is
/// written today; the device-key backends have their own names ([`device::BackendId`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeystoreId {
    MacosSecureEnclave,
    WindowsHello,
    WindowsDpapi,
    LinuxTpm,
    LinuxSecretService,
    Software,
}

/// The root key, wrapped for storage. Implementation-specific in content but always serializable, since it
/// lives on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey {
    pub keystore: KeystoreId,
    pub bytes: Vec<u8>,
}
