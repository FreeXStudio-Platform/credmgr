//! Failures from this crate: the passphrase wrap, the Secure Enclave helper, the presence client and the
//! device-key trait.

use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum KeystoreError {
    /// AEAD tag verification failed on a wrapped root key: wrong
    /// passphrase, wrong platform secret, or tampering.
    /// Deliberately undifferentiated — same rationale as
    /// `credmgr_core::error::CryptoError::AuthenticationFailed`.
    AuthenticationFailed,
    /// A stored blob is shorter than its fixed header + minimum tag length.
    Truncated,
    /// No presence key on this machine to answer a presence challenge with
    /// (the presence client's honest failure, ADR-041, ADR-098).
    PresenceUnavailable,
    /// ADR-098: the macOS presence helper (`credmgr-presence`) could not be found or run.
    HelperMissing(String),
    /// ADR-098: the helper ran and said no. `code` is its stable error code
    /// (`unavailable`, `cancelled`, `locked_out`, `failed`, `bad_request`); `detail` is its text.
    Helper { code: String, detail: String },
    /// A [`crate::device::DeviceKey`] operation failed (29 §3.2); the taxonomy is the trait's own (R5).
    Device(crate::device::DeviceKeyError),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeystoreError::AuthenticationFailed => {
                write!(f, "keystore: authentication failed")
            }
            KeystoreError::Truncated => write!(f, "keystore: truncated blob"),
            KeystoreError::PresenceUnavailable => write!(
                f,
                "keystore: this machine has no presence key to answer with"
            ),
            KeystoreError::HelperMissing(why) => {
                write!(
                    f,
                    "keystore: the Secure Enclave helper is not available: {why}"
                )
            }
            KeystoreError::Helper { code, detail } => {
                write!(
                    f,
                    "keystore: the Secure Enclave helper said {code}: {detail}"
                )
            }
            KeystoreError::Device(e) => write!(f, "keystore: {e}"),
            KeystoreError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            KeystoreError::Json { path, source } => {
                write!(f, "{}: malformed JSON: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for KeystoreError {}

impl From<crate::device::DeviceKeyError> for KeystoreError {
    fn from(e: crate::device::DeviceKeyError) -> Self {
        KeystoreError::Device(e)
    }
}

pub type Result<T> = std::result::Result<T, KeystoreError>;
