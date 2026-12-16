//! The macOS Secure Enclave tier (ADR-098).
//!
//! Two jobs, both through the `credmgr-presence` helper (`v2/native/macos/presence`, Swift/CryptoKit):
//!
//! * **Device wrap of the root key.** [`crate::device::seal_root`] over [`SecureEnclaveDeviceKey`] seals the
//!   32-byte root key to a Secure Enclave P-256 key with an ECIES construction (ephemeral ECDH → HKDF-SHA256 →
//!   ChaCha20-Poly1305).
//!   Sealing needs only the public key, so it never prompts and rotation can redo it silently. Opening
//!   needs the Secure Enclave, which asks for Touch ID or the device password **every time** and only
//!   works on the Mac that made the key. The passphrase and recovery wraps stay beside it: this is a
//!   second door, not a replacement.
//! * **Presence signing.** [`DeviceKey::sign`] asks a second Secure Enclave key to sign a broker digest
//!   (`credmgr_core::presence`); the broker checks it. That is the proof behind every presence-gated op.
//!
//! The helper is a separate process because the workspace forbids `unsafe` and CryptoKit's Secure Enclave
//! types are Swift-only. It speaks one JSON line in, one JSON line out, holds nothing, and its binary is
//! pinned in the release checksums.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use secrecy::SecretBox;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroize;

use credmgr_core::presence::{NONCE_LEN, PUBLIC_LEN};

use crate::device::{
    BackendId, DeviceKey, DeviceKeyError, DeviceProbe, Enrolled as DeviceEnrolled, KeyHandle,
    KeyPurpose, PresenceKind, PublicKey as DevicePublicKey, Tier as DeviceTier,
};
use crate::error::{KeystoreError, Result};

/// How long a helper call may take before it is killed. Long on purpose: the user may be looking for
/// their finger. The system prompt has its own cancel.
const HELPER_TIMEOUT: Duration = Duration::from_secs(180);
const NAME: &str = "credmgr-presence";
/// The error code a helper call that ran past its timeout fails with (ADR-148 addendum).
pub const TIMED_OUT: &str = "timed_out";
/// What the production helper's `probe` answers as its `variant` (`native/macos/presence/main.swift`).
const PRODUCTION_VARIANT: &str = "credmgr-presence-variant:production";

/// The helper's answer to `probe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub secure_enclave: bool,
    /// `touchid`, `faceid`, `other` or `none`.
    pub biometry: String,
    /// A device password is set, so `userPresence` can fall back to it.
    pub passcode: bool,
    /// The helper names the production variant (`false` for the unattended test helper, which signs without
    /// asking anyone, and for any helper that names no variant).
    pub production: bool,
}

/// A freshly created Secure Enclave key: the opaque persistable blob and its public point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    pub blob: Vec<u8>,
    pub public: Vec<u8>,
}

/// Which kind of Secure Enclave key to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// An ECDSA signing key (presence proofs).
    Presence,
    /// An ECDH key (the root-key wrap).
    Wrap,
}

/// A handle on the helper binary.
#[derive(Debug, Clone)]
pub struct Helper {
    path: PathBuf,
    /// How long one call may take ([`HELPER_TIMEOUT`] unless a test shortened it).
    timeout: Duration,
}

impl Helper {
    /// Use the helper at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Helper {
            path: path.into(),
            timeout: HELPER_TIMEOUT,
        }
    }

    /// The same helper with a shorter call timeout (a test seam: a real prompt gets [`HELPER_TIMEOUT`]).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Find the helper: `CREDMGR_PRESENCE_HELPER` (debug builds only), then next to the running executable
    /// (`credmgr`, `credmgrd` and the app's main binary all ship beside it), then `../Resources`
    /// inside an app bundle. Returns `None` off macOS or when it is absent: callers then stay on the
    /// software tier and say so.
    ///
    /// ADR-148 (P3): a release build ignores `CREDMGR_PRESENCE_HELPER` (an environment variable is not a
    /// place a release takes its root of trust from) and refuses a helper whose probe does not name the
    /// production variant — the unattended TEST helper signs without asking anyone.
    pub fn locate() -> Option<Helper> {
        #[cfg(debug_assertions)]
        if let Some(p) = std::env::var_os("CREDMGR_PRESENCE_HELPER") {
            let p = PathBuf::from(p);
            return p.is_file().then(|| Helper::at(p));
        }
        if !cfg!(target_os = "macos") {
            return None;
        }
        let found = Self::beside_executable()?;
        #[cfg(not(debug_assertions))]
        {
            let probe = found.call(json!({ "cmd": "probe" })).ok()?;
            if probe["variant"].as_str() != Some(PRODUCTION_VARIANT) {
                return None;
            }
        }
        Some(found)
    }

    fn beside_executable() -> Option<Helper> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        [
            dir.join(NAME),
            dir.join("../libexec").join(NAME),
            dir.join("../Resources").join(NAME),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .map(Helper::at)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn call(&self, request: Value) -> Result<Value> {
        let mut child = Command::new(&self.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| KeystoreError::HelperMissing(format!("{}: {e}", self.path.display())))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let body = serde_json::to_vec(&request).expect("a JSON value serialises");
        // Written from a thread so a helper that never reads cannot wedge us before the timeout.
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&body);
        });
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = stdout.read_to_end(&mut out);
            out
        });
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() > self.timeout => {
                    let _ = child.kill();
                    let _ = child.wait();
                    // ADR-148 addendum: its own code, so a Touch ID prompt left to time out is counted like a
                    // dismissal (the broker's backoff), not reported as the helper being unavailable.
                    return Err(KeystoreError::Helper {
                        code: TIMED_OUT.into(),
                        detail: "the helper did not answer in time".into(),
                    });
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    return Err(KeystoreError::HelperMissing(e.to_string()));
                }
            }
        }
        let _ = writer.join();
        let out = reader.join().unwrap_or_default();
        let reply: Value = serde_json::from_slice(&out).map_err(|_| KeystoreError::Helper {
            code: "failed".into(),
            detail: "the helper's answer was not JSON".into(),
        })?;
        if reply["ok"].as_bool() == Some(true) {
            Ok(reply)
        } else {
            Err(KeystoreError::Helper {
                code: reply["error"].as_str().unwrap_or("failed").to_string(),
                detail: reply["detail"].as_str().unwrap_or("").to_string(),
            })
        }
    }

    fn field(reply: &Value, key: &str) -> Result<Vec<u8>> {
        reply[key]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| KeystoreError::Helper {
                code: "failed".into(),
                detail: format!("the helper's answer has no usable {key}"),
            })
    }

    /// A throwaway key does ECDH against `peer` (an uncompressed point) and is dropped. Returns its public
    /// point and the raw shared secret. No prompt, no key material survives the call.
    pub fn ephemeral(&self, peer: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let r = self.call(json!({ "cmd": "ephemeral", "peer": B64.encode(peer) }))?;
        Ok((Self::field(&r, "public")?, Self::field(&r, "secret")?))
    }

    pub fn probe(&self) -> Result<Probe> {
        let r = self.call(json!({ "cmd": "probe" }))?;
        Ok(Probe {
            secure_enclave: r["secureEnclave"].as_bool().unwrap_or(false),
            biometry: r["biometry"].as_str().unwrap_or("none").to_string(),
            passcode: r["passcode"].as_bool().unwrap_or(false),
            production: r["variant"].as_str() == Some(PRODUCTION_VARIANT),
        })
    }

    /// Create a Secure Enclave key. Never prompts.
    pub fn enroll(&self, purpose: Purpose) -> Result<Enrolled> {
        let purpose = match purpose {
            Purpose::Presence => "presence",
            Purpose::Wrap => "wrap",
        };
        let r = self.call(json!({ "cmd": "enroll", "purpose": purpose }))?;
        let public = Self::field(&r, "public")?;
        if public.len() != PUBLIC_LEN {
            return Err(KeystoreError::Helper {
                code: "failed".into(),
                detail: "the helper returned a public key of the wrong length".into(),
            });
        }
        Ok(Enrolled {
            blob: Self::field(&r, "blob")?,
            public,
        })
    }

    /// Sign `message` with the presence key in `blob`. Prompts (Touch ID or device password).
    pub fn sign(&self, blob: &[u8], message: &[u8], reason: &str) -> Result<Vec<u8>> {
        let r = self.call(json!({
            "cmd": "sign", "blob": B64.encode(blob), "message": B64.encode(message), "reason": reason,
        }))?;
        Self::field(&r, "signature")
    }

    /// ECDH against `peer` (an uncompressed point) with the wrap key in `blob`. Prompts.
    pub fn ecdh(&self, blob: &[u8], peer: &[u8], reason: &str) -> Result<Vec<u8>> {
        let r = self.call(json!({
            "cmd": "ecdh", "blob": B64.encode(blob), "peer": B64.encode(peer), "reason": reason,
        }))?;
        Self::field(&r, "secret")
    }
}

/// The device-local record of the presence key: the Secure Enclave blob plus its public point. Lives in
/// the state directory (outside the vault, never backed up) because it is only meaningful on this Mac.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PresenceKeyFile {
    pub v: u8,
    pub blob: String,
    pub public: String,
}

impl PresenceKeyFile {
    pub fn new(e: &Enrolled) -> Self {
        PresenceKeyFile {
            v: 1,
            blob: B64.encode(&e.blob),
            public: B64.encode(&e.public),
        }
    }

    pub fn blob(&self) -> Result<Vec<u8>> {
        B64.decode(&self.blob)
            .map_err(|_| KeystoreError::AuthenticationFailed)
    }

    pub fn public(&self) -> Result<Vec<u8>> {
        B64.decode(&self.public)
            .map_err(|_| KeystoreError::AuthenticationFailed)
    }
}

/// A random broker-style nonce, for callers that need a local presence check with no broker (tests,
/// the doctor).
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = <[u8; NONCE_LEN]>::default();
    OsRng.fill_bytes(&mut n);
    n
}

// ---- the Secure Enclave as a `DeviceKey` (29 §3.2, X06 step 1) ------------------------------------------

/// The Secure Enclave as a [`DeviceKey`]: today's [`Helper`], unchanged underneath. Every request it sends is
/// the one the helper's own methods send (byte for byte); what changes is that callers see the platform-neutral
/// trait and its error taxonomy (R5) instead of the helper's codes.
#[derive(Debug, Clone)]
pub struct SecureEnclaveDeviceKey {
    helper: Helper,
}

impl SecureEnclaveDeviceKey {
    pub fn new(helper: Helper) -> Self {
        SecureEnclaveDeviceKey { helper }
    }

    /// The helper that ships beside this binary ([`Helper::locate`]'s rules, release checks included).
    pub fn locate() -> Option<Self> {
        Helper::locate().map(Self::new)
    }

    pub fn helper(&self) -> &Helper {
        &self.helper
    }

    fn blob<'a>(&self, key: &'a KeyHandle) -> std::result::Result<&'a [u8], DeviceKeyError> {
        if key.backend != BackendId::MacosSecureEnclave {
            return Err(DeviceKeyError::WrongDevice);
        }
        Ok(&key.blob)
    }
}

/// R5: the helper's codes, mapped exactly. `cancelled` and `timed_out` → `Cancelled`; `locked_out` →
/// `LockedOut`; `unavailable` → `Unavailable`; `bad_request` → `Malformed`; `failed` → `Failed`; a helper that
/// cannot be spawned → `Unavailable`.
pub fn device_error(e: KeystoreError) -> DeviceKeyError {
    match e {
        KeystoreError::HelperMissing(why) => DeviceKeyError::Unavailable(why),
        KeystoreError::Helper { code, detail } => match code.as_str() {
            "cancelled" | TIMED_OUT => DeviceKeyError::Cancelled,
            "locked_out" => DeviceKeyError::LockedOut,
            "unavailable" => DeviceKeyError::Unavailable(detail),
            "bad_request" => DeviceKeyError::Malformed(detail),
            "failed" => DeviceKeyError::Failed(detail),
            _ => DeviceKeyError::Failed(format!("{code}: {detail}")),
        },
        other => DeviceKeyError::Failed(other.to_string()),
    }
}

fn unusable(what: &str) -> DeviceKeyError {
    DeviceKeyError::Failed(format!("the helper's answer has no usable {what}"))
}

fn secret32(mut bytes: Vec<u8>) -> std::result::Result<SecretBox<[u8; 32]>, DeviceKeyError> {
    let arr = <[u8; 32]>::try_from(bytes.as_slice()).ok();
    bytes.zeroize();
    let mut arr = arr.ok_or_else(|| unusable("secret"))?;
    let boxed = SecretBox::new(Box::new(arr));
    arr.zeroize();
    Ok(boxed)
}

impl DeviceKey for SecureEnclaveDeviceKey {
    fn backend(&self) -> BackendId {
        BackendId::MacosSecureEnclave
    }

    fn probe(&self) -> std::result::Result<DeviceProbe, DeviceKeyError> {
        let p = self.helper.probe().map_err(device_error)?;
        let presence = match (p.biometry.as_str(), p.passcode) {
            ("none", true) => PresenceKind::Password,
            ("none", false) => PresenceKind::None,
            (kind, password) => PresenceKind::Biometric {
                kind: kind.to_string(),
                password,
            },
        };
        Ok(DeviceProbe {
            backend: BackendId::MacosSecureEnclave,
            tier: DeviceTier::Hardware,
            available: p.secure_enclave,
            production: p.production,
            presence,
            // The `seal` purpose (R7) is F03, step 7: the helper does not answer it yet.
            purposes: if p.secure_enclave {
                vec![KeyPurpose::Presence, KeyPurpose::Wrap]
            } else {
                Vec::new()
            },
        })
    }

    fn enrol(&self, purpose: KeyPurpose) -> std::result::Result<DeviceEnrolled, DeviceKeyError> {
        let purpose = match purpose {
            KeyPurpose::Presence => Purpose::Presence,
            KeyPurpose::Wrap => Purpose::Wrap,
            KeyPurpose::MachineSeal => {
                return Err(DeviceKeyError::Unsupported(
                    "the Secure Enclave helper has no machine-seal purpose yet (F03)",
                ))
            }
        };
        let e = self.helper.enroll(purpose).map_err(device_error)?;
        // `Helper::enroll` has already refused a public key of the wrong length.
        let public = DevicePublicKey::from_slice(&e.public).ok_or_else(|| unusable("public"))?;
        Ok(DeviceEnrolled {
            handle: KeyHandle {
                backend: BackendId::MacosSecureEnclave,
                blob: e.blob,
            },
            public,
        })
    }

    fn sign(
        &self,
        key: &KeyHandle,
        digest: &[u8; 32],
        reason: &str,
    ) -> std::result::Result<[u8; 64], DeviceKeyError> {
        let sig = self
            .helper
            .sign(self.blob(key)?, digest, reason)
            .map_err(device_error)?;
        <[u8; 64]>::try_from(sig.as_slice()).map_err(|_| unusable("signature"))
    }

    fn ecdh(
        &self,
        key: &KeyHandle,
        peer: &DevicePublicKey,
        reason: &str,
    ) -> std::result::Result<SecretBox<[u8; 32]>, DeviceKeyError> {
        let shared = self
            .helper
            .ecdh(self.blob(key)?, &peer.0, reason)
            .map_err(device_error)?;
        secret32(shared)
    }

    fn ephemeral(
        &self,
        peer: &DevicePublicKey,
    ) -> std::result::Result<(DevicePublicKey, SecretBox<[u8; 32]>), DeviceKeyError> {
        let (public, shared) = self.helper.ephemeral(&peer.0).map_err(device_error)?;
        let shared = secret32(shared)?;
        let public = DevicePublicKey::from_slice(&public).ok_or_else(|| unusable("public"))?;
        Ok((public, shared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use secrecy::ExposeSecret;

    #[test]
    fn the_key_file_round_trips() {
        let e = Enrolled {
            blob: vec![1, 2, 3],
            public: vec![4; 65],
        };
        let f = PresenceKeyFile::new(&e);
        let again: PresenceKeyFile =
            serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(again.blob().unwrap(), e.blob);
        assert_eq!(again.public().unwrap(), e.public);
    }

    #[test]
    fn a_missing_helper_is_reported_not_faked() {
        let h = Helper::at("/nonexistent/credmgr-presence");
        assert!(matches!(h.probe(), Err(KeystoreError::HelperMissing(_))));
        let d = SecureEnclaveDeviceKey::new(h);
        assert!(matches!(d.probe(), Err(DeviceKeyError::Unavailable(_))));
    }

    /// R5: every helper code maps to exactly one trait error, and a timeout is a dismissal.
    #[test]
    fn helper_codes_map_exactly_onto_the_trait_errors() {
        let helper = |code: &str| KeystoreError::Helper {
            code: code.into(),
            detail: "d".into(),
        };
        assert_eq!(device_error(helper("cancelled")), DeviceKeyError::Cancelled);
        assert_eq!(device_error(helper(TIMED_OUT)), DeviceKeyError::Cancelled);
        assert_eq!(
            device_error(helper("locked_out")),
            DeviceKeyError::LockedOut
        );
        assert_eq!(
            device_error(helper("unavailable")),
            DeviceKeyError::Unavailable("d".into())
        );
        assert_eq!(
            device_error(helper("bad_request")),
            DeviceKeyError::Malformed("d".into())
        );
        assert_eq!(
            device_error(helper("failed")),
            DeviceKeyError::Failed("d".into())
        );
        assert_eq!(
            device_error(KeystoreError::HelperMissing("gone".into())),
            DeviceKeyError::Unavailable("gone".into())
        );
    }

    /// X06 step 1: going through the trait changes no byte the helper receives. A stand-in helper records every
    /// request; each operation is made once through [`Helper`] directly and once through
    /// [`SecureEnclaveDeviceKey`], and both must equal the request the helper protocol defines
    /// (`native/macos/presence/main.swift`).
    #[cfg(unix)]
    #[test]
    fn the_trait_sends_byte_identical_helper_requests() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let point = |tag: u8| {
            let mut p = vec![4u8];
            p.extend_from_slice(&[tag; 64]);
            B64.encode(p)
        };
        let (public, eph, secret, sig) = (
            point(0x61),
            point(0x62),
            B64.encode([0x63u8; 32]),
            B64.encode([0x64u8; 64]),
        );
        let script = dir.path().join("stand-in");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nreq=$(cat)\nprintf '%s\\n' \"$req\" >> \"$0.requests\"\ncase \"$req\" in\n\
                 *'\"cmd\":\"probe\"'*) printf '{{\"ok\":true,\"secureEnclave\":true,\"biometry\":\"touchid\",\"passcode\":true}}' ;;\n\
                 *'\"cmd\":\"enroll\"'*) printf '{{\"ok\":true,\"blob\":\"AQID\",\"public\":\"{public}\"}}' ;;\n\
                 *'\"cmd\":\"sign\"'*) printf '{{\"ok\":true,\"signature\":\"{sig}\"}}' ;;\n\
                 *'\"cmd\":\"ecdh\"'*) printf '{{\"ok\":true,\"secret\":\"{secret}\"}}' ;;\n\
                 *'\"cmd\":\"ephemeral\"'*) printf '{{\"ok\":true,\"public\":\"{eph}\",\"secret\":\"{secret}\"}}' ;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let log = dir.path().join("stand-in.requests");
        let helper = Helper::at(&script);
        let device = SecureEnclaveDeviceKey::new(helper.clone());
        let handle = KeyHandle {
            backend: BackendId::MacosSecureEnclave,
            blob: vec![1, 2, 3],
        };
        let peer = DevicePublicKey([4; PUBLIC_LEN]);
        let digest = [9u8; 32];

        helper.probe().unwrap();
        let probe = device.probe().unwrap();
        helper.enroll(Purpose::Presence).unwrap();
        device.enrol(KeyPurpose::Presence).unwrap();
        helper.enroll(Purpose::Wrap).unwrap();
        let wrap = device.enrol(KeyPurpose::Wrap).unwrap();
        helper.sign(&handle.blob, &digest, "why").unwrap();
        device.sign(&handle, &digest, "why").unwrap();
        helper.ecdh(&handle.blob, &peer.0, "why").unwrap();
        device.ecdh(&handle, &peer, "why").unwrap();
        helper.ephemeral(&peer.0).unwrap();
        device.ephemeral(&peer).unwrap();

        let peer_b64 = B64.encode(peer.0);
        let digest_b64 = B64.encode(digest);
        let expected = [
            r#"{"cmd":"probe"}"#.to_string(),
            r#"{"cmd":"enroll","purpose":"presence"}"#.to_string(),
            r#"{"cmd":"enroll","purpose":"wrap"}"#.to_string(),
            format!(r#"{{"blob":"AQID","cmd":"sign","message":"{digest_b64}","reason":"why"}}"#),
            format!(r#"{{"blob":"AQID","cmd":"ecdh","peer":"{peer_b64}","reason":"why"}}"#),
            format!(r#"{{"cmd":"ephemeral","peer":"{peer_b64}"}}"#),
        ];
        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), expected.len() * 2, "{lines:#?}");
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(&lines[2 * i], want, "direct helper call {i}");
            assert_eq!(&lines[2 * i + 1], want, "trait call {i}");
        }

        // And the answers come back in the trait's shape.
        assert!(probe.available && !probe.production);
        assert_eq!(
            probe.presence,
            PresenceKind::Biometric {
                kind: "touchid".into(),
                password: true
            }
        );
        assert_eq!(wrap.handle.blob, vec![1, 2, 3]);
        assert_eq!(wrap.public.0[1], 0x61);
        // A handle from another backend never reaches the helper.
        let foreign = KeyHandle {
            backend: BackendId::LinuxTpm2,
            blob: vec![1, 2, 3],
        };
        assert_eq!(
            device.sign(&foreign, &digest, "why"),
            Err(DeviceKeyError::WrongDevice)
        );
        assert_eq!(
            device.enrol(KeyPurpose::MachineSeal).unwrap_err().code(),
            "unsupported"
        );
        assert_eq!(
            std::fs::read_to_string(&log).unwrap().lines().count(),
            expected.len() * 2
        );
    }

    /// Software signing key used only to confirm the digest/verify pairing the helper must match.
    #[test]
    fn a_software_signature_over_the_digest_verifies() {
        let sk = SigningKey::random(&mut OsRng);
        let public = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let d = credmgr_core::presence::digest(&random_nonce(), "x", &Value::Null);
        let sig: Signature = sk.sign(&d);
        assert!(credmgr_core::presence::verify(&public, &d, &sig.to_bytes()).is_ok());
    }

    // ---- against the real helper, when it has been built (v2/native/macos/presence/build.sh) ----
    // The TEST variant creates keys without a user-presence prompt so these run unattended. They
    // exercise the real Secure Enclave and the real CryptoKit signature format.
    /// S26: a skip about hardware a CI box cannot have (a real Secure Enclave) stays a skip even under
    /// `CREDMGR_STRICT_SKIPS=1`, but always prints a line CI can grep for.
    fn skipped_hardware(what: &str) {
        eprintln!("SKIPPED(hardware): {what}");
    }

    fn test_helper() -> Option<Helper> {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let p = std::env::var_os("CREDMGR_PRESENCE_TEST_HELPER")
            .map(PathBuf::from)
            .or_else(|| {
                let guess = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/native/credmgr-presence-test");
                guess.is_file().then_some(guess)
            })?;
        Some(Helper::at(p))
    }

    #[test]
    fn real_secure_enclave_signature_verifies_in_rust() {
        let Some(h) = test_helper() else {
            skipped_hardware("no Secure Enclave test helper");
            return;
        };
        let probe = h.probe().unwrap();
        if !probe.secure_enclave {
            skipped_hardware("this Mac has no Secure Enclave");
            return;
        }
        let key = h.enroll(Purpose::Presence).unwrap();
        let n8 = random_nonce();
        let d = credmgr_core::presence::digest(&n8, "grant.create", &json!({"to": "acme"}));
        let sig = h.sign(&key.blob, &d, "test").unwrap();
        assert_eq!(
            credmgr_core::presence::verify(&key.public, &d, &sig),
            Ok(())
        );
        let other = credmgr_core::presence::digest(&n8, "grant.create", &json!({"to": "evil"}));
        assert!(credmgr_core::presence::verify(&key.public, &other, &sig).is_err());
    }

    #[test]
    fn real_secure_enclave_wrap_round_trips_the_root_key() {
        let Some(h) = test_helper() else {
            skipped_hardware("no Secure Enclave test helper");
            return;
        };
        if !h.probe().unwrap().secure_enclave {
            skipped_hardware("this Mac has no Secure Enclave");
            return;
        }
        let device = SecureEnclaveDeviceKey::new(h);
        let key = device.enrol(KeyPurpose::Wrap).unwrap();
        let root = [0x5au8; 32];
        let sealed = crate::device::seal_root(&device, &key.public, &root).unwrap();
        let back = crate::device::open_root(&device, &key.handle, &sealed, "test")
            .unwrap()
            .expect("the wrap opens with its own key");
        assert_eq!(back.expose_secret(), &root);
        assert_eq!(device.probe().unwrap().tier, DeviceTier::Hardware);
    }
}
