//! `devkey_protocol_vectors` (§7.1): the broker's and the CLI's helper client parses the recorded helper replies
//! in `tests/vectors/helper_replies.json` as written there. The desktop shell's client reads the same file
//! (`apps/desktop/src-tauri/tests/presence_vectors.rs`), so the two clients cannot drift apart unnoticed
//! (ADR-183: the shell keeps its own client, held by this shared vector test).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use credmgr_keystore::device::DeviceKey;
use credmgr_keystore::secure_enclave::{device_error, Helper, Purpose, SecureEnclaveDeviceKey};
use serde_json::Value;

const VECTORS: &str = include_str!("../vectors/helper_replies.json");

/// A stand-in helper that reads its request and prints one recorded reply.
fn stand_in(dir: &Path, name: &str, reply: &str) -> Helper {
    let reply_path = dir.join(format!("{name}.reply"));
    std::fs::write(&reply_path, reply).unwrap();
    let script = dir.join(format!("{name}.sh"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat >/dev/null\ncat '{}'\n",
            reply_path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    Helper::at(script)
}

#[test]
fn devkey_protocol_vectors() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["version"], 1);
    let dir = tempfile::tempdir().unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 10);
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let reply = match v.get("raw") {
            Some(raw) => raw.as_str().unwrap().to_string(),
            None => v["reply"].to_string(),
        };
        let helper = stand_in(dir.path(), name, &reply);
        let expect = &v["expect"];
        if let Some(code) = expect["error"]["device"].as_str() {
            let device = SecureEnclaveDeviceKey::new(helper.clone());
            let err = match v["cmd"].as_str().unwrap() {
                "probe" => device.probe().map(|_| ()).unwrap_err(),
                other => panic!("{name}: no error vector for {other}"),
            };
            assert_eq!(err.code(), code, "{name}");
            // The raw client and the trait agree.
            assert_eq!(
                device_error(helper.probe().unwrap_err()).code(),
                code,
                "{name}"
            );
            continue;
        }
        match v["cmd"].as_str().unwrap() {
            "probe" => {
                let p = helper.probe().unwrap();
                let e = &expect["probe"];
                assert_eq!(
                    p.secure_enclave,
                    e["secureEnclave"].as_bool().unwrap(),
                    "{name}"
                );
                assert_eq!(p.biometry, e["biometry"].as_str().unwrap(), "{name}");
                assert_eq!(p.passcode, e["passcode"].as_bool().unwrap(), "{name}");
                assert_eq!(p.production, e["production"].as_bool().unwrap(), "{name}");
            }
            "enroll" => {
                let k = helper.enroll(Purpose::Presence).unwrap();
                let e = &expect["enrolled"];
                assert_eq!(B64.encode(&k.blob), e["blob"].as_str().unwrap(), "{name}");
                assert_eq!(
                    B64.encode(&k.public),
                    e["public"].as_str().unwrap(),
                    "{name}"
                );
            }
            "sign" => {
                let sig = helper.sign(&[1, 2, 3], &[0u8; 32], "vector").unwrap();
                assert_eq!(
                    B64.encode(sig),
                    expect["signature"].as_str().unwrap(),
                    "{name}"
                );
            }
            other => panic!("{name}: unknown command {other}"),
        }
    }
}
