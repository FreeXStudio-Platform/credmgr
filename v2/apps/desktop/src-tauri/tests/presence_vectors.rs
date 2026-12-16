//! `devkey_protocol_vectors`, the shell's half (`docs/29_DEVICE_KEY_AND_COUNTER_ANCHOR.md` §7.1, ADR-183): the
//! shell keeps its own `credmgr-presence` client, and this test holds it to the same recorded helper replies the
//! broker's and the CLI's client parse in `crates/keystore/tests/conformance/vectors.rs`. A vector file both
//! read is the one place the two parsings are written down.
//!
//! The shell does not sign through a helper path a test can reach without a broker challenge, so `sign`
//! vectors are the keystore half's alone.
#![cfg(all(unix, debug_assertions))]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::Value;

const VECTORS: &str = include_str!("../../../../crates/keystore/tests/vectors/helper_replies.json");

fn stand_in(dir: &Path, name: &str, reply: &str) -> std::path::PathBuf {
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
    script
}

#[test]
fn devkey_protocol_vectors() {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(doc["version"], 1);
    let dir = tempfile::tempdir().unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let reply = match v.get("raw") {
            Some(raw) => raw.as_str().unwrap().to_string(),
            None => v["reply"].to_string(),
        };
        let script = stand_in(dir.path(), name, &reply);
        // One test in this process sets these; they are read by the module under test.
        std::env::set_var(desktop_lib::presence::HELPER_ENV, &script);
        let state = dir.path().join(format!("{name}.state"));
        std::env::set_var("CREDMGR_STATE_DIR", &state);
        let expect = &v["expect"];
        if let Some(code) = expect["error"]["desktop"].as_str() {
            let err = desktop_lib::presence::probe().unwrap_err();
            assert_eq!(err.code, code, "{name}");
            continue;
        }
        match v["cmd"].as_str().unwrap() {
            "probe" => {
                let p = desktop_lib::presence::probe().unwrap();
                let e = &expect["probe"];
                assert_eq!(p["secureEnclave"], e["secureEnclave"], "{name}");
                assert_eq!(p["biometry"], e["biometry"], "{name}");
                assert_eq!(p["passcode"], e["passcode"], "{name}");
                assert_eq!(
                    desktop_lib::presence::is_production_variant(&v["reply"]),
                    e["production"].as_bool().unwrap(),
                    "{name}"
                );
            }
            "enroll" => {
                let public = desktop_lib::presence::ensure_key().unwrap();
                assert_eq!(
                    public,
                    expect["enrolled"]["public"].as_str().unwrap(),
                    "{name}"
                );
            }
            "sign" => {}
            other => panic!("{name}: unknown command {other}"),
        }
    }
}
