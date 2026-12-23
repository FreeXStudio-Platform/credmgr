//! T01 — robustness harnesses (no panic, no hang) for the store's parsers of untrusted bytes: the backup
//! bundle reader (`unpack`), the whole restore path (`restore_bundle`, which validates before it writes and
//! must never write outside its target), and the restore-ticket reader. The engine is the same one the core
//! crate uses (shared by path so there is one copy); knobs are `CREDMGR_ROBUST_*`, see its header.
#[path = "../../core/tests/robust_support/mod.rs"]
mod robust_support;

use std::sync::atomic::{AtomicU64, Ordering};

use credmgr_store::backup::{
    pack, restore_bundle, unpack, ArchiveManifest, BundleEntry, ARCHIVE_FORMAT, ARCHIVE_VERSION,
    MANIFEST_PATH,
};
use credmgr_store::restore_marker;
use robust_support::run;

fn entry(path: &str, bytes: &[u8]) -> BundleEntry {
    BundleEntry {
        relative_path: path.to_string(),
        contents: bytes.to_vec(),
    }
}

/// A structurally complete bundle: the three required files plus a manifest that lists them.
fn seed_bundle(with_manifest: bool) -> Vec<u8> {
    let mut entries = vec![
        entry("registry.json", b"{\"vaultGeneration\":1}"),
        entry("registry.sig", &[7u8; 32]),
        entry("keys/root.wrap.pass", &[9u8; 60]),
        entry("nodes/global/manifest.json", b"{}"),
    ];
    if with_manifest {
        let manifest = ArchiveManifest {
            format: ARCHIVE_FORMAT.to_string(),
            version: ARCHIVE_VERSION,
            files: entries.iter().map(|e| e.relative_path.clone()).collect(),
            state_files: Vec::new(),
        };
        entries.push(entry(
            MANIFEST_PATH,
            &serde_json::to_vec(&manifest).unwrap(),
        ));
    }
    pack(&entries)
}

#[test]
fn bundle_reader_never_panics_or_hangs() {
    let seeds = vec![
        seed_bundle(true),
        seed_bundle(false),
        pack(&[entry("../escape", b"x"), entry("/abs", b"y")]),
        Vec::new(),
    ];
    run("backup::unpack", &seeds, |b| {
        if let Ok(entries) = unpack(b) {
            // What unpacks must repack to something that unpacks to the same thing.
            assert_eq!(unpack(&pack(&entries)).unwrap(), entries);
        }
    });
}

#[test]
fn restore_never_panics_hangs_or_writes_outside_its_target() {
    let base = tempfile::tempdir().unwrap();
    let work = base.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let base_path = base.path().to_path_buf();
    let counter = AtomicU64::new(0);
    let seeds = vec![
        seed_bundle(true),
        seed_bundle(false),
        pack(&[
            entry("registry.json", b"{}"),
            entry("registry.sig", b"s"),
            entry("keys/root.wrap.pass", b"w"),
            entry("../../outside", b"escape"),
            entry("_state/vaultGeneration.counter", b"1"),
        ]),
    ];
    run("backup::restore_bundle", &seeds, move |b| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        let target = work.join(format!("t{n}"));
        let state = work.join(format!("s{n}"));
        std::fs::create_dir_all(&state).unwrap();
        let _ = restore_bundle(b, &target, &state);
        // Nothing may appear next to `work` (a path that climbed out of the target).
        let names: Vec<_> = std::fs::read_dir(&base_path)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names.len(),
            1,
            "something was written outside the target: {names:?}"
        );
        let _ = std::fs::remove_dir_all(&target);
        let _ = std::fs::remove_dir_all(&state);
    });
}

#[test]
fn restore_ticket_and_registry_generation_readers_never_panic_or_hang() {
    let seeds = vec![
        format!(
            "{{\"v\":1,\"registrySha256\":\"{}\",\"generation\":3,\"issuedAt\":1,\"hmac\":\"{}\"}}",
            "ab".repeat(32),
            "cd".repeat(32)
        )
        .into_bytes(),
        b"{\"vaultGeneration\":18446744073709551615}".to_vec(),
        b"{}".to_vec(),
    ];
    run("restore_marker readers", &seeds, |b| {
        let _ = restore_marker::parse_ticket(b);
        let _ = restore_marker::registry_generation(b);
        let _ = restore_marker::ticket_bytes(&[1u8; 32], b, 0);
    });
}

/// Guards the harness itself: the complete seed must get past validation, or the restore harness would
/// only ever exercise the early refusals.
#[test]
fn the_restore_seed_is_accepted_so_the_harness_reaches_the_write_path() {
    let base = tempfile::tempdir().unwrap();
    let state = base.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let r = restore_bundle(&seed_bundle(true), &base.path().join("vault"), &state);
    assert!(r.is_ok(), "{:?}", r.err());
}
