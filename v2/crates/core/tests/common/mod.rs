//! S26: one convention for a test that cannot run here because a tool or file it needs is missing.
//! Without `CREDMGR_STRICT_SKIPS=1` it prints a `skipped:` line and the test returns (green, as before).
//! With it set, the test panics and names what is missing, so a CI box that is meant to have the tool cannot
//! pass without testing. (A tiny copy lives in each crate that needs it; there is no shared dev-dependency.)
#![allow(dead_code)]

/// Call, then `return`, where a test finds a missing tool or file.
pub fn skip_or_panic(what: &str) {
    if std::env::var("CREDMGR_STRICT_SKIPS").is_ok_and(|v| v == "1") {
        panic!("CREDMGR_STRICT_SKIPS=1: this test cannot run here, it needs {what}");
    }
    eprintln!("skipped: {what}");
}
