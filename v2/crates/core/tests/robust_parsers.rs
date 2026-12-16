//! T01 — robustness harnesses (no panic, no hang) for the core parsers of untrusted bytes.
//! The engine is `robust_support`; see its header for the knobs (`CREDMGR_ROBUST_LONG=1` for a long run).
//!
//! Targets: the bulk-paste parser, the field-document decoder, the `.env` parser, the otpauth/QR payload
//! sniffer and the base32 / recovery-code readers, the cold-header parser, the age recipient parser, name
//! and tag normalisers, and the agent-config planner. Import parsers for other password managers do not
//! exist yet (F34); add them here when they do.
mod robust_support;

use credmgr_core::{
    age_format, agentcfg, cold, doctor, dotenv, fields, inference, names, parser, recovery, tags,
    totp,
};
use robust_support::{run, text};

fn seeds(items: &[&str]) -> Vec<Vec<u8>> {
    items.iter().map(|s| s.as_bytes().to_vec()).collect()
}

#[test]
fn bulk_parser_never_panics_or_hangs() {
    let s = seeds(&[
        "user: alice\npassword: s3cret\n///\nhost: example.org\nnote:  leading space\n",
        "api key: abc123\r\nother: x\r\n",
        "https://example.org/login\nlabel: value with: colons\n///\n///\n",
        "multi:\nline value\n  continued\n\n",
        "k: \u{1F511}\n\u{00e9}t\u{00e9}: caf\u{00e9}\n",
        "",
    ]);
    run("parse_bulk", &s, |b| {
        let t = text(b);
        let _ = parser::parse_bulk(&t);
        let _ = parser::parse_bulk_segments(&t);
    });
}

#[test]
fn field_document_decoder_never_panics_or_hangs() {
    let valid = r#"{"v":2,"fields":[{"id":"f_0a1b2c3d","label":"password","value":"x","type":"password"}]}"#;
    let s = seeds(&[
        valid,
        r#"{"v":2,"entryType":"login","sensitivity":"high","fields":[{"id":"f_00000001","label":"a","value":"b"}]}"#,
        r#"{"v":2,"fields":[]}"#,
        r#"{"v":1}"#,
        "[]",
        "null",
    ]);
    run("fields::decode", &s, |b| {
        if let Ok(doc) = fields::decode(b) {
            // Whatever decodes must project and re-encode without panicking.
            let _ = fields::project(&doc);
            let _ = fields::encode(&doc);
        }
    });
}

#[test]
fn dotenv_parser_never_panics_or_hangs() {
    let s = seeds(&[
        "A=1\nB=\"two words\"\n# comment\nexport C='x'\n",
        "KEY=\"multi\nline\"\nOTHER=v\r\n",
        "\u{feff}A=b\n=nokey\nbad line\n",
        "A=\"unterminated\nB=2\n",
    ]);
    run("dotenv::parse", &s, |b| {
        let _ = dotenv::parse(&text(b));
    });
}

#[test]
fn otpauth_and_code_readers_never_panic_or_hang() {
    let s = seeds(&[
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        "JBSWY3DPEHPK3PXP",
        "ABCDE-FGHIJ-KLMNO-PQRST",
        "  OTPAUTH://hotp/x?secret=AA",
        "\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}",
    ]);
    run("otpauth + base32 + recovery codes", &s, |b| {
        let t = text(b);
        let _ = doctor::is_otpauth_uri(&t);
        let _ = totp::decode_gate_secret_base32(&t);
        let _ = totp::parse_gate_recovery_code(&t);
        let _ = recovery::parse_recovery_code(&t);
        let _ = inference::infer_field_type(&t, &t);
        let _ = inference::looks_like_possible_totp_seed(&t, &t);
    });
}

#[test]
fn cold_header_and_age_recipient_parsers_never_panic_or_hang() {
    let s = seeds(&[
        "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "CREDMGR-COLD\n1\n",
    ]);
    run("cold::parse_header + age recipient", &s, |b| {
        let _ = cold::parse_header(b);
        let _ = age_format::parse_recipient(&text(b));
    });
}

#[test]
fn name_tag_and_agent_config_text_handlers_never_panic_or_hang() {
    let s = seeds(&[
        "API_KEY",
        "caf\u{00e9} \u{0430}pple",
        "{\"mcpServers\":{\"credmgr\":{\"command\":\"credmgr\"}}}",
        "[mcp_servers.credmgr]\ncommand = \"credmgr\"\n",
        "work, personal",
    ]);
    run("names + tags + agentcfg", &s, |b| {
        let t = text(b);
        let _ = names::canonical_name(&t);
        let _ = names::compact_key(&t);
        let _ = names::mixes_scripts(&t);
        let _ = names::similar_names(&t, "API_KEY");
        let _ = tags::normalise_tag(&t);
        let _ = agentcfg::plan_disconnect(&t, agentcfg::Client::ClaudeDesktop);
        let _ = agentcfg::line_diff(&t, "x\n", 3);
    });
}

/// Regression for the T01 finding: `is_otpauth_uri` sliced the string at byte 10, which panics when a
/// multi-byte character straddles that offset (reachable from any entry value the doctor scans).
#[test]
fn is_otpauth_uri_does_not_slice_inside_a_multibyte_character() {
    assert!(!doctor::is_otpauth_uri("aaaaaaaaa\u{e9}tail"));
    assert!(doctor::is_otpauth_uri("  OtpAuth://totp/x?secret=AA"));
    assert!(!doctor::is_otpauth_uri("otpauth:/"));
}

/// Regression for the second T01 finding: `parse_gate_recovery_code` indexed the cleaned string by byte
/// pairs without the `is_ascii` guard `recovery::parse_recovery_code` has, so a multi-byte character
/// of the right total length panicked instead of answering `InvalidGateRecoveryCode`.
#[test]
fn gate_recovery_code_with_multibyte_characters_is_refused_not_a_panic() {
    let n = totp::GATE_RECOVERY_CODE_LEN * 2;
    // Exactly `n` bytes once cleaned, but not ASCII: (n - 2) ASCII digits plus one two-byte character.
    let code = format!("{}\u{e9}", "a".repeat(n - 2));
    assert_eq!(code.len(), n);
    assert!(totp::parse_gate_recovery_code(&code).is_err());
    assert!(totp::parse_gate_recovery_code(&"ab".repeat(totp::GATE_RECOVERY_CODE_LEN)).is_ok());
}
