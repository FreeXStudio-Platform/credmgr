//! The MCP stdio server loop — JSON-RPC 2.0 over newline-delimited stdin/
//! stdout, the three methods this server actually needs: `initialize`,
//! `tools/list`, `tools/call`. No resources, no prompts, no sampling —
//! `credmgr` has nothing to offer any of those MCP capabilities.
//!
//! Generic over `Read`/`Write` (not hard-wired to real stdin/stdout) so the
//! whole protocol loop is testable with in-memory buffers — the same
//! "take I/O as a parameter, not a global" discipline `crates/core`'s
//! purity rule applies at the crypto layer, applied here at the transport
//! layer instead.

use std::io::{BufRead, Write};

use serde_json::{json, Value};

use crate::tools;

/// Revisions this server negotiates at `initialize`, oldest first (MCP lifecycle: if the client asks
/// for one of these the server answers with that same one).
pub const SUPPORTED_VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
/// The revision answered when a client asks for something unknown (the server's latest).
pub const LATEST_VERSION: &str = "2025-11-25";
/// What a client that sends no version at all gets: exactly what this server always answered.
pub const LEGACY_VERSION: &str = "2024-11-05";
/// The stateless revision (ADR: dual-era server). Not negotiated by `initialize`; a request names it in
/// `_meta` and `server/discover` advertises it. ASSUMED subset, see `docs` and the CHANGELOG.
pub const STATELESS_VERSION: &str = "2026-07-28";
const SERVER_NAME: &str = "credmgr";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Per-request `_meta` keys that carry the protocol revision of a stateless request (ASSUMED names).
const META_VERSION_KEYS: [&str; 2] = ["io.modelcontextprotocol/protocolVersion", "protocolVersion"];

/// Position in the revision order (0 = 2024-11-05 ... 4 = 2026-07-28), `None` for an unknown string.
fn rank(version: &str) -> Option<usize> {
    SUPPORTED_VERSIONS
        .iter()
        .position(|v| *v == version)
        .or_else(|| (version == STATELESS_VERSION).then_some(SUPPORTED_VERSIONS.len()))
}

/// MCP version negotiation: echo a supported request, answer the latest for an unsupported one, and
/// keep the legacy answer for a client that names nothing.
pub fn negotiate(requested: Option<&str>) -> &'static str {
    match requested {
        None => LEGACY_VERSION,
        Some(v) => SUPPORTED_VERSIONS
            .iter()
            .find(|s| **s == v)
            .copied()
            .unwrap_or(LATEST_VERSION),
    }
}

/// One stdio connection's state: the revision `initialize` settled on, if it has run.
#[derive(Default)]
struct Session {
    version: Option<&'static str>,
}

/// Runs the loop until EOF. Malformed input on one line produces a JSON-RPC
/// parse-error response and continues — one bad frame must not kill the
/// whole session, matching `credmgrd`'s own `server::serve_connection`
/// convention for its wire protocol.
pub fn run(mut reader: impl BufRead, mut writer: impl Write) -> std::io::Result<()> {
    let mut session = Session::default();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(()); // EOF
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_line(&mut session, trimmed) {
            writeln!(writer, "{response}")?;
        }
    }
}

/// `None` for a notification (no `id`) — per JSON-RPC 2.0, a notification
/// gets no response at all, not even an empty one.
fn handle_line(session: &mut Session, line: &str) -> Option<Value> {
    let request: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0", "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {e}") },
            }));
        }
    };

    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));

    let Some(id) = id else {
        return None; // notification — no response, even for an unknown method
    };

    let result = dispatch_method(session, method, &params);
    Some(match result {
        Ok(value) => json!({ "jsonrpc": "2.0", "id": id, "result": value }),
        Err(RpcError { code, message }) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

struct RpcError {
    code: i64,
    message: String,
}

/// The revision a request is answered at: a version named in its own `_meta` (stateless), else the
/// one `initialize` settled, else the legacy shape (a client that never initialised gets what it
/// always got).
fn effective_rank(session: &Session, params: &Value) -> usize {
    let meta = params.get("_meta");
    let from_meta = META_VERSION_KEYS
        .iter()
        .find_map(|k| meta.and_then(|m| m.get(*k)).and_then(Value::as_str))
        .and_then(rank);
    from_meta
        .or_else(|| session.version.and_then(rank))
        .unwrap_or(0)
}

fn server_info() -> Value {
    json!({ "name": SERVER_NAME, "version": SERVER_VERSION })
}

fn dispatch_method(session: &mut Session, method: &str, params: &Value) -> Result<Value, RpcError> {
    let era = effective_rank(session, params);
    match method {
        "initialize" => {
            let version = negotiate(params.get("protocolVersion").and_then(Value::as_str));
            session.version = Some(version);
            Ok(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": server_info(),
            }))
        }
        // Stateless discovery: no session needed. Shape ASSUMED (the 2026-07-28 text was not available
        // to pin): server info, supported revisions, capabilities.
        "server/discover" => Ok(json!({
            "supportedVersions": SUPPORTED_VERSIONS
                .iter()
                .copied()
                .chain(std::iter::once(STATELESS_VERSION))
                .collect::<Vec<_>>(),
            "capabilities": { "tools": {} },
            "serverInfo": server_info(),
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": tools::registry().iter().map(|t| tool_json(t, era)).collect::<Vec<_>>(),
        })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError {
                    code: -32602,
                    message: "params.name is required".to_string(),
                })?;
            let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
            Ok(shape_tool_result(
                tools::call_tool(name, arguments).map_err(|e| e.to_string()),
                era,
            ))
        }
        other => Err(RpcError {
            code: -32601,
            message: format!("unknown method: {other}"),
        }),
    }
}

/// One tool as `tools/list` shows it at revision rank `era`. Rank 0 (2024-11-05) is exactly the
/// original three members; annotations join from 2025-03-26, `title` from 2025-06-18.
fn tool_json(t: &tools::ToolSpec, era: usize) -> Value {
    let mut o = json!({
        "name": t.name,
        "description": t.description,
        "inputSchema": (t.input_schema)(),
    });
    let m = o.as_object_mut().expect("object");
    if era >= 1 {
        m.insert("annotations".into(), t.annotations.to_json());
    }
    if era >= 2 {
        m.insert("title".into(), json!(t.title));
    }
    o
}

/// A tool failing (denied, not found, wrong argument) is an MCP *tool*
/// error — `isError: true` inside a normal JSON-RPC result — never a
/// JSON-RPC protocol-level error. `params.name` missing is the one protocol error
/// (raised in `dispatch_method`). From 2025-06-18 a success also carries the value as
/// `structuredContent` (an object; a non-object value is wrapped as `{"result": v}`), alongside
/// the same JSON as text, which the spec asks for. No `outputSchema` is declared: the broker's
/// answers are not pinned to a schema this server can state accurately.
fn shape_tool_result(outcome: Result<Value, String>, era: usize) -> Value {
    match outcome {
        Ok(value) => {
            let mut r = json!({
                "content": [{ "type": "text", "text": value.to_string() }],
                "isError": false,
            });
            if era >= 2 {
                let structured = if value.is_object() {
                    value
                } else {
                    json!({ "result": value })
                };
                r["structuredContent"] = structured;
            }
            r
        }
        Err(text) => json!({
            "content": [{ "type": "text", "text": text }],
            "isError": true,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run_one(input: &str) -> String {
        let mut out = Vec::new();
        run(Cursor::new(input.as_bytes()), &mut out).expect("run");
        String::from_utf8(out).expect("utf8")
    }

    #[test]
    fn initialize_reports_the_protocol_version_and_tools_capability() {
        let out = run_one(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        );
        let v: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(v["result"]["protocolVersion"], LEGACY_VERSION);
        assert_eq!(v["result"]["capabilities"]["tools"], json!({}));
    }

    #[test]
    fn tools_list_returns_the_real_registry_with_schemas() {
        let out = run_one(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let v: Value = serde_json::from_str(out.trim()).expect("valid json");
        let listed = v["result"]["tools"].as_array().expect("array");
        assert_eq!(listed.len(), tools::registry().len());
        let names: Vec<&str> = listed.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"credmgr_whoami"));
        assert!(listed[0]["inputSchema"]["type"] == "object");
    }

    #[test]
    fn a_notification_gets_no_response_line_at_all() {
        let out = run_one(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert_eq!(out, "", "a request with no id must produce no output");
    }

    #[test]
    fn an_unknown_method_is_a_named_jsonrpc_error() {
        let out = run_one(r#"{"jsonrpc":"2.0","id":3,"method":"not/a/real/method"}"#);
        let v: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(v["error"]["code"], -32601);
    }

    #[test]
    fn malformed_json_gets_a_parse_error_and_the_loop_continues() {
        let mut out = Vec::new();
        let input = "not json at all\n{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"initialize\"}\n";
        run(Cursor::new(input.as_bytes()), &mut out).expect("run");
        let text = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "one error line, then the next request still answered"
        );
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["error"]["code"], -32700);
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["id"], 9);
    }

    #[test]
    fn calling_an_unregistered_tool_is_a_tool_error_not_a_protocol_error() {
        let out = run_one(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"credmgr_grant_create","arguments":{}}}"#,
        );
        let v: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert!(
            v.get("error").is_none(),
            "must be a result, not a JSON-RPC error"
        );
        assert_eq!(v["result"]["isError"], true);
    }

    fn rpc(lines: &[&str]) -> Vec<Value> {
        run_one(&format!("{}\n", lines.join("\n")))
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect()
    }

    fn init_line(version: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{version}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
        )
    }

    const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

    #[test]
    fn negotiation_table() {
        // (client asks, server answers)
        let table = [
            (Some("2024-11-05"), "2024-11-05"),
            (Some("2025-03-26"), "2025-03-26"),
            (Some("2025-06-18"), "2025-06-18"),
            (Some("2025-11-25"), "2025-11-25"),
            (Some("2030-01-01"), "2025-11-25"), // newer than we know: our latest
            (Some("2023-01-01"), "2025-11-25"), // older than we know: our latest, the client decides
            (Some("garbage"), "2025-11-25"),
            (None, "2024-11-05"), // names nothing: what this server always answered
        ];
        for (asked, answered) in table {
            assert_eq!(negotiate(asked), answered, "asked {asked:?}");
        }
        for v in SUPPORTED_VERSIONS {
            let out = rpc(&[&init_line(v)]);
            assert_eq!(out[0]["result"]["protocolVersion"], v);
            assert_eq!(out[0]["result"]["serverInfo"]["name"], "credmgr");
        }
        // The stateless revision is not negotiated by `initialize`.
        let out = rpc(&[&init_line("2026-07-28")]);
        assert_eq!(out[0]["result"]["protocolVersion"], "2025-11-25");
    }

    /// Old-client compatibility, byte for byte: the exact `initialize` answer and the exact member
    /// set of a `tools/list` entry that this server produced before dual-era support.
    #[test]
    fn a_2024_11_05_client_sees_exactly_what_it_always_saw() {
        let out = run_one(&format!("{}\n{LIST}\n", init_line("2024-11-05")));
        let lines: Vec<&str> = out.lines().collect();
        let expect_init = format!(
            r#"{{"id":1,"jsonrpc":"2.0","result":{{"capabilities":{{"tools":{{}}}},"protocolVersion":"2024-11-05","serverInfo":{{"name":"credmgr","version":"{}"}}}}}}"#,
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(lines[0], expect_init);
        let v: Value = serde_json::from_str(lines[1]).unwrap();
        for t in v["result"]["tools"].as_array().unwrap() {
            let mut keys: Vec<&str> = t.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(keys, ["description", "inputSchema", "name"], "{t}");
        }
        // No initialize at all: the same legacy shape.
        let bare = rpc(&[LIST]);
        assert_eq!(bare[0]["result"], v["result"]);
    }

    #[test]
    fn new_revisions_carry_title_and_annotations_on_every_tool() {
        for (ver, annotations, title) in [
            ("2025-03-26", true, false),
            ("2025-06-18", true, true),
            ("2025-11-25", true, true),
        ] {
            let out = rpc(&[&init_line(ver), LIST]);
            let listed = out[1]["result"]["tools"].as_array().unwrap();
            assert_eq!(listed.len(), 22);
            for t in listed {
                assert_eq!(t.get("annotations").is_some(), annotations, "{ver} {t}");
                assert_eq!(t.get("title").is_some(), title, "{ver} {t}");
                if annotations {
                    assert_eq!(t["annotations"]["openWorldHint"], false);
                    for k in ["readOnlyHint", "destructiveHint", "idempotentHint"] {
                        assert!(t["annotations"][k].is_boolean(), "{} {k}", t["name"]);
                    }
                }
            }
        }
    }

    #[test]
    fn structured_content_only_from_2025_06_18() {
        let ok = Ok(json!({"a": 1}));
        let old = shape_tool_result(ok.clone(), 1);
        assert!(old.get("structuredContent").is_none());
        let new = shape_tool_result(ok, 2);
        assert_eq!(new["structuredContent"], json!({"a": 1}));
        assert_eq!(new["content"][0]["text"], "{\"a\":1}");
        // A non-object value is wrapped: structuredContent must be an object.
        assert_eq!(
            shape_tool_result(Ok(json!([1, 2])), 3)["structuredContent"],
            json!({"result": [1, 2]})
        );
        // An error carries none, at any revision.
        let e = shape_tool_result(Err("denied".into()), 3);
        assert_eq!(e["isError"], true);
        assert!(e.get("structuredContent").is_none());
    }

    #[test]
    fn server_discover_works_without_initialize() {
        let out = rpc(&[r#"{"jsonrpc":"2.0","id":5,"method":"server/discover"}"#]);
        let r = &out[0]["result"];
        assert_eq!(r["serverInfo"]["name"], "credmgr");
        let versions: Vec<&str> = r["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            versions,
            [
                "2024-11-05",
                "2025-03-26",
                "2025-06-18",
                "2025-11-25",
                "2026-07-28"
            ]
        );
        assert_eq!(r["capabilities"]["tools"], json!({}));
    }

    #[test]
    fn a_stateless_request_names_its_revision_in_meta_and_needs_no_initialize() {
        let line = r#"{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
        let out = rpc(&[line, LIST]);
        let first = &out[0]["result"]["tools"][0];
        assert!(first.get("title").is_some() && first.get("annotations").is_some());
        // The next request, naming nothing, is still the legacy shape: no hidden session.
        assert!(out[1]["result"]["tools"][0].get("title").is_none());
    }

    #[test]
    fn ping_is_answered() {
        let out = rpc(&[r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#]);
        assert_eq!(out[0]["result"], json!({}));
    }
}
