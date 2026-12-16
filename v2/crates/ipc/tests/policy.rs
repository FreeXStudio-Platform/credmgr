//! Source policy for the transport (`docs/36_IPC_CRATE.md §7.6`, doc 28 R-C1): socket and peer-credential code lives
//! in `credmgr-ipc` alone, so a second client or listener cannot disagree with the first about framing, the owner
//! check or the endpoint. Test files are exempt: they may stand up a scripted broker of their own.

use std::path::{Path, PathBuf};

/// What only `credmgr-ipc` may name.
const SOCKET_CODE: &[&str] = &[
    "UnixStream",
    "UnixListener",
    "std::os::unix::net",
    "SO_PEERCRED",
    "LOCAL_PEER",
    "proc_pidinfo",
];

/// `<repo>/v2` — this crate is at `v2/crates/ipc`.
fn v2_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/ipc is two levels below v2/")
        .to_path_buf()
}

fn rust_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files_under(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// Every `src/` folder the rule covers: each workspace crate but this one, and the desktop shell's.
fn covered_src_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let crates = root.join("crates");
    for entry in std::fs::read_dir(&crates).expect("v2/crates") {
        let krate = entry.expect("crate folder").path();
        if krate.file_name().is_some_and(|n| n == "ipc") {
            continue;
        }
        let src = krate.join("src");
        if src.is_dir() {
            dirs.push(src);
        }
    }
    dirs.push(root.join("apps/desktop/src-tauri/src"));
    dirs
}

#[test]
fn no_socket_code_outside_ipc() {
    let root = v2_root();
    let dirs = covered_src_dirs(&root);
    // The rule must actually look somewhere: the broker, the CLI, the MCP server and the shell at least.
    for must in [
        "crates/brokerd/src",
        "crates/cli/src",
        "crates/mcp/src",
        "apps/desktop/src-tauri/src",
    ] {
        assert!(
            dirs.iter().any(|d| d == &root.join(must)) && root.join(must).is_dir(),
            "the policy no longer scans {must}"
        );
    }
    let mut files = Vec::new();
    for dir in &dirs {
        rust_files_under(dir, &mut files);
    }
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", file.display()));
        for (n, line) in text.lines().enumerate() {
            for token in SOCKET_CODE {
                if line.contains(token) {
                    let shown = file.strip_prefix(&root).unwrap_or(file);
                    found.push(format!("{}:{}: {token}", shown.display(), n + 1));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "socket or peer-credential code outside crates/ipc (move it into credmgr-ipc):\n{}",
        found.join("\n")
    );
}

/// Strips `//` comments (the files are rustfmt-formatted; no string in the scanned code holds `//`).
fn without_comments(src: &str) -> String {
    src.lines()
        .map(|l| l.find("//").map_or(l, |i| &l[..i]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every `fn` in `src` with its body, whitespace collapsed, and the attribute line just above it.
fn functions(src: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut rest = 0;
    while let Some(at) = src[rest..].find("fn ") {
        let start = rest + at;
        rest = start + 3;
        if start > 0 && !src[..start].ends_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let name: String = src[start + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = src[start..].find('{').map(|i| start + i) else {
            break;
        };
        let mut depth = 0usize;
        let mut close = open;
        for (i, c) in src[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body = src[open + 1..close]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let attr = src[..start]
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("pub(crate)"))
            .unwrap_or("")
            .to_string();
        out.push((name, body, attr));
        rest = close;
    }
    out
}

/// What FC-3 finds wrong in a Windows module's source; empty when every arm refuses.
fn windows_arm_findings(src: &str) -> Vec<String> {
    const REFUSAL: &str = "Err(IpcError::Unsupported(UNSUPPORTED))";
    // `docs/36_IPC_CRATE.md §6.2`: the process table's reads are `None` on Windows 2.0.0, which every caller already
    // treats as "unknown" (no folder, no parent, not a trusted executable).
    const PROCESS_TABLE: &[&str] = &[
        "cwd_of",
        "start_of",
        "parent_of",
        "owner_of",
        "exe_path",
        "arg1",
        "display_name",
        "session_leader",
    ];
    // Fail-closed constants, pinned: no accept moment exists, and every start counts as later than it (I-3a).
    const PINNED: &[(&str, &str)] = &[("now_moment", ""), ("started_after", "true")];
    // Reviewed bodies that touch no OS and return no success value: formatting, sorting an error, test values.
    const REVIEWED: &[&str] = &["fmt_endpoint", "accept_retry"];
    const TEST_ONLY: &[&str] = &["owner_for_test", "start_for_test"];
    const BANNED: &[&str] = &[
        "Ok(",
        "Some(",
        "Default::default",
        "unsafe",
        "extern",
        "#[link",
    ];

    let code = without_comments(src);
    let mut findings = Vec::new();
    for token in BANNED {
        if code.contains(token) {
            findings.push(format!("names `{token}`"));
        }
    }
    let fns = functions(&code);
    for must in PROCESS_TABLE
        .iter()
        .chain(PINNED.iter().map(|(n, _)| n))
        .chain(REVIEWED)
        .chain(TEST_ONLY)
    {
        if !fns.iter().any(|(n, _, _)| n == must) {
            findings.push(format!(
                "the allowlisted `{must}` is gone: update this test"
            ));
        }
    }
    for (name, body, attr) in &fns {
        let uninhabited = body.starts_with("match *") && body.ends_with(" {}");
        let ok = body == REFUSAL
            || uninhabited
            || (PROCESS_TABLE.contains(&name.as_str()) && body == "None")
            || PINNED.iter().any(|(n, b)| n == name && body == b)
            || REVIEWED.contains(&name.as_str())
            || (TEST_ONLY.contains(&name.as_str())
                && attr == "#[cfg(any(test, feature = \"test-utils\"))]");
        if !ok {
            findings.push(format!(
                "`fn {name}` neither refuses nor is a reviewed exception: {{ {body} }}"
            ));
        }
    }
    findings
}

/// FC-3 (`28_IPC_AND_PEER_IDENTITY.md §9.1`, `docs/36_IPC_CRATE.md §3.3` R-C6, §6.2): no Windows arm of
/// `credmgr-ipc` returns `Ok`, an identity or an owner, and Windows code lives in `sys/windows.rs` alone. A
/// permissive arm compiles, so the X05 cross check cannot catch it; this scan does.
#[test]
fn ipc_has_no_permissive_windows_arm() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let windows = src_dir.join("sys/windows.rs");
    let text = std::fs::read_to_string(&windows).expect("crates/ipc/src/sys/windows.rs");
    let findings = windows_arm_findings(&text);
    assert!(
        findings.is_empty(),
        "sys/windows.rs has a permissive arm (FC-3):\n{}",
        findings.join("\n")
    );

    // The scan can fail: a permissive arm of each shape is caught.
    for permissive in [
        "pub(crate) fn connect(_e: &EndpointRepr) -> Result<Stream, IpcError> {\n    Ok(todo!())\n}",
        "pub(crate) fn current_owner() -> Result<OwnerRepr, IpcError> {\n    Err(IpcError::Unsupported(UNSUPPORTED))\n}\npub(crate) fn owner_of(_pid: u32, _s: StartRepr) -> Option<OwnerRepr> {\n    Some(Vec::new())\n}",
        "pub(crate) fn broker_is_serving(_e: &EndpointRepr) -> bool {\n    false\n}",
    ] {
        let sample = format!("{text}\n{permissive}\n");
        assert!(
            !windows_arm_findings(&sample).is_empty(),
            "the scan missed a permissive arm:\n{permissive}"
        );
    }

    // No other file of the crate has a Windows arm; `sys/mod.rs` only declares the module. No safety-relevant body
    // hides behind `not(unix)` (`32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1` item 5).
    let mut files = Vec::new();
    rust_files_under(&src_dir, &mut files);
    let mut stray = Vec::new();
    for file in files.iter().filter(|f| **f != windows) {
        let text = std::fs::read_to_string(file).expect("source file");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for (n, line) in lines.iter().enumerate() {
            let shown = file.strip_prefix(&src_dir).unwrap_or(file).display();
            if line.contains("cfg(not(unix))") {
                stray.push(format!("{shown}:{}: {line}", n + 1));
            }
            if !(line.contains("cfg(windows)") || line.contains("target_os = \"windows\"")) {
                continue;
            }
            let next = lines.get(n + 1).copied().unwrap_or("");
            let declares = file.ends_with("sys/mod.rs")
                && matches!(next, "mod windows;" | "pub(crate) use windows::*;");
            if !declares {
                stray.push(format!("{shown}:{}: {line}", n + 1));
            }
        }
    }
    assert!(
        stray.is_empty(),
        "Windows code outside crates/ipc/src/sys/windows.rs:\n{}",
        stray.join("\n")
    );
}

/// FC-2 (`docs/36_IPC_CRATE.md §6.2`, `32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1` and §5.2's stage-2 source check):
/// `credmgrd` and `credmgr` (`credmgr mcp` included) refuse to start on Windows as the first statement of `main`,
/// with the documented message and exit status 78. Nothing executes on the Windows leg, so the guard is checked here.
#[test]
fn the_binaries_refuse_to_start_on_windows_before_anything_else() {
    let root = v2_root();
    for (file, binary) in [
        ("crates/brokerd/src/main.rs", "credmgrd"),
        ("crates/cli/src/main.rs", "credmgr"),
    ] {
        let text = std::fs::read_to_string(root.join(file)).expect("a binary's main.rs");
        let code = without_comments(&text);
        let lines: Vec<&str> = code
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let main = lines
            .iter()
            .position(|l| l.starts_with("fn main()"))
            .unwrap_or_else(|| panic!("{file}: no fn main"));
        assert_eq!(
            lines.get(main + 1..main + 3),
            Some(&["#[cfg(windows)]", "refuse_to_start_on_windows();"][..]),
            "{file}: the first statement of main must be the Windows start-up guard"
        );
        let guard = functions(&code)
            .into_iter()
            .find(|(n, _, _)| n == "refuse_to_start_on_windows")
            .unwrap_or_else(|| panic!("{file}: no refuse_to_start_on_windows"));
        assert_eq!(
            guard.2, "#[cfg(windows)]",
            "{file}: the guard is Windows-only"
        );
        let message = format!(
            "\"{binary} does not run on Windows before CredMgr 2.1 (docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §3.1)\""
        );
        assert_eq!(
            guard.1,
            format!("eprintln!( {message} ); std::process::exit(78);"),
            "{file}: the guard prints the documented message and exits 78, and does nothing else"
        );
    }
}
