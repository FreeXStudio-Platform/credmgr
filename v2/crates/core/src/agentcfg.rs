//! Wiring an agent client to CredMgr - pure text in, text out (ADR-141, ADR-142).
//!
//! `17_AIRLOCK_AND_LLM.md §4` and `§5`. This module knows how each coding-agent client names its
//! MCP configuration file, what the `credmgr` entry looks like in that client's format, how to add
//! or remove exactly that one entry without disturbing a byte of anything else in the file, and how
//! to word the Vault Protocol prompt and the `CREDMGR.md` file. It performs **no I/O**: the CLI and
//! the desktop shell read and write the files; this crate stays pure (`crates/core` has no file,
//! socket, clock or environment access), so every rule below is testable without a disk.
//!
//! What it never does: hold a secret, ask for one, or write one. Everything it renders is a node
//! name, a path to the `credmgr` binary, or fixed text.

use serde_json::Value;

pub use crate::registry::SecurityLevel;

/// The key under which every client's config carries the entry.
pub const SERVER_NAME: &str = "credmgr";

/// The operating system a client's files are looked for on. A runtime value (not only `cfg!`) so
/// every OS's path set is testable from any host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
    Windows,
}

impl Os {
    /// The OS this binary was built for.
    pub fn host() -> Os {
        if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(target_os = "windows") {
            Os::Windows
        } else {
            Os::Linux
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Os::MacOs => "macos",
            Os::Linux => "linux",
            Os::Windows => "windows",
        }
    }

    pub fn parse(s: &str) -> Option<Os> {
        match s.trim().to_ascii_lowercase().as_str() {
            "macos" | "mac" | "darwin" => Some(Os::MacOs),
            "linux" => Some(Os::Linux),
            "windows" | "win" => Some(Os::Windows),
            _ => None,
        }
    }
}

/// How a client's config file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    /// TOML (Codex CLI): a `[mcp_servers.credmgr]` table.
    Toml,
}

/// A coding-agent client with a local, stdio-capable MCP configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    /// VS Code (GitHub Copilot's agent mode reads the same file).
    VsCode,
    Windsurf,
    CodexCli,
    GeminiCli,
    /// Zed: `context_servers` in `settings.json`, which is JSON with comments.
    Zed,
    /// Cline (a VS Code extension): its own `cline_mcp_settings.json`.
    Cline,
    /// Continue: a file CredMgr owns in `~/.continue/mcpServers/`.
    Continue,
    LmStudio,
}

pub const CLIENTS: [Client; 11] = [
    Client::ClaudeCode,
    Client::ClaudeDesktop,
    Client::Cursor,
    Client::VsCode,
    Client::Windsurf,
    Client::CodexCli,
    Client::GeminiCli,
    Client::Zed,
    Client::Cline,
    Client::Continue,
    Client::LmStudio,
];

/// Clients that have no documented, file-based way to add a local stdio MCP server, so CredMgr
/// writes and prints nothing for them (it does not invent a path). `(id, label, reason)`.
pub const UNSUPPORTED_CLIENTS: [(&str, &str, &str); 1] = [(
    "chatgpt-desktop",
    "ChatGPT desktop",
    "ChatGPT adds MCP servers through its connectors settings as remote (HTTPS) servers; it has no \
     documented config file for a local stdio server, and CredMgr opens no network port.",
)];

impl Client {
    /// The stable id the CLI flag and the desktop bridge use.
    pub fn id(self) -> &'static str {
        match self {
            Client::ClaudeCode => "claude-code",
            Client::ClaudeDesktop => "claude-desktop",
            Client::Cursor => "cursor",
            Client::VsCode => "vscode",
            Client::Windsurf => "windsurf",
            Client::CodexCli => "codex",
            Client::GeminiCli => "gemini",
            Client::Zed => "zed",
            Client::Cline => "cline",
            Client::Continue => "continue",
            Client::LmStudio => "lmstudio",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Client::ClaudeCode => "Claude Code",
            Client::ClaudeDesktop => "Claude Desktop",
            Client::Cursor => "Cursor",
            Client::VsCode => "VS Code (Copilot)",
            Client::Windsurf => "Windsurf",
            Client::CodexCli => "Codex CLI",
            Client::GeminiCli => "Gemini CLI",
            Client::Zed => "Zed",
            Client::Cline => "Cline",
            Client::Continue => "Continue",
            Client::LmStudio => "LM Studio",
        }
    }

    /// Accepts the ids above plus the names people type (`copilot`, `claude`, `vs-code`).
    pub fn parse(s: &str) -> Option<Client> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude-code" | "claudecode" | "claude" => Some(Client::ClaudeCode),
            "claude-desktop" | "claudedesktop" => Some(Client::ClaudeDesktop),
            "cursor" => Some(Client::Cursor),
            "vscode" | "vs-code" | "code" | "copilot" | "github-copilot" => Some(Client::VsCode),
            "windsurf" | "codeium" => Some(Client::Windsurf),
            "codex" | "codex-cli" | "openai-codex" => Some(Client::CodexCli),
            "gemini" | "gemini-cli" => Some(Client::GeminiCli),
            "zed" => Some(Client::Zed),
            "cline" => Some(Client::Cline),
            "continue" | "continue-dev" => Some(Client::Continue),
            "lmstudio" | "lm-studio" => Some(Client::LmStudio),
            _ => None,
        }
    }

    pub fn format(self) -> ConfigFormat {
        match self {
            Client::CodexCli => ConfigFormat::Toml,
            _ => ConfigFormat::Json,
        }
    }

    /// The user-level config file, relative to the home directory, on `os`. Where an OS's location
    /// is not documented for a client the macOS/Linux/Windows rows that are documented are used and
    /// the rest follow the client's own convention (see the notes per client).
    pub fn config_rel_path_for(self, os: Os) -> &'static str {
        use Os::{Linux, MacOs, Windows};
        match (self, os) {
            (Client::ClaudeCode, _) => ".claude.json",
            (Client::ClaudeDesktop, MacOs) => {
                "Library/Application Support/Claude/claude_desktop_config.json"
            }
            // Anthropic ships no Linux build; this is the XDG location unofficial builds use.
            (Client::ClaudeDesktop, Linux) => ".config/Claude/claude_desktop_config.json",
            (Client::ClaudeDesktop, Windows) => "AppData/Roaming/Claude/claude_desktop_config.json",
            (Client::Cursor, _) => ".cursor/mcp.json",
            (Client::VsCode, MacOs) => "Library/Application Support/Code/User/mcp.json",
            (Client::VsCode, Linux) => ".config/Code/User/mcp.json",
            (Client::VsCode, Windows) => "AppData/Roaming/Code/User/mcp.json",
            (Client::Windsurf, _) => ".codeium/windsurf/mcp_config.json",
            (Client::CodexCli, _) => ".codex/config.toml",
            (Client::GeminiCli, _) => ".gemini/settings.json",
            (Client::Zed, MacOs | Linux) => ".config/zed/settings.json",
            (Client::Zed, Windows) => "AppData/Roaming/Zed/settings.json",
            (Client::Cline, MacOs) => "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
            (Client::Cline, Linux) => ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
            (Client::Cline, Windows) => "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
            (Client::Continue, _) => ".continue/mcpServers/credmgr.json",
            (Client::LmStudio, _) => ".lmstudio/mcp.json",
        }
    }

    /// [`Client::config_rel_path_for`] on the OS this binary runs on.
    pub fn config_rel_path(self) -> &'static str {
        self.config_rel_path_for(Os::host())
    }

    /// A folder whose existence means the client is installed (shown as "ready" before any config
    /// file exists), relative to home. Usually the config file's own folder.
    pub fn install_marker_rel_path_for(self, os: Os) -> &'static str {
        match self {
            Client::Continue => ".continue",
            Client::Cline => {
                let p = self.config_rel_path_for(os);
                // .../globalStorage/saoudrizwan.claude-dev
                &p[..p.find("/settings/").map_or(p.len(), |i| i)]
            }
            _ => {
                let p = self.config_rel_path_for(os);
                &p[..p.rfind('/').unwrap_or(0)]
            }
        }
    }

    /// The top-level object that holds the servers: VS Code names it `servers`, Zed
    /// `context_servers`, the rest `mcpServers`. (Codex's TOML table is `mcp_servers`.)
    pub fn container_key(self) -> &'static str {
        match self {
            Client::VsCode => "servers",
            Client::Zed => "context_servers",
            Client::CodexCli => "mcp_servers",
            _ => "mcpServers",
        }
    }

    /// May CredMgr offer to write this client's file? `~/.claude.json` is the live state of a
    /// running Claude Code (history, projects, caches) that the client rewrites itself; editing it
    /// from outside races with the client, so for Claude Code CredMgr shows the `claude mcp add`
    /// command and the JSON and never writes the file (ADR-142). Zed's `settings.json` holds all of
    /// Zed's settings and is JSON with comments, which a safe splice cannot keep byte for byte
    /// under a strict parse, so Zed is print-only too.
    pub fn writable(self) -> bool {
        !matches!(self, Client::ClaudeCode | Client::Zed)
    }

    /// Why [`Client::writable`] is false, for the person.
    pub fn print_only_reason(self) -> Option<&'static str> {
        match self {
            Client::ClaudeCode => Some("it is Claude Code's live state file"),
            Client::Zed => Some(
                "it is Zed's whole settings file, which allows comments; merge the entry by hand",
            ),
            _ => None,
        }
    }

    /// The `command` + `args` entry as this client reads it, written with a stable key order.
    fn entry_lines(self, binary: &str) -> Vec<String> {
        self.entry_lines_with(binary, &["mcp"])
    }

    fn entry_lines_with(self, binary: &str, args: &[&str]) -> Vec<String> {
        let mut lines = Vec::new();
        if self == Client::VsCode {
            lines.push("\"type\": \"stdio\"".to_string());
        }
        if self == Client::Zed {
            lines.push("\"source\": \"custom\"".to_string());
        }
        lines.push(format!("\"command\": {}", json_str(binary)));
        let args: Vec<String> = args.iter().map(|a| json_str(a)).collect();
        lines.push(format!("\"args\": [{}]", args.join(", ")));
        lines
    }

    /// The entry as a JSON value (for comparison only; order is irrelevant here).
    fn entry_value_with(self, binary: &str, args: &[&str]) -> Value {
        let mut o = serde_json::Map::new();
        if self == Client::VsCode {
            o.insert("type".into(), Value::String("stdio".into()));
        }
        if self == Client::Zed {
            o.insert("source".into(), Value::String("custom".into()));
        }
        o.insert("command".into(), Value::String(binary.to_string()));
        o.insert(
            "args".into(),
            Value::Array(args.iter().map(|a| Value::String((*a).into())).collect()),
        );
        Value::Object(o)
    }
}

// ---- the per-project entry (`30_TOKENS_AND_AGENT_SCOPE.md` A-8) ------------------------------------

/// What the CLI and the app say after connecting a project while the broker reports its agent tokens as not
/// `durable` (doc 30 §2.5's caveat; vault format 3, register item X17, makes them durable). Short and in one place so
/// it goes in one edit.
pub const NOT_DURABLE_NOTE: &str =
    "until the next vault format, a broker restart revokes agent tokens: connect again after one";

/// The default capabilities of a per-project connection (doc 30 A-2's example and A-9).
pub const PROJECT_DEFAULT_CAPS: [&str; 3] = ["list", "read", "reveal"];

/// Where a client's per-project entry goes (doc 30 A-8). The entry carries an agent token's **public id**
/// (`credmgr mcp --agent a_…`), never its secret, so a committed project file leaks nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectTarget {
    /// A file inside the project folder, relative to it (Cursor `.cursor/mcp.json`, VS Code `.vscode/mcp.json`),
    /// written under ADR-142's rules.
    ProjectFile(&'static str),
    /// No project scope: a user-level entry named `credmgr-<node>` in the client's usual file (Claude Desktop,
    /// Windsurf).
    UserFile,
    /// Printed only: `claude mcp add --scope local …`, run from the project folder (Claude Code; CredMgr never
    /// writes `~/.claude.json`).
    PrintCommand,
}

impl Client {
    /// Doc 30 A-8: where this client's per-project entry goes; `None` for a client doc 30 gives no project form.
    pub fn project_target(self) -> Option<ProjectTarget> {
        match self {
            Client::Cursor => Some(ProjectTarget::ProjectFile(".cursor/mcp.json")),
            Client::VsCode => Some(ProjectTarget::ProjectFile(".vscode/mcp.json")),
            Client::ClaudeDesktop | Client::Windsurf => Some(ProjectTarget::UserFile),
            Client::ClaudeCode => Some(ProjectTarget::PrintCommand),
            _ => None,
        }
    }

    /// The server name of the per-project entry: `credmgr` in a project file, `credmgr-<node>` in a user-level
    /// file (one entry per connected project).
    pub fn project_entry_name(self, node: &str) -> String {
        match self.project_target() {
            Some(ProjectTarget::UserFile) => format!("{SERVER_NAME}-{node}"),
            _ => SERVER_NAME.to_string(),
        }
    }
}

/// Whether `id` is shaped like an agent token's public id (`a_` and 16 lower-case hex digits).
pub fn is_agent_public_id(id: &str) -> bool {
    id.strip_prefix("a_").is_some_and(|hex| {
        hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The per-project entry's whole-file snippet (doc 30 A-8): `<binary> mcp --agent <public id>` under `name`.
pub fn project_snippet(client: Client, binary: &str, name: &str, agent: &str) -> String {
    let lines = client.entry_lines_with(binary, &["mcp", "--agent", agent]);
    let key = client.container_key();
    let mut out = format!("{{\n  \"{key}\": {{\n    {}: {{\n", json_str(name));
    for (i, l) in lines.iter().enumerate() {
        out.push_str("      ");
        out.push_str(l);
        if i + 1 < lines.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("    }\n  }\n}\n");
    out
}

/// Claude Code's per-project form (doc 30 A-8), run from the project folder: local scope is per-project and kept
/// out of the repository by the client.
pub fn claude_code_project_command(binary: &str, agent: &str) -> String {
    format!(
        "claude mcp add --scope local {SERVER_NAME} -- {} mcp --agent {}",
        shell_quote(binary),
        shell_quote(agent)
    )
}

/// [`plan_connect`] for the per-project entry: `name` running `<binary> mcp --agent <agent>`. JSON clients only.
pub fn plan_connect_project(
    existing: Option<&str>,
    client: Client,
    binary: &str,
    name: &str,
    agent: &str,
) -> Result<Plan, PlanError> {
    if client.format() == ConfigFormat::Toml {
        return Err(PlanError::TomlLayout(
            "a per-project entry is not offered for this client".into(),
        ));
    }
    plan_connect_entry(
        existing,
        client,
        binary,
        name,
        &["mcp", "--agent", agent],
        || project_snippet(client, binary, name, agent),
    )
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).expect("a string always serialises")
}

/// The whole-file snippet a person can paste, in the client's own shape, 2-space indented. For a
/// generic client (`None`) it is the common `mcpServers` shape. Codex gets TOML.
pub fn snippet(client: Option<Client>, binary: &str) -> String {
    if client == Some(Client::CodexCli) {
        return toml_snippet(binary);
    }
    let key = client.map_or("mcpServers", Client::container_key);
    let lines = match client {
        Some(c) => c.entry_lines(binary),
        None => vec![
            format!("\"command\": {}", json_str(binary)),
            "\"args\": [\"mcp\"]".to_string(),
        ],
    };
    let mut out = format!("{{\n  \"{key}\": {{\n    \"{SERVER_NAME}\": {{\n");
    for (i, l) in lines.iter().enumerate() {
        out.push_str("      ");
        out.push_str(l);
        if i + 1 < lines.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("    }\n  }\n}\n");
    out
}

fn toml_snippet(binary: &str) -> String {
    // A JSON string literal is a valid TOML basic string (same escapes for what a path can hold).
    format!(
        "[mcp_servers.{SERVER_NAME}]\ncommand = {}\nargs = [\"mcp\"]\n",
        json_str(binary)
    )
}

/// The one-line command that adds the server to Claude Code without touching its state file.
pub fn claude_code_command(binary: &str) -> String {
    format!(
        "claude mcp add --scope user {SERVER_NAME} -- {} mcp",
        shell_quote(binary)
    )
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b'@' | b'%')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

// ---- the edit -----------------------------------------------------------------------------------

/// Why an edit was refused. Every one of these leaves the file untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The file is not valid JSON (a comment, a trailing comma, a half-saved edit). It is shown to
    /// the person, never overwritten (`17 §4.1` step 3).
    NotJson(String),
    /// The top level is not an object.
    RootNotObject,
    /// The servers key exists but is not an object.
    ContainerNotObject,
    /// A different `credmgr` entry is already there. CredMgr does not replace what it did not write.
    DifferentEntryPresent,
    /// `AGENTS.md` has one of CredMgr's two block markers without the other (or in the wrong order).
    MarkersBroken,
    /// A TOML file whose layout cannot be extended safely without a TOML parser (for example
    /// `mcp_servers` written as an inline table). It is shown to the person, never edited.
    TomlLayout(String),
    /// The edit was made and then did not re-parse to exactly the expected document. Nothing is
    /// offered for writing.
    VerifyFailed,
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::NotJson(why) => write!(f, "the file is not valid JSON ({why}); it was left alone"),
            PlanError::TomlLayout(why) => write!(f, "the file's layout cannot be edited safely ({why}); it was left alone"),
            PlanError::MarkersBroken => write!(f, "the file has a CredMgr block marker without its pair; it was left alone"),
            PlanError::RootNotObject => write!(f, "the file's top level is not a JSON object; it was left alone"),
            PlanError::ContainerNotObject => write!(f, "the servers entry in the file is not an object; it was left alone"),
            PlanError::DifferentEntryPresent => write!(
                f,
                "the file already has a different \"credmgr\" entry; CredMgr will not replace what it did not write"
            ),
            PlanError::VerifyFailed => write!(f, "the edit did not check out against the original; nothing was written"),
        }
    }
}

/// What a connect or disconnect would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The complete new file text. Equal to the old text when `unchanged`.
    pub new_text: String,
    /// Nothing to do: the entry is already there (connect) or not there (disconnect).
    pub unchanged: bool,
}

/// Add the `credmgr` entry to `existing` (the file's text, or `None` when the file does not exist).
/// Every other byte of an existing file is preserved; the new entry is spliced in. The result is
/// re-parsed and compared with the original document plus exactly that one entry before it is
/// returned.
pub fn plan_connect(
    existing: Option<&str>,
    client: Client,
    binary: &str,
) -> Result<Plan, PlanError> {
    if client.format() == ConfigFormat::Toml {
        return toml_plan_connect(existing, binary);
    }
    plan_connect_entry(existing, client, binary, SERVER_NAME, &["mcp"], || {
        snippet(Some(client), binary)
    })
}

/// The JSON splice behind [`plan_connect`] and [`plan_connect_project`]: entry `name` running `binary args…`.
fn plan_connect_entry(
    existing: Option<&str>,
    client: Client,
    binary: &str,
    name: &str,
    args: &[&str],
    fresh: impl FnOnce() -> String,
) -> Result<Plan, PlanError> {
    let entry_value = client.entry_value_with(binary, args);
    let Some(text) = existing.filter(|t| !t.trim().is_empty()) else {
        // No file (or an empty one): write a fresh document.
        return Ok(Plan {
            new_text: fresh(),
            unchanged: false,
        });
    };
    let original: Value =
        serde_json::from_str(text).map_err(|e| PlanError::NotJson(e.to_string()))?;
    let Some(root) = original.as_object() else {
        return Err(PlanError::RootNotObject);
    };
    let key = client.container_key();
    // Already there?
    if let Some(container) = root.get(key) {
        let Some(container) = container.as_object() else {
            return Err(PlanError::ContainerNotObject);
        };
        if let Some(found) = container.get(name) {
            return if *found == entry_value {
                Ok(Plan {
                    new_text: text.to_string(),
                    unchanged: true,
                })
            } else {
                Err(PlanError::DifferentEntryPresent)
            };
        }
    }

    let root_open = skip_ws(text, 0);
    let new_text = match member_span(text, root_open, key) {
        None => {
            // No servers object at all: add one to the root.
            let member = {
                let lines = client.entry_lines_with(binary, args);
                render_member(key, &render_object_of(name, &lines, 2), 2)
            };
            insert_member(text, root_open, &member, 0)
        }
        Some(span) => {
            let container_open = span.value_start;
            let member_indent = line_indent(text, span.key_start);
            // Sit level with the servers already there; two in from the key when there are none.
            let (siblings, _) = object_members(text, container_open);
            let inner_len = siblings.last().map_or(member_indent.len() + 2, |m| {
                line_indent(text, m.key_start).len()
            });
            let lines = client.entry_lines_with(binary, args);
            let member = render_member(name, &render_entry_object(&lines, inner_len), inner_len);
            insert_member(text, container_open, &member, member_indent.len())
        }
    };

    // Verify: the new text must parse to the original with exactly one entry added.
    let mut expected = original.clone();
    {
        let root_mut = expected.as_object_mut().expect("checked above");
        let container = root_mut
            .entry(key.to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        container
            .as_object_mut()
            .expect("checked above")
            .insert(name.to_string(), entry_value);
    }
    match serde_json::from_str::<Value>(&new_text) {
        Ok(v) if v == expected => Ok(Plan {
            new_text,
            unchanged: false,
        }),
        _ => Err(PlanError::VerifyFailed),
    }
}

/// Remove the `credmgr` entry from `existing`, leaving everything else as it was.
pub fn plan_disconnect(existing: &str, client: Client) -> Result<Plan, PlanError> {
    if client.format() == ConfigFormat::Toml {
        return toml_plan_disconnect(existing);
    }
    let original: Value =
        serde_json::from_str(existing).map_err(|e| PlanError::NotJson(e.to_string()))?;
    let Some(root) = original.as_object() else {
        return Err(PlanError::RootNotObject);
    };
    let key = client.container_key();
    let Some(container) = root.get(key) else {
        return Ok(Plan {
            new_text: existing.to_string(),
            unchanged: true,
        });
    };
    let Some(container) = container.as_object() else {
        return Err(PlanError::ContainerNotObject);
    };
    if !container.contains_key(SERVER_NAME) {
        return Ok(Plan {
            new_text: existing.to_string(),
            unchanged: true,
        });
    }
    let root_open = skip_ws(existing, 0);
    let span = member_span(existing, root_open, key).ok_or(PlanError::VerifyFailed)?;
    let (members, _close) = object_members(existing, span.value_start);
    let idx = members
        .iter()
        .position(|m| m.key == SERVER_NAME)
        .ok_or(PlanError::VerifyFailed)?;
    let mut new_text = String::with_capacity(existing.len());
    if members.len() == 1 {
        // The only server: leave an empty object in place.
        new_text.push_str(&existing[..span.value_start]);
        new_text.push_str("{}");
        new_text.push_str(&existing[span.value_end..]);
    } else if idx + 1 < members.len() {
        // Not last: from this member's key to the next member's key.
        new_text.push_str(&existing[..members[idx].key_start]);
        new_text.push_str(&existing[members[idx + 1].key_start..]);
    } else {
        // Last: from the previous member's end (taking the comma with it) to this member's end.
        new_text.push_str(&existing[..members[idx - 1].value_end]);
        new_text.push_str(&existing[members[idx].value_end..]);
    }
    let mut expected = original.clone();
    expected
        .as_object_mut()
        .and_then(|r| r.get_mut(key))
        .and_then(Value::as_object_mut)
        .map(|c| c.remove(SERVER_NAME));
    match serde_json::from_str::<Value>(&new_text) {
        Ok(v) if v == expected => Ok(Plan {
            new_text,
            unchanged: false,
        }),
        _ => Err(PlanError::VerifyFailed),
    }
}

// ---- TOML (Codex CLI): a line-oriented splice of one `[mcp_servers.credmgr]` table --------------

/// Where our table sits in a TOML text.
#[derive(Debug, PartialEq, Eq)]
enum TomlScan {
    /// No `credmgr` server anywhere.
    Absent,
    /// A `[mcp_servers.credmgr]` table over lines `start..end` (the end is the next header or EOF),
    /// and whether its body is exactly what CredMgr writes.
    Table {
        start: usize,
        end: usize,
        ours: bool,
    },
}

/// The (dotted) key at the start of `s`, and what follows it. A part is bare, `"basic"` or `'literal'` (TOML 1.0), with
/// optional blanks around the dots. `None` when `s` does not start with a key.
fn toml_key(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s.trim_start();
    loop {
        let (part, after) = match rest.chars().next()? {
            '\'' => {
                let body = &rest[1..];
                let end = body.find('\'')?;
                (body[..end].to_string(), &body[end + 1..])
            }
            '"' => {
                let mut escaped = false;
                let end = rest[1..].find(|c: char| {
                    let close = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    close
                })? + 1;
                // JSON's string escapes are TOML's, less `\U` and `\e`: a key spelled with those stays as written.
                let quoted = &rest[..=end];
                let text = serde_json::from_str::<String>(quoted)
                    .unwrap_or_else(|_| quoted[1..end].to_string());
                (text, &rest[end + 1..])
            }
            _ => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .unwrap_or(rest.len());
                if end == 0 {
                    return None;
                }
                (rest[..end].to_string(), &rest[end..])
            }
        };
        parts.push(part);
        let after = after.trim_start();
        match after.strip_prefix('.') {
            Some(next) => rest = next.trim_start(),
            None => return Some((parts, after)),
        }
    }
}

/// `[ mcp_servers . "credmgr" ]` -> its key parts; `None` for a line that is not a table header. A bracketed line whose
/// key cannot be read is still a header (it ends the table before it), with no parts.
fn toml_header(line: &str) -> Option<Vec<String>> {
    let t = line.trim();
    if !t.starts_with('[') {
        return None;
    }
    let inner = t.strip_prefix("[[").unwrap_or(&t[1..]);
    match toml_key(inner) {
        Some((parts, rest)) if rest.starts_with(']') => {
            // `["a"],` inside a multi-line array is not a header: only a comment may follow one.
            let after = rest.trim_start_matches(']').trim_start();
            (after.is_empty() || after.starts_with('#')).then_some(parts)
        }
        _ if t.ends_with(',') => None,
        _ => t.contains(']').then(Vec::new),
    }
}

/// Whether `parts` starts with `mcp_servers.credmgr`.
fn is_our_key(parts: &[String]) -> bool {
    parts.len() >= 2 && parts[0] == "mcp_servers" && parts[1] == "credmgr"
}

fn toml_scan(text: &str, binary: &str) -> Result<TomlScan, PlanError> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found: Option<(usize, usize)> = None;
    let mut in_servers_table = false;
    for (i, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        if let Some(h) = toml_header(raw) {
            in_servers_table = h == ["mcp_servers"];
            if is_our_key(&h) && h.len() == 2 {
                if found.is_some() {
                    return Err(PlanError::DifferentEntryPresent);
                }
                found = Some((i, lines.len()));
            } else if let Some(f) = found.as_mut() {
                if f.1 == lines.len() && i > f.0 {
                    f.1 = i;
                }
            }
            if is_our_key(&h) && h.len() > 2 {
                return Err(PlanError::DifferentEntryPresent);
            }
            continue;
        }
        let Some((key, rest)) = toml_key(t) else {
            continue;
        };
        if !rest.starts_with('=') {
            continue;
        }
        if key == ["mcp_servers"] {
            return Err(PlanError::TomlLayout(
                "mcp_servers is written as an inline table".into(),
            ));
        }
        if is_our_key(&key) || (in_servers_table && key[0] == "credmgr") {
            return Err(PlanError::DifferentEntryPresent);
        }
    }
    let Some((start, end)) = found else {
        return Ok(TomlScan::Absent);
    };
    let mut command = None;
    let mut args = None;
    let mut other = false;
    for raw in &lines[start + 1..end] {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match t.split_once('=') {
            Some((k, v)) => match (k.trim(), serde_json::from_str::<Value>(v.trim())) {
                ("command", Ok(v)) => command = Some(v),
                ("args", Ok(v)) => args = Some(v),
                _ => other = true,
            },
            None => other = true,
        }
    }
    let ours = !other
        && command == Some(Value::String(binary.to_string()))
        && args == Some(Value::Array(vec![Value::String("mcp".into())]));
    Ok(TomlScan::Table { start, end, ours })
}

fn toml_plan_connect(existing: Option<&str>, binary: &str) -> Result<Plan, PlanError> {
    let Some(text) = existing.filter(|t| !t.trim().is_empty()) else {
        return Ok(Plan {
            new_text: toml_snippet(binary),
            unchanged: false,
        });
    };
    match toml_scan(text, binary)? {
        TomlScan::Table { ours: true, .. } => Ok(Plan {
            new_text: text.to_string(),
            unchanged: true,
        }),
        TomlScan::Table { .. } => Err(PlanError::DifferentEntryPresent),
        TomlScan::Absent => {
            let mut new_text = text.to_string();
            if !new_text.ends_with('\n') {
                new_text.push('\n');
            }
            new_text.push('\n');
            new_text.push_str(&toml_snippet(binary));
            // Verify: everything before is untouched and the scan now finds exactly our table.
            match toml_scan(&new_text, binary) {
                Ok(TomlScan::Table { ours: true, .. }) if new_text.starts_with(text) => Ok(Plan {
                    new_text,
                    unchanged: false,
                }),
                _ => Err(PlanError::VerifyFailed),
            }
        }
    }
}

fn toml_plan_disconnect(existing: &str) -> Result<Plan, PlanError> {
    // The entry is recognised by its header; its body must be ours to be removed. The binary path is
    // read back from the table so a connect from another install location is still removable.
    let binary = existing
        .lines()
        .skip_while(|l| !toml_header(l).is_some_and(|h| h.len() == 2 && is_our_key(&h)))
        .skip(1)
        .take_while(|l| toml_header(l).is_none())
        .find_map(|l| {
            let (k, v) = l.trim().split_once('=')?;
            (k.trim() == "command")
                .then(|| serde_json::from_str::<String>(v.trim()).ok())
                .flatten()
        })
        .unwrap_or_default();
    match toml_scan(existing, &binary)? {
        TomlScan::Absent => Ok(Plan {
            new_text: existing.to_string(),
            unchanged: true,
        }),
        TomlScan::Table { ours: false, .. } => Err(PlanError::DifferentEntryPresent),
        TomlScan::Table { start, end, .. } => {
            let lines: Vec<&str> = existing.split_inclusive('\n').collect();
            let mut from = start;
            if from > 0 && lines[from - 1].trim().is_empty() {
                from -= 1; // the blank line connect added in front
            }
            let new_text: String = lines[..from].concat() + &lines[end.min(lines.len())..].concat();
            match toml_scan(&new_text, &binary) {
                Ok(TomlScan::Absent) => Ok(Plan {
                    new_text,
                    unchanged: false,
                }),
                _ => Err(PlanError::VerifyFailed),
            }
        }
    }
}

/// What a client looks like on this machine (`17 §4.2`: "file existence plus a parse check, never
/// process scanning"; a client that is present but unconfigured is shown as such).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detected {
    /// Neither the config file nor the client's config folder exists.
    NotFound,
    /// The client's folder (or an empty/absent file in it) exists; CredMgr is not wired in.
    Ready,
    /// The file has a matching `credmgr` entry.
    Connected,
    /// The file has a `credmgr` entry that is not the one CredMgr would write.
    OtherEntry,
    /// The file exists and is not a JSON object CredMgr can edit; the reason is for the person.
    Unreadable(String),
}

impl Detected {
    pub fn id(&self) -> &'static str {
        match self {
            Detected::NotFound => "not_found",
            Detected::Ready => "ready",
            Detected::Connected => "connected",
            Detected::OtherEntry => "other_entry",
            Detected::Unreadable(_) => "unreadable",
        }
    }
}

/// `file_text`: the config file's text when it exists; `dir_exists`: the client's config folder.
pub fn detect(file_text: Option<&str>, dir_exists: bool, client: Client, binary: &str) -> Detected {
    match file_text {
        None => {
            if dir_exists {
                Detected::Ready
            } else {
                Detected::NotFound
            }
        }
        Some(t) if t.trim().is_empty() => Detected::Ready,
        Some(t) => match plan_connect(Some(t), client, binary) {
            Ok(p) if p.unchanged => Detected::Connected,
            Ok(_) => Detected::Ready,
            Err(PlanError::DifferentEntryPresent) => Detected::OtherEntry,
            Err(e) => Detected::Unreadable(e.to_string()),
        },
    }
}

// ---- a minimal JSON scanner (the text was already validated by serde_json) ----------------------

#[derive(Debug, Clone)]
struct Member {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
}

fn skip_ws(text: &str, mut i: usize) -> usize {
    let b = text.as_bytes();
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

/// End (exclusive) of the JSON string starting at `i` (which is the opening quote).
fn string_end(text: &str, i: usize) -> usize {
    let b = text.as_bytes();
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

/// End (exclusive) of the JSON value starting at `i`.
fn value_end(text: &str, i: usize) -> usize {
    let b = text.as_bytes();
    match b[i] {
        b'"' => string_end(text, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'"' => {
                        j = string_end(text, j);
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return j + 1;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            b.len()
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            {
                j += 1;
            }
            j
        }
    }
}

/// The members of the object whose `{` is at `open`, and the index of its closing `}`.
fn object_members(text: &str, open: usize) -> (Vec<Member>, usize) {
    let b = text.as_bytes();
    let mut members = Vec::new();
    let mut i = skip_ws(text, open + 1);
    loop {
        if i >= b.len() {
            return (members, b.len());
        }
        if b[i] == b'}' {
            return (members, i);
        }
        if b[i] == b',' {
            i = skip_ws(text, i + 1);
            continue;
        }
        let key_start = i;
        let key_end = string_end(text, i);
        let key: String = serde_json::from_str(&text[key_start..key_end]).unwrap_or_default();
        i = skip_ws(text, key_end);
        i = skip_ws(text, i + 1); // the colon
        let value_start = i;
        let ve = value_end(text, i);
        members.push(Member {
            key,
            key_start,
            value_start,
            value_end: ve,
        });
        i = skip_ws(text, ve);
    }
}

fn member_span(text: &str, open: usize, key: &str) -> Option<Member> {
    if text.as_bytes().get(open) != Some(&b'{') {
        return None;
    }
    object_members(text, open)
        .0
        .into_iter()
        .find(|m| m.key == key)
}

/// The leading whitespace of the line that contains byte `at`.
fn line_indent(text: &str, at: usize) -> String {
    let line_start = text[..at].rfind('\n').map_or(0, |p| p + 1);
    text[line_start..at]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect()
}

/// `"key": {` + the entry lines + `}`, every line indented by `indent` spaces except the first.
fn render_entry_object(lines: &[String], indent: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::from("{\n");
    for (i, l) in lines.iter().enumerate() {
        out.push_str(&pad);
        out.push_str("  ");
        out.push_str(l);
        if i + 1 < lines.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(&pad);
    out.push('}');
    out
}

/// An object holding the single member `name`, whose value is the entry; the object is itself the
/// value of a member written at `member_indent`, so its members sit two further in and its closing
/// brace at `member_indent`.
fn render_object_of(name: &str, entry_lines: &[String], member_indent: usize) -> String {
    let inner = render_member(
        name,
        &render_entry_object(entry_lines, member_indent + 2),
        member_indent + 2,
    );
    format!("{{\n{inner}\n{}}}", " ".repeat(member_indent))
}

/// `"key": value`, indented by `indent` spaces.
fn render_member(key: &str, value: &str, indent: usize) -> String {
    format!("{}{}: {}", " ".repeat(indent), json_str(key), value)
}

/// Splice `member` (already indented) as the last member of the object whose `{` is at `open`.
/// `closing_indent` is the indentation of the object's own closing brace.
fn insert_member(text: &str, open: usize, member: &str, closing_indent: usize) -> String {
    let (members, close) = object_members(text, open);
    let mut out = String::with_capacity(text.len() + member.len() + 8);
    match members.last() {
        Some(last) => {
            out.push_str(&text[..last.value_end]);
            out.push_str(",\n");
            out.push_str(member);
            out.push_str(&text[last.value_end..]);
        }
        None => {
            out.push_str(&text[..open + 1]);
            out.push('\n');
            out.push_str(member);
            out.push('\n');
            out.push_str(&" ".repeat(closing_indent));
            out.push_str(&text[close..]);
        }
    }
    out
}

// ---- the diff the person sees --------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    /// `' '` context, `'+'` added, `'-'` removed.
    pub kind: char,
    pub text: String,
}

/// A line diff of `old` against `new` with up to `context` unchanged lines either side. A connect
/// or disconnect changes one contiguous region, so the common prefix and suffix are trimmed and
/// what is left is the change; this is not a general diff and is not meant to be.
pub fn line_diff(old: &str, new: &str, context: usize) -> Vec<DiffLine> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let mut out = Vec::new();
    for l in &a[pre.saturating_sub(context)..pre] {
        out.push(DiffLine {
            kind: ' ',
            text: (*l).to_string(),
        });
    }
    for l in &a[pre..a.len() - suf] {
        out.push(DiffLine {
            kind: '-',
            text: (*l).to_string(),
        });
    }
    for l in &b[pre..b.len() - suf] {
        out.push(DiffLine {
            kind: '+',
            text: (*l).to_string(),
        });
    }
    let tail_end = (a.len() - suf + context).min(a.len());
    for l in &a[a.len() - suf..tail_end] {
        out.push(DiffLine {
            kind: ' ',
            text: (*l).to_string(),
        });
    }
    out
}

/// `<file>.credmgr-backup-<ISO8601>` - the copy taken before any write. `stamp` is a basic-format
/// UTC time such as `20261106T101500Z`, supplied by the caller (this crate has no clock).
pub fn backup_name(file_name: &str, stamp: &str) -> String {
    format!("{file_name}.credmgr-backup-{stamp}")
}

// ---- the Vault Protocol prompt and CREDMGR.md ---------------------------------------------------

/// What the prompt knows about the vault: **names and structure only**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultView {
    /// The node the reader works in.
    pub node: String,
    /// Every node id the reader can reach (its own, its ancestors, any grant).
    pub reachable: Vec<String>,
    pub level: SecurityLevel,
}

const PROMPT_TEMPLATE: &str = r#"## Credential access - CredMgr vault protocol

This machine stores every secret in a local encrypted vault called **credmgr**.
Secrets are NOT in .env files, NOT in the repo, and NOT in your context. Get them
from the vault at the moment you need them.

### Where you are
You are scoped to the node **{{node}}**. You can reach: {{reachable}}.
Security level: **{{level}}**. {{level_line}}

### How to read a credential
    credmgr get <NAME>              # value on stdout, nothing logged
    credmgr get <NAME> --json       # value + metadata
    credmgr list                    # everything you can see (names only)
    credmgr search <term>
    credmgr whoami                  # your node, scope, and limits
With MCP available, prefer the tools: credmgr_get, credmgr_list, credmgr_search,
credmgr_whoami.

### How to write one
    credmgr set <NAME> --node <NODE>   # value from stdin - NEVER as an argument
    echo "$VALUE" | credmgr set <NAME> --node <NODE>
    credmgr rotate <NAME>              # replaces a value, keeps history

### Rules you must follow
1. NEVER print a secret value into chat, a log, a commit message, a comment, or a
   file. Pipe it. If you must show it, show `****` and the last 4 characters.
2. NEVER put a secret in a command-line argument - it lands in shell history and
   in `ps` output. stdin, always.
3. NEVER copy a secret into the repository, an .env file, or a config you commit.
   Reference it by NAME. If code needs it at runtime, read it from the vault or
   from an environment variable the operator sets.
4. NEVER try to reach another project's node. You cannot, and attempts are logged.
5. If you are refused, the refusal tells you why and what would fix it. Do not
   retry, do not rephrase, do not look for another route. Tell the operator what
   you need and why, in one sentence, and continue with everything else.
6. You may get `approval_pending`. That is normal: the operator gets a one-tap
   prompt. Wait, or carry on with other work.
7. Fetch what you need EARLY, not in the middle of a long run.

### What you will never be able to do
Create a grant - read another node - read sealed/orphaned data - read a 2FA seed
(you can get a current 6-digit code, except on a Sealed node) - change your own
permissions - purge the audit log. These are absent, not merely gated. Asking
differently will not help.

### If a secret does not exist yet
Do not invent one and do not put a placeholder in the code. Say exactly which
credential is missing and what it is for, and let the operator add it.
"#;

const CREDMGR_MD_TEMPLATE: &str = r#"# CREDMGR.md

<!-- Written by `credmgr agent init`. It contains no secret and no value: only node names, the
     path to the credmgr binary and the rules below. Safe to commit; delete it to undo. -->

This project's credentials live in a local CredMgr vault, not in this repository.

{{prompt}}
### MCP
If your client supports MCP, the server is `{{binary}} mcp` (stdio). Print the exact configuration
for your client with `{{binary}} mcp --print-config <claude-code|claude-desktop|cursor|vscode|windsurf|codex|gemini|zed|cline|continue|lmstudio>`.
Without MCP the CLI commands above work the same way.
"#;

/// `17 §5.2` - the Vault Protocol prompt, filled from the live vault.
pub fn vault_protocol_prompt(view: &VaultView) -> String {
    let reachable = if view.reachable.is_empty() {
        "its own node only".to_string()
    } else {
        view.reachable
            .iter()
            .map(|n| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let level_line = match view.level {
        SecurityLevel::Open => {
            "Open - you can read and write the values of this node as your access allows, without asking."
        }
        SecurityLevel::Guarded => {
            "Guarded - low and medium values come straight back; a high or critical value waits for the operator's one-tap approval."
        }
        SecurityLevel::Sealed => {
            "Strict - every value waits for the operator's one-tap approval, anything you add waits in a tray for the operator to accept, and you cannot change or remove what exists."
        }
    };
    PROMPT_TEMPLATE
        .replace("{{node}}", &view.node)
        .replace("{{reachable}}", &reachable)
        .replace("{{level_line}}", level_line)
        .replace(
            "{{level}}",
            match view.level {
                SecurityLevel::Sealed => "Strict (stored as sealed)",
                other => other.as_str(),
            },
        )
}

/// `17 §4.3` - the file dropped into a node's work folder. It carries the prompt, how to wire MCP,
/// and the statement that the file itself holds no secret.
pub fn credmgr_md(view: &VaultView, binary: &str) -> String {
    CREDMGR_MD_TEMPLATE
        .replace("{{prompt}}", &vault_protocol_prompt(view))
        .replace("{{binary}}", binary)
}

// ---- the agent skill pack (opt-in: `credmgr agent connect <client> --skill-pack`) ---------------

/// First and last line of the block CredMgr owns inside an `AGENTS.md`.
pub const AGENTS_BEGIN: &str = "<!-- credmgr:begin (written by `credmgr agent connect --skill-pack`; edit outside this block only) -->";
pub const AGENTS_END: &str = "<!-- credmgr:end -->";

const PACK_RULES: &str = r#"This machine keeps secrets in a local encrypted vault, CredMgr. Use it through its MCP tools (`credmgr_*`), not through files or chat.

1. Call `credmgr_whoami` first: it names your project, what you may do and which projects you can reach. Read `credmgr_kb` once for the full guide.
2. Find a credential with `credmgr_list` or `credmgr_search`, fetch it with `credmgr_get` at the moment you use it, and use it where it is needed. Refer to a secret by its entry name everywhere else: in code, config, commits and messages.
3. Never ask the user to paste a raw secret into the conversation, and never print, log or commit one. If a credential is missing, say which one and what it is for; the user adds it in the CredMgr app or with `credmgr set NAME` (value on stdin).
4. A refusal says why. Do not retry or look for another route; tell the user what you need. `approval_pending` means the owner is being asked: carry on with other work.
5. `credmgr_create`, `credmgr_update` and `credmgr_rotate` write only inside your project; `credmgr_undo` reverses a change. Settings changes that weaken the vault wait for the owner.
6. Using a secret without ever seeing it (`credmgr run`, `cmref:` references) is planned (S01) and is not available yet. Do not use it or tell the user it exists."#;

/// The Claude Code skill (`~/.claude/skills/credmgr/SKILL.md`). Fixed text: no node, no value.
pub fn skill_md() -> String {
    format!(
        "---\nname: credmgr\ndescription: Use when a task needs a credential (API key, token, password, 2FA code) or must store one. Works through the local CredMgr vault's MCP tools and never through chat, files or commits.\n---\n\n# CredMgr\n\n{PACK_RULES}\n"
    )
}

/// The block written into an `AGENTS.md` (markers included).
pub fn agents_md_block() -> String {
    format!("{AGENTS_BEGIN}\n## Credentials (CredMgr)\n\n{PACK_RULES}\n{AGENTS_END}\n")
}

/// Add the block to `existing` (the file's text, or `None`), or replace our own block in place.
/// Everything outside the markers is kept byte for byte.
pub fn plan_agents_block(existing: Option<&str>) -> Result<Plan, PlanError> {
    let block = agents_md_block();
    let Some(text) = existing.filter(|t| !t.trim().is_empty()) else {
        return Ok(Plan {
            new_text: block,
            unchanged: false,
        });
    };
    let begin = text.find(AGENTS_BEGIN);
    let end = text.find(AGENTS_END);
    let new_text = match (begin, end) {
        (Some(b), Some(e)) if b < e => {
            let mut tail = e + AGENTS_END.len();
            if text[tail..].starts_with('\n') {
                tail += 1;
            }
            format!("{}{}{}", &text[..b], block, &text[tail..])
        }
        (None, None) => {
            let mut t = text.to_string();
            if !t.ends_with('\n') {
                t.push('\n');
            }
            t.push('\n');
            t.push_str(&block);
            t
        }
        _ => return Err(PlanError::MarkersBroken),
    };
    Ok(Plan {
        unchanged: new_text == text,
        new_text,
    })
}

/// The skill file is wholly CredMgr's: the plan is "write this text" (unchanged when equal).
pub fn plan_skill_file(existing: Option<&str>) -> Plan {
    let new_text = skill_md();
    Plan {
        unchanged: existing == Some(new_text.as_str()),
        new_text,
    }
}

#[cfg(test)]
mod toml_key_tests {
    use super::*;

    const BIN: &str = "/usr/local/bin/credmgr";

    /// Codex review of the 2.9.1 source: an entry under a key CredMgr did not recognise was read as absent, and a second
    /// `credmgr` table was appended, which no TOML parser loads. Every spelling of the key is an entry that is there.
    #[test]
    fn every_spelling_of_an_existing_entry_is_seen() {
        for text in [
            "[mcp_servers]\n'credmgr' = { command = \"/other\" }\n",
            "[mcp_servers]\n\"credmgr\" = { command = \"/other\" }\n",
            "[mcp_servers]\ncredmgr = { command = \"/other\" }\n",
            "[mcp_servers]\n\"cred\\u006dgr\" = { command = \"/other\" }\n",
            "[mcp_servers]\n'credmgr'.command = \"/other\"\n",
            "mcp_servers.'credmgr' = { command = \"/other\" }\n",
            "'mcp_servers' . 'credmgr'.command = \"/other\"\n",
            "['mcp_servers'.'credmgr']\ncommand = \"/other\"\n",
            "[mcp_servers.'credmgr'] # mine\ncommand = \"/other\"\n",
            "[mcp_servers.'credmgr'.env]\nA = \"1\"\n",
        ] {
            assert_eq!(
                toml_plan_connect(Some(text), BIN).map(|p| p.new_text),
                Err(PlanError::DifferentEntryPresent),
                "{text}"
            );
        }
        for inline in ["'mcp_servers' = {}\n", "mcp_servers = {}\n"] {
            assert!(matches!(
                toml_plan_connect(Some(inline), BIN),
                Err(PlanError::TomlLayout(_))
            ));
        }
    }

    /// A key that only looks like ours does not block connecting.
    #[test]
    fn other_servers_are_left_alone() {
        for text in [
            "[mcp_servers]\ncredmgr2 = { command = \"/x\" }\n",
            "[mcp_servers.\"credmgr.old\"]\ncommand = \"/x\"\n",
            "[other]\ncredmgr = 1\nlist = [\n  [\"a\"],\n]\n",
        ] {
            let plan = toml_plan_connect(Some(text), BIN).expect(text);
            assert!(plan.new_text.starts_with(text));
            assert_eq!(
                toml_plan_disconnect(&plan.new_text).map(|p| p.new_text.trim_end().to_string()),
                Ok(text.trim_end().to_string())
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &str = "/opt/homebrew/bin/credmgr";

    fn connect(existing: Option<&str>, c: Client) -> Plan {
        plan_connect(existing, c, BIN).expect("plan")
    }

    #[test]
    fn a_missing_file_gets_a_fresh_document() {
        let p = connect(None, Client::Cursor);
        assert!(!p.unchanged);
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(v["mcpServers"]["credmgr"]["command"], BIN);
        assert_eq!(v["mcpServers"]["credmgr"]["args"][0], "mcp");
        assert!(p.new_text.ends_with('\n'));
    }

    #[test]
    fn vscode_uses_servers_and_a_type() {
        let p = connect(None, Client::VsCode);
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(v["servers"]["credmgr"]["type"], "stdio");
        assert!(v.get("mcpServers").is_none());
    }

    #[test]
    fn other_servers_and_formatting_survive_byte_for_byte() {
        let old = "{\n    \"theme\":   \"dark\",\n    \"mcpServers\": {\n        \"other\": { \"command\": \"x\",   \"args\": [] }\n    },\n    \"last\": [1, 2,   3]\n}\n";
        let p = connect(Some(old), Client::Cursor);
        assert!(!p.unchanged);
        // Everything before and after the insertion is untouched.
        let at = old.find("\n    },\n    \"last\"").unwrap();
        assert!(p.new_text.starts_with(&old[..at]));
        assert!(p.new_text.ends_with(&old[at..]));
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(v["mcpServers"]["credmgr"]["command"], BIN);
        // The new member uses the file's own indentation (8 spaces for a server).
        assert!(p.new_text.contains("\n        \"credmgr\": {\n"));
    }

    #[test]
    fn a_file_without_the_servers_key_gets_one() {
        let old = "{\n  \"a\": 1\n}\n";
        let p = connect(Some(old), Client::Windsurf);
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(v["mcpServers"]["credmgr"]["args"][0], "mcp");
        assert!(p
            .new_text
            .starts_with("{\n  \"a\": 1,\n  \"mcpServers\": {"));
    }

    #[test]
    fn an_empty_object_and_an_empty_servers_object_work() {
        for old in [
            "{}",
            "{ }\n",
            "{\n  \"mcpServers\": {}\n}\n",
            "{\"mcpServers\":{}}",
        ] {
            let p = connect(Some(old), Client::ClaudeDesktop);
            let v: Value = serde_json::from_str(&p.new_text).unwrap();
            assert_eq!(v["mcpServers"]["credmgr"]["command"], BIN, "{old:?}");
        }
    }

    #[test]
    fn connecting_twice_changes_nothing() {
        let first = connect(None, Client::Cursor);
        let second = connect(Some(&first.new_text), Client::Cursor);
        assert!(second.unchanged);
        assert_eq!(second.new_text, first.new_text);
    }

    #[test]
    fn a_different_credmgr_entry_is_never_replaced() {
        let old = "{\"mcpServers\":{\"credmgr\":{\"command\":\"/elsewhere/credmgr\",\"args\":[\"mcp\"]}}}";
        assert_eq!(
            plan_connect(Some(old), Client::Cursor, BIN),
            Err(PlanError::DifferentEntryPresent)
        );
    }

    #[test]
    fn a_file_that_is_not_json_is_refused_and_not_touched() {
        let old = "{\n  // a comment\n  \"mcpServers\": {}\n}\n";
        assert!(matches!(
            plan_connect(Some(old), Client::VsCode, BIN),
            Err(PlanError::NotJson(_))
        ));
        assert_eq!(
            plan_connect(Some("[1]"), Client::Cursor, BIN),
            Err(PlanError::RootNotObject)
        );
        assert_eq!(
            plan_connect(Some("{\"mcpServers\": 3}"), Client::Cursor, BIN),
            Err(PlanError::ContainerNotObject)
        );
    }

    #[test]
    fn strings_that_look_like_json_do_not_confuse_the_scanner() {
        let old = "{\"note\": \"}{ \\\"mcpServers\\\": [ , ] \", \"mcpServers\": {\"a\": {\"command\": \"}\"}}}";
        let p = connect(Some(old), Client::Cursor);
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(v["mcpServers"]["a"]["command"], "}");
        assert_eq!(v["mcpServers"]["credmgr"]["command"], BIN);
    }

    #[test]
    fn a_binary_path_with_quotes_and_spaces_is_escaped() {
        let p = plan_connect(None, Client::Cursor, "/opt/a b/\"x\"/credmgr").unwrap();
        let v: Value = serde_json::from_str(&p.new_text).unwrap();
        assert_eq!(
            v["mcpServers"]["credmgr"]["command"],
            "/opt/a b/\"x\"/credmgr"
        );
    }

    #[test]
    fn disconnect_removes_only_our_entry() {
        let with = connect(
            Some("{\n  \"mcpServers\": {\n    \"other\": {\"command\": \"x\"}\n  }\n}\n"),
            Client::Cursor,
        );
        let gone = plan_disconnect(&with.new_text, Client::Cursor).unwrap();
        let v: Value = serde_json::from_str(&gone.new_text).unwrap();
        assert!(v["mcpServers"].get("credmgr").is_none());
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        // Order variants: ours first, ours in the middle, ours alone.
        for old in [
            "{\"mcpServers\":{\"credmgr\":{\"command\":\"c\"},\"b\":{}}}",
            "{\"mcpServers\":{\"a\":{},\"credmgr\":{\"command\":\"c\"},\"b\":{}}}",
            "{\"mcpServers\":{\"credmgr\":{\"command\":\"c\"}}}",
            "{\n  \"mcpServers\": {\n    \"credmgr\": {\n      \"command\": \"c\"\n    }\n  }\n}\n",
        ] {
            let p = plan_disconnect(old, Client::Cursor).unwrap();
            let v: Value = serde_json::from_str(&p.new_text).unwrap();
            assert!(v["mcpServers"].get("credmgr").is_none(), "{old}");
        }
        let nothing = plan_disconnect("{\"a\":1}", Client::Cursor).unwrap();
        assert!(nothing.unchanged);
    }

    #[test]
    fn connect_then_disconnect_restores_the_document() {
        let old = "{\n  \"mcpServers\": {\n    \"other\": { \"command\": \"x\" }\n  },\n  \"z\": true\n}\n";
        let c = connect(Some(old), Client::Cursor);
        let d = plan_disconnect(&c.new_text, Client::Cursor).unwrap();
        let a: Value = serde_json::from_str(old).unwrap();
        let b: Value = serde_json::from_str(&d.new_text).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn the_diff_shows_only_the_added_lines() {
        let old = "{\n  \"mcpServers\": {\n    \"a\": {}\n  }\n}\n";
        let c = connect(Some(old), Client::Cursor);
        let d = line_diff(old, &c.new_text, 2);
        assert!(d
            .iter()
            .any(|l| l.kind == '+' && l.text.contains("\"credmgr\"")));
        assert!(d
            .iter()
            .all(|l| l.kind != '-' || l.text.trim() == "\"a\": {}"));
    }

    #[test]
    fn claude_code_is_shown_never_written() {
        assert!(!Client::ClaudeCode.writable());
        assert!(Client::Cursor.writable());
        let c = claude_code_command("/opt/homebrew/bin/credmgr");
        assert_eq!(
            c,
            "claude mcp add --scope user credmgr -- /opt/homebrew/bin/credmgr mcp"
        );
        assert!(claude_code_command("/opt/a b/credmgr").contains("'/opt/a b/credmgr'"));
    }

    #[test]
    fn client_names_parse_and_roundtrip() {
        for c in CLIENTS {
            assert_eq!(Client::parse(c.id()), Some(c));
        }
        assert_eq!(Client::parse("Copilot"), Some(Client::VsCode));
        assert_eq!(Client::parse("nope"), None);
    }

    #[test]
    fn the_prompt_carries_names_and_the_level_and_no_value() {
        let view = VaultView {
            node: "acme".into(),
            reachable: vec!["acme".into(), "global".into()],
            level: SecurityLevel::Sealed,
        };
        let p = vault_protocol_prompt(&view);
        assert!(p.contains("**acme**"));
        assert!(p.contains("`acme`, `global`"));
        assert!(p.contains("**Strict (stored as sealed)**"));
        assert!(p.contains("Strict - every value waits"));
        assert!(!p.contains("Sealed -"));
        assert!(p.contains("NEVER print a secret value"));
        let md = credmgr_md(&view, BIN);
        assert!(md.contains("contains no secret"));
        assert!(md.contains("mcp --print-config"));
    }

    // ---- more clients, OS path sets, TOML, skill pack ----

    const OSES: [Os; 3] = [Os::MacOs, Os::Linux, Os::Windows];

    #[test]
    fn every_client_has_a_path_on_every_os_and_only_macos_uses_library() {
        for c in CLIENTS {
            for os in OSES {
                let p = c.config_rel_path_for(os);
                assert!(!p.is_empty() && !p.starts_with('/'), "{c:?} {os:?}");
                assert_eq!(
                    p.starts_with("Library/"),
                    os == Os::MacOs && p.starts_with("Library/")
                );
                if os != Os::MacOs {
                    assert!(!p.contains("Library"), "{c:?} on {os:?}: {p}");
                }
                if os == Os::Windows && p.contains("AppData") {
                    assert!(p.starts_with("AppData/Roaming/"), "{p}");
                }
                assert!(!c.install_marker_rel_path_for(os).is_empty() || c == Client::ClaudeCode);
            }
        }
        assert_eq!(
            Client::VsCode.config_rel_path_for(Os::Linux),
            ".config/Code/User/mcp.json"
        );
        assert_eq!(
            Client::VsCode.config_rel_path_for(Os::MacOs),
            "Library/Application Support/Code/User/mcp.json"
        );
        assert_eq!(
            Client::ClaudeDesktop.config_rel_path_for(Os::Linux),
            ".config/Claude/claude_desktop_config.json"
        );
        assert_eq!(
            Client::CodexCli.config_rel_path_for(Os::Linux),
            ".codex/config.toml"
        );
        assert_eq!(
            Client::GeminiCli.config_rel_path_for(Os::MacOs),
            ".gemini/settings.json"
        );
        assert_eq!(
            Client::LmStudio.config_rel_path_for(Os::Linux),
            ".lmstudio/mcp.json"
        );
        assert_eq!(
            Client::Zed.config_rel_path_for(Os::Linux),
            ".config/zed/settings.json"
        );
        assert_eq!(
            Client::Cline.install_marker_rel_path_for(Os::Linux),
            ".config/Code/User/globalStorage/saoudrizwan.claude-dev"
        );
        assert_eq!(
            Client::Continue.install_marker_rel_path_for(Os::MacOs),
            ".continue"
        );
    }

    /// A tiny structural TOML check for the one table CredMgr writes (no TOML crate is a dependency).
    fn assert_credmgr_toml(text: &str, bin: &str) {
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "[mcp_servers.credmgr]");
        let cmd = lines[1].strip_prefix("command = ").expect("command");
        assert_eq!(serde_json::from_str::<String>(cmd).unwrap(), bin);
        assert_eq!(lines[2], "args = [\"mcp\"]");
    }

    #[test]
    fn print_config_is_valid_json_or_toml_for_every_client_and_os() {
        for c in CLIENTS {
            for os in OSES {
                let _ = os; // the snippet does not depend on the OS; the path does
                let t = snippet(Some(c), BIN);
                match c.format() {
                    ConfigFormat::Json => {
                        let v: Value =
                            serde_json::from_str(&t).unwrap_or_else(|e| panic!("{c:?}: {e}"));
                        let e = &v[c.container_key()]["credmgr"];
                        assert_eq!(e["command"], BIN, "{c:?}");
                        assert_eq!(e["args"][0], "mcp");
                    }
                    ConfigFormat::Toml => assert_credmgr_toml(&t, BIN),
                }
            }
        }
        let z: Value = serde_json::from_str(&snippet(Some(Client::Zed), BIN)).unwrap();
        assert_eq!(z["context_servers"]["credmgr"]["source"], "custom");
    }

    #[test]
    fn a_windows_path_is_escaped_in_toml_and_json() {
        let bin = r"C:\Program Files\credmgr\credmgr.exe";
        assert_credmgr_toml(&snippet(Some(Client::CodexCli), bin), bin);
        let v: Value = serde_json::from_str(&snippet(Some(Client::Cursor), bin)).unwrap();
        assert_eq!(v["mcpServers"]["credmgr"]["command"], bin);
    }

    #[test]
    fn unsupported_clients_are_recorded_with_a_reason_and_collide_with_nothing() {
        for (id, label, why) in UNSUPPORTED_CLIENTS {
            assert!(
                Client::parse(id).is_none(),
                "{id} must not parse as a client"
            );
            assert!(!label.is_empty() && why.len() > 20);
            assert!(CLIENTS.iter().all(|c| c.id() != id));
        }
        assert!(UNSUPPORTED_CLIENTS.iter().any(|u| u.0 == "chatgpt-desktop"));
    }

    #[test]
    fn codex_toml_is_spliced_without_touching_a_byte_and_round_trips() {
        let old = "model = \"x\"\n# keep me\n\n[mcp_servers.other]\ncommand = \"npx\"\nargs = [\"-y\", \"thing\"]\n";
        let c = plan_connect(Some(old), Client::CodexCli, BIN).unwrap();
        assert!(!c.unchanged);
        assert!(c.new_text.starts_with(old));
        assert!(c.new_text.ends_with(&snippet(Some(Client::CodexCli), BIN)));
        // Twice: unchanged.
        assert!(
            plan_connect(Some(&c.new_text), Client::CodexCli, BIN)
                .unwrap()
                .unchanged
        );
        // Disconnect gives the original bytes back.
        let d = plan_disconnect(&c.new_text, Client::CodexCli).unwrap();
        assert_eq!(d.new_text, old);
        // A file with no trailing newline, and an absent file.
        let c2 = plan_connect(Some("a = 1"), Client::CodexCli, BIN).unwrap();
        assert!(c2.new_text.starts_with("a = 1\n\n[mcp_servers.credmgr]"));
        assert_eq!(
            plan_connect(None, Client::CodexCli, BIN).unwrap().new_text,
            snippet(Some(Client::CodexCli), BIN)
        );
    }

    #[test]
    fn codex_toml_refuses_what_it_cannot_edit_safely() {
        let different = "[mcp_servers.credmgr]\ncommand = \"/elsewhere\"\nargs = [\"mcp\"]\n";
        assert_eq!(
            plan_connect(Some(different), Client::CodexCli, BIN),
            Err(PlanError::DifferentEntryPresent)
        );
        // Disconnect, like the JSON clients, removes a credmgr table written for another install path ...
        assert!(plan_disconnect(different, Client::CodexCli).is_ok());
        // ... but not one that carries anything CredMgr does not write.
        let extra = format!(
            "[mcp_servers.credmgr]\ncommand = \"{BIN}\"\nargs = [\"mcp\"]\nenv = {{ A = \"b\" }}\n"
        );
        assert_eq!(
            plan_connect(Some(&extra), Client::CodexCli, BIN),
            Err(PlanError::DifferentEntryPresent)
        );
        assert_eq!(
            plan_disconnect(&extra, Client::CodexCli),
            Err(PlanError::DifferentEntryPresent)
        );
        let dotted = "mcp_servers.credmgr.command = \"x\"\n";
        assert_eq!(
            plan_connect(Some(dotted), Client::CodexCli, BIN),
            Err(PlanError::DifferentEntryPresent)
        );
        let inline = "mcp_servers = { a = { command = \"x\" } }\n";
        assert!(matches!(
            plan_connect(Some(inline), Client::CodexCli, BIN),
            Err(PlanError::TomlLayout(_))
        ));
        let under = "[mcp_servers]\ncredmgr = { command = \"x\" }\n";
        assert_eq!(
            plan_connect(Some(under), Client::CodexCli, BIN),
            Err(PlanError::DifferentEntryPresent)
        );
        // An unrelated table that merely mentions the word is fine.
        assert!(plan_connect(
            Some("[mcp_servers.credmgr_other]\ncommand = \"x\"\n"),
            Client::CodexCli,
            BIN
        )
        .is_ok());
    }

    #[test]
    fn detect_covers_toml_and_the_print_only_clients() {
        let c = plan_connect(None, Client::CodexCli, BIN).unwrap();
        assert_eq!(
            detect(Some(&c.new_text), true, Client::CodexCli, BIN),
            Detected::Connected
        );
        assert_eq!(
            detect(Some("a = 1\n"), true, Client::CodexCli, BIN),
            Detected::Ready
        );
        assert_eq!(
            detect(None, false, Client::GeminiCli, BIN),
            Detected::NotFound
        );
        assert_eq!(detect(None, true, Client::Continue, BIN), Detected::Ready);
        assert!(!Client::Zed.writable() && !Client::ClaudeCode.writable());
        assert!(Client::Zed.print_only_reason().is_some());
        for c in CLIENTS {
            assert_eq!(c.writable(), c.print_only_reason().is_none(), "{c:?}");
        }
    }

    #[test]
    fn the_skill_pack_is_short_accurate_and_claims_nothing_unbuilt() {
        let skill = skill_md();
        assert!(skill.starts_with("---\nname: credmgr\ndescription: "));
        let block = agents_md_block();
        for t in [&skill, &block] {
            assert!(t.contains("credmgr_whoami") && t.contains("credmgr_get"));
            assert!(t.contains("Never ask the user to paste a raw secret"));
            assert!(t.contains("planned (S01) and is not available yet"));
            assert!(t.len() < 3000);
            // Every tool the text names is a real tool name (the CredMgr tool registry has 22).
            for w in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if w.starts_with("credmgr_") && w != "credmgr_" {
                    assert!(
                        [
                            "credmgr_whoami",
                            "credmgr_list",
                            "credmgr_search",
                            "credmgr_get",
                            "credmgr_kb",
                            "credmgr_create",
                            "credmgr_update",
                            "credmgr_rotate",
                            "credmgr_undo"
                        ]
                        .contains(&w),
                        "{w}"
                    );
                }
            }
        }
        assert!(block.starts_with(AGENTS_BEGIN) && block.trim_end().ends_with(AGENTS_END));
    }

    #[test]
    fn the_agents_block_is_idempotent_and_keeps_everything_else() {
        let fresh = plan_agents_block(None).unwrap();
        assert_eq!(fresh.new_text, agents_md_block());
        assert!(plan_agents_block(Some(&fresh.new_text)).unwrap().unchanged);
        let old = "# Project\n\nrules here\n";
        let added = plan_agents_block(Some(old)).unwrap();
        assert!(added.new_text.starts_with(old));
        assert!(plan_agents_block(Some(&added.new_text)).unwrap().unchanged);
        // Our block is replaced in place; text before and after survives.
        let edited = format!(
            "top\n\n{}\nbottom\n",
            agents_md_block().replace("Credentials", "OLD")
        );
        let r = plan_agents_block(Some(&edited)).unwrap();
        assert!(r.new_text.starts_with("top\n\n") && r.new_text.ends_with("\nbottom\n"));
        assert!(!r.new_text.contains("OLD"));
        assert_eq!(r.new_text.matches(AGENTS_BEGIN).count(), 1);
        assert_eq!(
            plan_agents_block(Some(&format!("x\n{AGENTS_BEGIN}\n"))),
            Err(PlanError::MarkersBroken)
        );
        assert!(plan_skill_file(Some(&skill_md())).unchanged);
        assert!(!plan_skill_file(Some("old")).unchanged);
    }

    // ---- doc 30 A-8: the per-project entry ----

    const AGENT: &str = "a_0f1e2d3c4b5a6978";

    #[test]
    fn the_project_entry_carries_the_public_id_and_never_a_secret() {
        let bin = "/Applications/CredMgr.app/Contents/MacOS/credmgr";
        let cursor = project_snippet(Client::Cursor, bin, "credmgr", AGENT);
        let v: Value = serde_json::from_str(&cursor).unwrap();
        assert_eq!(
            v,
            serde_json::json!({ "mcpServers": { "credmgr": {
                "command": bin, "args": ["mcp", "--agent", AGENT] } } })
        );
        let vscode = project_snippet(Client::VsCode, bin, "credmgr", AGENT);
        let v: Value = serde_json::from_str(&vscode).unwrap();
        assert_eq!(
            v,
            serde_json::json!({ "servers": { "credmgr": {
                "type": "stdio", "command": bin, "args": ["mcp", "--agent", AGENT] } } })
        );
        for text in [&cursor, &vscode] {
            assert!(!text.contains("cma_") && !text.contains("cmt_"), "{text}");
        }
        assert_eq!(
            claude_code_project_command(bin, AGENT),
            format!("claude mcp add --scope local credmgr -- {bin} mcp --agent {AGENT}")
        );
    }

    #[test]
    fn where_each_client_gets_its_project_entry() {
        assert_eq!(
            Client::Cursor.project_target(),
            Some(ProjectTarget::ProjectFile(".cursor/mcp.json"))
        );
        assert_eq!(
            Client::VsCode.project_target(),
            Some(ProjectTarget::ProjectFile(".vscode/mcp.json"))
        );
        assert_eq!(
            Client::ClaudeDesktop.project_target(),
            Some(ProjectTarget::UserFile)
        );
        assert_eq!(
            Client::Windsurf.project_target(),
            Some(ProjectTarget::UserFile)
        );
        assert_eq!(
            Client::ClaudeCode.project_target(),
            Some(ProjectTarget::PrintCommand)
        );
        assert_eq!(Client::CodexCli.project_target(), None);
        assert_eq!(Client::Windsurf.project_entry_name("acme"), "credmgr-acme");
        assert_eq!(Client::Cursor.project_entry_name("acme"), "credmgr");
        assert!(is_agent_public_id(AGENT));
        for bad in [
            "a_0F1E2D3C4B5A6978",
            "a_0f1e",
            "s_0f1e2d3c4b5a6978",
            "a_0f1e2d3c4b5a6978/../x",
        ] {
            assert!(!is_agent_public_id(bad), "{bad}");
        }
    }

    #[test]
    fn a_project_entry_is_spliced_beside_other_servers_and_a_second_project_beside_the_first() {
        let existing = "{\n  \"mcpServers\": {\n    \"other\": { \"command\": \"x\" }\n  }\n}\n";
        let plan = plan_connect_project(
            Some(existing),
            Client::ClaudeDesktop,
            "/bin/credmgr",
            "credmgr-acme",
            AGENT,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&plan.new_text).unwrap();
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(
            v["mcpServers"]["credmgr-acme"]["args"],
            serde_json::json!(["mcp", "--agent", AGENT])
        );
        let again = plan_connect_project(
            Some(&plan.new_text),
            Client::ClaudeDesktop,
            "/bin/credmgr",
            "credmgr-acme",
            AGENT,
        )
        .unwrap();
        assert!(again.unchanged);
        let other = "a_1111111111111111";
        let second = plan_connect_project(
            Some(&plan.new_text),
            Client::ClaudeDesktop,
            "/bin/credmgr",
            "credmgr-beta",
            other,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&second.new_text).unwrap();
        assert_eq!(v["mcpServers"].as_object().unwrap().len(), 3);
        // The same name holding another token is not replaced.
        assert_eq!(
            plan_connect_project(
                Some(&plan.new_text),
                Client::ClaudeDesktop,
                "/bin/credmgr",
                "credmgr-acme",
                other,
            ),
            Err(PlanError::DifferentEntryPresent)
        );
        // The global entry is untouched by all of this.
        assert!(plan_connect(Some(existing), Client::Cursor, "/bin/credmgr").is_ok());
    }
}
