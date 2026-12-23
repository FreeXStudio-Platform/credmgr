//! ADR-193 and ADR-194 on the command line: `about`, `doctor --check`, `doctor --undo`, `backup --check`
//! and `audit usage` (`docs/37_BATCH2_BUILD_SPEC.md` §4). Each is a thin client of the broker; the only
//! thing decided here is how to say what it answered, and what it could not answer is said too.

use std::collections::HashMap;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use credmgr_paths::install;
use serde_json::{json, Value};

use super::quick_cmds::{self, ask_secret, shell_quote, utc_date};
use super::stable::with_second_factor_hint;
use super::{
    call, read_capped, read_stdin_value, reject_flags, resolve_name, take_bool_flag,
    take_bool_pair, take_flag_value, transport,
};

// ---- about -----------------------------------------------------------------

/// `credmgr about <name>` — what the owner wrote about an entry: shows it (`entry.get`), or changes it
/// (`entry.about_set`). The note is read from stdin, never argv.
pub(crate) fn cmd_about(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str = "usage: credmgr about <name> [--node <id>] [--description <text>] [--url <address>] \
         [--note-stdin] [--favourite | --no-favourite] [--clear description|url|note|favourite]... [--json]\n       \
         credmgr about <name> [--node <id>] --stdin-json [--json]";
    let as_json = take_bool_flag(&mut args, "--json");
    let note_stdin = take_bool_flag(&mut args, "--note-stdin");
    let stdin_json = take_bool_flag(&mut args, "--stdin-json");
    let favourite = take_bool_pair(&mut args, "--favourite", "--no-favourite")?;
    let node = take_flag_value(&mut args, "--node");
    let description = take_flag_value(&mut args, "--description");
    let url = take_flag_value(&mut args, "--url");
    let mut cleared = Vec::new();
    while let Some(field) = take_flag_value(&mut args, "--clear") {
        cleared.push(field);
    }
    reject_flags(&args, USAGE)?;
    let [name] = args.as_slice() else {
        return Err(USAGE.to_string());
    };

    let mut change = serde_json::Map::new();
    for field in &cleared {
        if !["description", "url", "note", "favourite"].contains(&field.as_str()) {
            return Err(format!(
                "--clear takes description, url, note or favourite, not '{field}'"
            ));
        }
        change.insert(field.clone(), Value::Null);
    }
    let set = [
        ("description", description.map(Value::String)),
        ("url", url.map(Value::String)),
        ("favourite", favourite.map(Value::Bool)),
    ];
    for (field, value) in set {
        let Some(value) = value else { continue };
        if change.insert(field.to_string(), value).is_some() {
            return Err(format!(
                "the {field} is both set and cleared; give one of the two"
            ));
        }
    }
    if note_stdin && change.contains_key("note") {
        return Err("the note is both set and cleared; give one of the two".to_string());
    }

    if stdin_json && (note_stdin || !change.is_empty()) {
        return Err(
            "--stdin-json is the whole change; give no other setter and no --clear".to_string(),
        );
    }

    let (node, entry) = resolve_name(name, node.as_deref())?;
    let meta = with_second_factor_hint(call("entry.get", json!({ "node": node, "entry": entry })))?;

    if change.is_empty() && !note_stdin && !stdin_json {
        if as_json {
            println!(
                "{}",
                json!({
                    "node": node, "entry": entry, "name": meta["name"],
                    "about": meta["about"],
                    "aboutUnreadable": meta["aboutUnreadable"] == true,
                })
            );
        } else {
            print_about(name, &meta);
        }
        return Ok(());
    }
    // Read only once the entry is known, so a mistyped name never swallows the note.
    if note_stdin {
        let note = read_stdin_value()?;
        if note.is_empty() {
            return Err(
                "--note-stdin read nothing; use --clear note to remove the note".to_string(),
            );
        }
        change.insert("note".to_string(), Value::String(note));
    }
    if stdin_json {
        change = about_from_stdin()?;
    }
    let generation = meta["generation"]
        .as_u64()
        .ok_or("the broker did not say the node's generation")?;
    let mut params = change;
    params.insert("node".into(), json!(node));
    params.insert("entry".into(), json!(entry));
    params.insert("generation".into(), json!(generation));
    let value = with_second_factor_hint(call("entry.about_set", Value::Object(params)))?;
    if as_json {
        println!("{value}");
    } else {
        print_about(name, &value);
    }
    Ok(())
}

/// `--stdin-json`: one object holding what to change, so no text is ever in argv. `null` clears, as on the wire. No
/// message repeats what was read.
fn about_from_stdin() -> Result<serde_json::Map<String, Value>, String> {
    const WANT: &str =
        "--stdin-json wants one JSON object with description, url, note and/or favourite";
    let text = read_capped(std::io::stdin(), 64 * 1024, "the JSON on stdin")?;
    let Ok(Value::Object(change)) = serde_json::from_str::<Value>(&text) else {
        return Err(WANT.to_string());
    };
    let known = ["description", "url", "note", "favourite"];
    if change.is_empty() || change.keys().any(|k| !known.contains(&k.as_str())) {
        return Err(WANT.to_string());
    }
    Ok(change)
}

/// The `about` part of an `entry.get` or `entry.about_set` answer.
fn print_about(name: &str, answer: &Value) {
    if answer["aboutUnreadable"] == true {
        println!("the descriptions of this project cannot be read, so it is not known what was written about {name}");
        return;
    }
    let about = &answer["about"];
    if about.is_null() {
        println!("this login is not shown what was written about {name}");
        return;
    }
    let mut any = false;
    for (key, label) in [("description", "description"), ("url", "url")] {
        if let Some(text) = about[key].as_str() {
            println!("{label}: {text}");
            any = true;
        }
    }
    if about["favourite"] == true {
        println!("favourite: yes");
        any = true;
    }
    if let Some(note) = about["note"].as_str() {
        println!("note:\n{note}");
        any = true;
    }
    if !any {
        println!("nothing is written about {name}");
    }
}

// ---- doctor --check --------------------------------------------------------

#[derive(Default)]
struct CheckUp {
    findings: Vec<Value>,
    /// `{part, id?, reason}` for everything that was not looked at.
    skipped: Vec<Value>,
    /// A whole part did not run.
    part_missing: bool,
    cut: Vec<String>,
    truncated: bool,
}

impl CheckUp {
    fn finding(&mut self, part: &str, id: &str, severity: &str, text: String) {
        self.findings
            .push(json!({ "part": part, "id": id, "severity": severity, "text": text }));
    }

    fn part_failed(&mut self, part: &str, error: &str) {
        self.part_missing = true;
        let reason = error.split([':', '\n']).next().unwrap_or(error);
        self.skipped
            .push(json!({ "part": part, "reason": reason.trim() }));
    }

    /// Findings the person has to act on; suggestions are not counted.
    fn attention(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f["severity"] != "info")
            .count()
    }

    fn exit_code(&self) -> u8 {
        if self.part_missing {
            2
        } else {
            u8::from(self.attention() > 0)
        }
    }

    fn answer(&self) -> String {
        match self.attention() {
            0 if self.part_missing => {
                "No problem found, but part of the check could not run".to_string()
            }
            0 if !self.skipped.is_empty() || self.truncated => {
                "No problem found in what was checked".to_string()
            }
            0 => "Everything is in order".to_string(),
            1 => "1 thing needs attention".to_string(),
            n => format!("{n} things need attention"),
        }
    }
}

/// `credmgr doctor --check` — the check-up (`docs/25_VAULT_HYGIENE.md` §7): the installation, the
/// integrity of the vault, and what is in it. Read-only. Exit 0 with nothing to act on, 1 otherwise,
/// 2 when a part could not run. The installation part needs no unlock.
pub(crate) fn cmd_doctor_check(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str = "usage: credmgr doctor --check [--json]";
    let as_json = take_bool_flag(&mut args, "--json");
    reject_flags(&args, USAGE)?;
    if !args.is_empty() {
        return Err(USAGE.to_string());
    }
    let mut report = CheckUp::default();
    check_installation(&mut report);
    check_integrity(&mut report);
    check_content(&mut report);
    if as_json {
        println!(
            "{}",
            json!({
                "answer": report.answer(),
                "attention": report.attention(),
                "findings": report.findings,
                "skipped": report.skipped,
                "truncated": report.truncated,
                "truncatedPhases": report.cut,
            })
        );
    } else {
        print!("{}", render_check(&report));
    }
    std::io::stdout().flush().ok();
    std::process::exit(i32::from(report.exit_code()));
}

/// How the service answers, timed. No login is sent: `vault.status` needs none, and a stale one would be
/// refused.
fn broker_answer() -> install::Broker {
    install::ask_the_service(|| {
        let response = transport::call("vault.status", None, json!({})).ok()?;
        let broker = &response["value"]["broker"];
        Some(broker["version"].as_str().map(|version| install::Build {
            version: version.to_string(),
            commit: broker["commit"].as_str().map(str::to_string),
        }))
    })
}

fn check_installation(report: &mut CheckUp) {
    let broker = broker_answer();
    let own = install::own_build(
        env!("CARGO_PKG_VERSION"),
        super::parse_build_stamp(super::BUILD_STAMP).map(|(c, _)| c),
        &broker,
    );
    let facts = install::read(
        &install::Places::of_this_program(),
        own,
        broker,
        SystemTime::now(),
    );
    let judged: Value = serde_json::from_str(&install::judge(&facts).to_json()).unwrap_or_default();
    for f in judged["findings"].as_array().into_iter().flatten() {
        let mut row = f.clone();
        row["part"] = json!("installation");
        report.findings.push(row);
    }
    for s in judged["skipped"].as_array().into_iter().flatten() {
        let mut row = s.clone();
        row["part"] = json!("installation");
        report.skipped.push(row);
    }
}

fn check_integrity(report: &mut CheckUp) {
    let value = match call("maintenance.doctor", json!({ "apply": false })) {
        Ok(value) => value,
        Err(e) => return report.part_failed("integrity", &e),
    };
    let node = |row: &Value| row["node"].as_str().unwrap_or("the vault").to_string();
    for (list, severity) in [("unfixable", "error"), ("warnings", "warn")] {
        for row in value[list].as_array().into_iter().flatten() {
            let mut text = format!("{}: {}", node(row), row["detail"].as_str().unwrap_or("?"));
            let id = if row["type"] == "about_unreadable" {
                text.push_str(&format!(
                    "\n         repair: restore a backup, or see `credmgr doctor --set-aside-memory {}`",
                    shell_quote(&node(row))
                ));
                "about_unreadable"
            } else {
                "integrity"
            };
            report.finding("integrity", id, severity, text);
        }
    }
    let fixes = value["fixes"].as_array().map_or(0, Vec::len);
    if fixes > 0 {
        report.finding(
            "integrity",
            "integrity",
            "warn",
            format!("{fixes} record(s) can be repaired: run `credmgr doctor`"),
        );
    }
    for row in value["findings"].as_array().into_iter().flatten() {
        if let Some(message) = row["message"].as_str() {
            report.finding("integrity", "session_lock", "info", message.to_string());
        }
    }
    let backup = &value["backup"];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if backup["count"].as_u64() == Some(0) {
        report.finding(
            "integrity",
            "backup_none",
            "warn",
            "there is no backup: run `credmgr backup`".to_string(),
        );
    } else if let Some(newest) = backup["newestAt"].as_i64() {
        if newest < now - 30 * 86_400 {
            report.finding(
                "integrity",
                "backup_old",
                "warn",
                format!(
                    "the newest backup is from {}: run `credmgr backup`",
                    utc_date(newest)
                ),
            );
        }
    }
}

/// `docs/25_VAULT_HYGIENE.md` §4's severity of each kind of finding.
fn severity_of(kind: &str) -> &'static str {
    match kind {
        "expired" => "error",
        "duplicate_value" | "misfiled" | "weak" | "placeholder" | "empty" | "expiring"
        | "unused_agent_token" => "warn",
        _ => "info",
    }
}

fn check_content(report: &mut CheckUp) {
    let value = match call("vault.doctor_scan", json!({})) {
        Ok(value) => value,
        Err(e) => return report.part_failed("content", &e),
    };
    for f in value["findings"].as_array().into_iter().flatten() {
        let kind = f["kind"].as_str().unwrap_or("?");
        report.finding("content", kind, severity_of(kind), quick_cmds::describe(f));
    }
    for s in value["skipped"].as_array().into_iter().flatten() {
        report.skipped.push(json!({
            "part": "content",
            "id": s["node"],
            "reason": s["reason"],
        }));
    }
    report.truncated = value["truncated"] == true;
    report.cut = quick_cmds::cut_phases(&value);
}

/// The answer first, then what was not looked at, then what to act on. Suggestions are only counted.
fn render_check(report: &CheckUp) -> String {
    let mut out = format!("{}\n", report.answer());
    for s in &report.skipped {
        let part = s["part"].as_str().unwrap_or("?");
        let what = s["id"]
            .as_str()
            .map(|id| format!("{part} {id}"))
            .unwrap_or_else(|| part.to_string());
        out.push_str(&format!(
            "  not checked: {what} ({})\n",
            s["reason"].as_str().unwrap_or("?")
        ));
    }
    if report.truncated {
        let which = if report.cut.is_empty() {
            "a limit was reached".to_string()
        } else {
            format!("cut short: {}", report.cut.join(", "))
        };
        out.push_str(&format!(
            "  the content check is partial ({which}); there may be more\n"
        ));
    }
    let mut suggestions = 0;
    for f in &report.findings {
        let severity = f["severity"].as_str().unwrap_or("?");
        if severity == "info" {
            suggestions += 1;
            continue;
        }
        out.push_str(&format!(
            "{severity:<6} {}\n",
            f["text"].as_str().unwrap_or("?")
        ));
        for item in f["items"].as_array().into_iter().flatten() {
            let note = item["note"]
                .as_str()
                .filter(|n| !n.is_empty())
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            out.push_str(&format!(
                "         {}{note}\n",
                item["path"].as_str().unwrap_or("?")
            ));
        }
        let repair = match f["repair"].as_str() {
            Some("permissions") => "remove the access of group and others (chmod go-rwx)",
            Some("leftovers") => "remove the files listed",
            Some("restart_service") => "restart the background service from the CredMgr app",
            Some("reinstall_service") => "reinstall the background service from the CredMgr app",
            _ => continue,
        };
        out.push_str(&format!("         repair: {repair}\n"));
    }
    if suggestions > 0 {
        out.push_str(&format!(
            "More suggestions ({suggestions}): credmgr doctor --check --json\n"
        ));
    }
    out
}

// ---- doctor --undo ---------------------------------------------------------

/// The plan that puts an applied plan back: ids only, readable by this user alone.
pub(crate) struct UndoFile {
    path: String,
    file: std::fs::File,
}

impl UndoFile {
    /// Creates it empty, before anything moves. An existing file is never written over.
    pub(crate) fn create(path: &str) -> Result<UndoFile, String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .map_err(|e| format!("cannot create the undo file '{path}': {e}; nothing was moved"))?;
        Ok(UndoFile {
            path: path.to_string(),
            file,
        })
    }

    fn write(&mut self, content: &Value) -> Result<(), String> {
        self.file
            .write_all(format!("{content}\n").as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|e| e.to_string())
    }

    /// The plan went out and no answer came: some of it may have been carried out. The file stays, holding what was
    /// asked for (it is not an undo plan, which only the broker's answer can give).
    pub(crate) fn keep_unanswered(mut self, asked: &[Value]) -> String {
        let note = self
            .write(&json!({ "unanswered": true, "asked": asked }))
            .map_or_else(
                |_| "is empty".to_string(),
                |()| "lists what was asked for".to_string(),
            );
        format!(
            "no answer came back, so some entries may have moved. See where each is with `credmgr doctor --scan` or \
             `credmgr list`, and move one back with `credmgr move`. '{}' was kept and {note}",
            self.path
        )
    }

    pub(crate) fn discard(self) {
        std::fs::remove_file(&self.path).ok();
    }

    /// Writes the moves the broker answered with; with none there is nothing to keep.
    pub(crate) fn keep(mut self, moves: &Value, as_json: bool) -> Result<(), String> {
        if moves.as_array().is_none_or(Vec::is_empty) {
            self.discard();
            return Ok(());
        }
        self.write(&json!({ "moves": moves })).map_err(|e| {
            format!(
                "the moves were made but the undo file '{}' could not be written: {e}",
                self.path
            )
        })?;
        let line = format!(
            "undo plan written to {path}: credmgr doctor --undo {path}",
            path = shell_quote(&self.path)
        );
        if as_json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
        Ok(())
    }
}

/// The moves of an undo file, each cut down to the four ids the op takes.
fn read_undo_moves(path: &str) -> Result<Vec<Value>, String> {
    let bad = || format!("'{path}' is not an undo plan written by `credmgr doctor --save-undo`");
    let file = std::fs::File::open(path).map_err(|e| format!("could not open '{path}': {e}"))?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(file, 1 << 20), &mut text)
        .map_err(|e| format!("could not read '{path}': {e}"))?;
    let plan: Value = serde_json::from_str(&text).map_err(|_| bad())?;
    let moves = plan["moves"]
        .as_array()
        .filter(|m| !m.is_empty())
        .ok_or_else(bad)?;
    moves
        .iter()
        .map(|m| {
            let id = |key: &str| m[key].as_str().ok_or_else(bad);
            Ok(json!({
                "node": id("node")?,
                "entry": id("entry")?,
                "to": id("to")?,
                "generation": m["generation"].as_u64().ok_or_else(bad)?,
            }))
        })
        .collect()
}

/// `credmgr doctor --undo <file>` — applies a saved undo plan, after asking.
pub(crate) fn cmd_doctor_undo(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str = "usage: credmgr doctor --undo <file> [--yes] [--json]";
    let as_json = take_bool_flag(&mut args, "--json");
    let yes = take_bool_flag(&mut args, "--yes");
    let file = take_flag_value(&mut args, "--undo").ok_or(USAGE)?;
    reject_flags(&args, USAGE)?;
    if !args.is_empty() {
        return Err(USAGE.to_string());
    }
    let moves = read_undo_moves(&file)?;
    let question = format!("Move {} entry(ies) back? [y/N] ", moves.len());
    if !yes && !super::ask_at_terminal(&question) {
        return Err(
            "nothing moved. Answer y at the prompt, or pass --yes to apply the plan without asking"
                .to_string(),
        );
    }
    let value = with_second_factor_hint(call("vault.doctor_apply", json!({ "moves": moves })))
        .map_err(|e| {
            if e.starts_with("conflict") {
                format!(
                    "{e}\n  a project changed since this plan was saved, so nothing moved. See where things stand with \
                     `credmgr doctor --scan`, then move back what is still to be moved:\n{}",
                    by_hand(&named(&moves))
                )
            } else {
                e
            }
        })?;
    if as_json {
        println!("{value}");
    } else {
        quick_cmds::print_applied(&value);
    }
    if value["complete"] == true {
        return Ok(());
    }
    let applied = value["applied"].as_array().map_or(&[][..], Vec::as_slice);
    let left = still_to_move(&moves, applied);
    let names = named(&left);
    let not_back: Vec<String> = names.iter().map(|(_, name)| shell_quote(name)).collect();
    // The file as it was can only be refused now (its projects have changed), so it is given what is left.
    let again = match replace_undo_file(&file, &left) {
        Ok(()) => format!(
            "clear what stopped it and run `credmgr doctor --undo {}` again (the file now holds only these), or move each by hand",
            shell_quote(&file)
        ),
        Err(e) => format!("{e}; move each by hand"),
    };
    Err(format!(
        "stopped: {}; {} move(s) not applied\n  not moved back: {}\n  to finish: {again}:\n{}",
        value["stopped"]["code"].as_str().unwrap_or("?"),
        left.len(),
        not_back.join(", "),
        by_hand(&names)
    ))
}

/// The moves a stopped plan did not make (the broker stops at the first that fails), each at the generation the moves
/// before it left its project at.
fn still_to_move(plan: &[Value], applied: &[Value]) -> Vec<Value> {
    let mut at: HashMap<&str, u64> = HashMap::new();
    for done in applied {
        for (node, generation) in [("from", "generation"), ("node", "toGeneration")] {
            if let (Some(node), Some(generation)) = (done[node].as_str(), done[generation].as_u64())
            {
                at.insert(node, generation);
            }
        }
    }
    plan.iter()
        .skip(applied.len())
        .map(|m| {
            let mut m = m.clone();
            if let Some(generation) = m["node"].as_str().and_then(|n| at.get(n)) {
                m["generation"] = json!(generation);
            }
            m
        })
        .collect()
}

/// Each move with its entry's name, asked of the source project; the id stands in where it cannot be read.
fn named(moves: &[Value]) -> Vec<(Value, String)> {
    let mut listed: HashMap<String, Value> = HashMap::new();
    moves
        .iter()
        .map(|m| {
            let node = m["node"].as_str().unwrap_or_default();
            let list = listed
                .entry(node.to_string())
                .or_insert_with(|| call("entry.list", json!({ "node": node })).unwrap_or_default());
            let at = list["ids"]
                .as_array()
                .and_then(|ids| ids.iter().position(|id| *id == m["entry"]));
            let name = at
                .and_then(|i| list["names"][i].as_str())
                .or_else(|| m["entry"].as_str())
                .unwrap_or("?");
            (m.clone(), name.to_string())
        })
        .collect()
}

/// One `credmgr move` for each, which asks for no generation and so works whatever has changed since.
fn by_hand(moves: &[(Value, String)]) -> String {
    moves
        .iter()
        .map(|(m, name)| {
            format!(
                "    credmgr move {} --node {} --to {}",
                shell_quote(name),
                shell_quote(m["node"].as_str().unwrap_or("?")),
                shell_quote(m["to"].as_str().unwrap_or("?")),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The undo file rewritten with what is left, through a new file beside it so a failure leaves the old one whole.
fn replace_undo_file(path: &str, moves: &[Value]) -> Result<(), String> {
    let next = format!("{path}.next");
    let written = UndoFile::create(&next)
        .and_then(|mut f| f.write(&json!({ "moves": moves })))
        .and_then(|()| std::fs::rename(&next, path).map_err(|e| e.to_string()));
    written.map_err(|e| format!("the undo file could not be rewritten ({e})"))
}

// ---- doctor --set-aside-memory ---------------------------------------------

/// `credmgr doctor --set-aside-memory <project>` — gives up a project's descriptions and notes that can no
/// longer be read (`maintenance.doctor {setAsideMemory}`). A dry run unless `--apply`. The broker renames the
/// files and deletes nothing, and makes no other repair in this mode: what else it found is only named.
pub(crate) fn cmd_doctor_set_aside(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str =
        "usage: credmgr doctor --set-aside-memory <project id> [--apply] [--json]  (a dry run without --apply)";
    let as_json = take_bool_flag(&mut args, "--json");
    let apply = take_bool_flag(&mut args, "--apply");
    let dry_run = take_bool_flag(&mut args, "--dry-run");
    let node = take_flag_value(&mut args, "--set-aside-memory").ok_or(USAGE)?;
    reject_flags(&args, USAGE)?;
    if !args.is_empty() || (apply && dry_run) {
        return Err(USAGE.to_string());
    }
    let value = with_second_factor_hint(call(
        "maintenance.doctor",
        json!({ "setAsideMemory": node, "apply": apply }),
    ))?;
    if as_json {
        println!("{value}");
        return Ok(());
    }
    for fix in value["fixes"].as_array().into_iter().flatten() {
        match fix["type"].as_str().unwrap_or("?") {
            "would-set-aside-memory" => println!(
                "dry run: the unreadable descriptions, notes, favourites and dismissed suggestions of {node} would be set aside \
                 and the project would start with empty ones. Nothing is deleted: the files are renamed to `.damaged`. \
                 Credentials are not touched. Add --apply to do it"
            ),
            "memory-set-aside" => {
                let files: Vec<&str> = fix["files"]
                    .as_array()
                    .map(|f| f.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                println!(
                    "set aside for {node}; nothing was deleted{}",
                    if files.is_empty() {
                        String::new()
                    } else {
                        format!(", kept as {}", files.join(", "))
                    }
                );
            }
            other => println!(
                "found, not part of this: {}: {other} (`credmgr doctor` repairs it)",
                fix["node"].as_str().unwrap_or("vault")
            ),
        }
    }
    Ok(())
}

// ---- backup --check --------------------------------------------------------

/// `credmgr backup --check [file]` — can this backup be restored (`maintenance.backup_check`)? The
/// passphrase is typed or piped, never an argument.
pub(crate) fn cmd_backup_check(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str = "usage: credmgr backup --check [<backup file name>] [--json]  (backup passphrase from the terminal or stdin)";
    let as_json = take_bool_flag(&mut args, "--json");
    reject_flags(&args, USAGE)?;
    let file = match args.as_slice() {
        [] => None,
        [file] => Some(file.clone()),
        _ => return Err(USAGE.to_string()),
    };
    // A path would be answered for a same-named file of CredMgr's own folders, which is not what was asked.
    if file.as_deref().is_some_and(|f| f.contains(['/', '\\'])) {
        return Err(
            "give the bare name of a backup (credmgr-backup-<digits>.enc): the check looks only in CredMgr's own backup folders"
                .to_string(),
        );
    }
    let passphrase = ask_secret("Backup passphrase")?;
    if passphrase.is_empty() {
        return Err("the backup passphrase is required".to_string());
    }
    let mut params = json!({ "passphrase": passphrase.as_str() });
    if let Some(file) = file {
        params["file"] = json!(file);
    }
    let value = with_second_factor_hint(call("maintenance.backup_check", params))?;
    let restorable = value["restorable"] == true;
    if as_json {
        println!("{value}");
    } else {
        // Says what was tried and no more (doc 37 §3.2): never "verified".
        let result = match (restorable, value["complete"] == false) {
            (true, false) => "this backup is complete and undamaged, and opens with this passphrase",
            (true, true) => {
                "this backup is undamaged and opens with this passphrase, but it is not a complete archive"
            }
            (false, _) => "this backup can NOT be restored",
        };
        println!(
            "{} ({}): {result}",
            value["file"].as_str().unwrap_or("?"),
            value["createdAt"]
                .as_i64()
                .map(utc_date)
                .unwrap_or_default(),
        );
        // What a restore would still go through with, and the person should know first.
        for warning in value["warnings"].as_array().into_iter().flatten() {
            println!("  warning: {}", warning.as_str().unwrap_or("?"));
        }
        println!(
            "  {} project(s), {} entries",
            value["projects"].as_u64().unwrap_or(0),
            value["entries"].as_u64().unwrap_or(0),
        );
        for problem in value["problems"].as_array().into_iter().flatten() {
            println!("  problem: {}", problem.as_str().unwrap_or("?"));
        }
        println!(
            "  a restore also asks for the vault passphrase of that day; neither it, the signatures nor the decryption of each entry was tried"
        );
    }
    if restorable {
        Ok(())
    } else {
        Err("this backup cannot be restored; make a new one with `credmgr backup`".to_string())
    }
}

// ---- audit usage -----------------------------------------------------------

/// `credmgr audit usage` — how often and when each entry was opened (`audit.report` with `usage`).
pub(crate) fn cmd_audit_usage(mut args: Vec<String>) -> Result<(), String> {
    const USAGE: &str = "usage: credmgr audit usage [--days N] [--json]";
    let as_json = take_bool_flag(&mut args, "--json");
    let days = take_flag_value(&mut args, "--days");
    reject_flags(&args, USAGE)?;
    if !args.is_empty() {
        return Err(USAGE.to_string());
    }
    let days: i64 = match days {
        None => 90,
        Some(d) => d
            .parse()
            .ok()
            .filter(|d| (1..=366).contains(d))
            .ok_or("--days is 1 to 366")?,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the system clock is before 1970".to_string())?
        .as_secs() as i64;
    let report = call(
        "audit.report",
        json!({ "from": now - days * 86_400, "to": now + 1, "usage": true }),
    )?;
    let mut usage = report["usage"].clone();
    if !usage.is_object() {
        return Err("the background service is older than this command; restart it".to_string());
    }
    // The answer carries ids; a project whose list this login cannot read keeps them.
    let mut names: HashMap<String, HashMap<String, String>> = HashMap::new();
    for row in usage["entries"].as_array_mut().into_iter().flatten() {
        let node = row["node"].as_str().unwrap_or_default().to_string();
        let of_node = names.entry(node.clone()).or_insert_with(|| {
            let list = call("entry.list", json!({ "node": node })).unwrap_or_default();
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            list["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .zip(list["names"].as_array().into_iter().flatten())
                .map(|(id, name)| (text(id), text(name)))
                .collect()
        });
        if let Some(name) = row["entry"].as_str().and_then(|id| of_node.get(id)) {
            row["name"] = json!(name);
        }
    }
    if as_json {
        println!("{usage}");
        return Ok(());
    }
    let since = usage["since"].as_i64().map(utc_date);
    let rows = usage["entries"].as_array().cloned().unwrap_or_default();
    if usage["truncated"] == true {
        println!(
            "the audit log does not cover all {days} days, or part of it failed its check{}: these counts are the least there were",
            since.as_deref().map(|d| format!(" (it starts {d})")).unwrap_or_default()
        );
    }
    if rows.is_empty() {
        println!("no use is on record in the last {days} days");
        return Ok(());
    }
    println!("uses\tlast used\tproject/entry");
    for r in rows {
        println!(
            "{}\t{}\t{}/{}",
            r["uses"].as_u64().unwrap_or(0),
            r["lastUsedAt"].as_i64().map(utc_date).unwrap_or_default(),
            r["node"].as_str().unwrap_or("?"),
            r["name"]
                .as_str()
                .or_else(|| r["entry"].as_str())
                .unwrap_or("?"),
        );
    }
    Ok(())
}
