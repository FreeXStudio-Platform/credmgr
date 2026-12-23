//! `audit/YYYY-MM.log` — append-only, `0600`, one JSON object per line,
//! hash-chained. See `docs/03_DATA_MODEL.md §9`.
//!
//! **Never recorded:** any value, any field label, any note content. A
//! record names the entry and the decision, never the secret — callers of
//! [`append`] are trusted not to pass a secret into `detail`; this module
//! has no way to check that mechanically, so it isn't the enforcement
//! point, just the thing whose contract that trust exists for.
//!
//! Each line's `prev` is the sha256 of the previous line's raw bytes — a
//! removed or edited line changes the hash the *next* line's `prev` must
//! equal, so an edit anywhere but the final line is caught by
//! [`verify`]'s chain walk alone. Catching truncation (or editing) of the
//! *last* line needs something outside the file to anchor against: an
//! HMAC'd `<year-month>.tip` sidecar recording the expected line count and
//! final hash, updated on every [`append`] — the same "unencrypted must not
//! mean unprotected" pattern as the registry/manifest pair (`04 §6a`).

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atomic;
use crate::error::{Result, StoreError};
use crate::hexutil;
use crate::paths::VaultPaths;

/// `prev` for the first record in a chain — 64 hex chars, the same length
/// as a real sha256 digest, but deliberately not the hash of anything.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const _: () = assert!(
    GENESIS_PREV.len() == 64,
    "GENESIS_PREV must be 64 hex chars, matching a real sha256 digest's encoded length"
);

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hexutil::encode(&hasher.finalize())
}

/// `now` (Unix epoch seconds) → the `"YYYY-MM"` this record belongs in, in
/// UTC — the `year_month` [`crate::paths::VaultPaths::audit_log`] needs to
/// pick which monthly log a caller appends to. Pure integer arithmetic
/// (Howard Hinnant's `civil_from_days`, public domain —
/// <http://howardhinnant.github.io/date_algorithms.html>) rather than a
/// `chrono`/`time` dependency: this workspace's dependency set is pinned
/// deliberately narrow (see `crates/core/Cargo.toml`'s own comments on the
/// edition2024/MSRV wall), and one caller needing "which month is this"
/// doesn't justify pulling one in.
pub fn year_month_for(now: i64) -> String {
    month_name(civil_month(now))
}

fn month_name((y, m): (i64, i64)) -> String {
    format!("{y:04}-{m:02}")
}

/// The UTC `(year, month)` of a unix time; see [`year_month_for`].
fn civil_month(now: i64) -> (i64, i64) {
    let days = now.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    /// `a_<12 hex chars>` — derived from `(year_month, position, prev)`
    /// rather than drawn from an RNG, so this crate does not need to depend
    /// on one just for this (the same "one caller doesn't justify a new
    /// dependency" reasoning `year_month_for`'s own doc comment gives for
    /// `chrono`). Unique in practice because `prev` already chains in every
    /// byte of everything appended before it.
    pub id: String,
    /// Unix epoch seconds — ADR-040.
    pub timestamp: i64,
    pub actor: String,
    pub action: String,
    pub node_id: Option<String>,
    /// ADR-055 — from `params.entry`, the same generic extraction
    /// `record_decision` already does for `node_id`/`params.node`.
    /// `#[serde(default)]` so a record written before this field existed
    /// (none ship in any vault, but the format must not assume that)
    /// deserialises as `None` rather than failing to parse.
    #[serde(default)]
    pub entry_id: Option<String>,
    pub decision: Option<String>,
    pub detail: Option<String>,
    /// ADR-055 — the op's own new manifest generation, copied from its
    /// success response (`result["generation"]`) when present. Purely
    /// additive: an op whose response has no `generation` leaves this
    /// `None`. `entry.undo` uses it to resolve which pre-rotate snapshot
    /// (`rotation_history`) an `entry.rotate` record's undo reads from.
    #[serde(default)]
    pub generation: Option<u64>,
    pub prev: String,
}

/// The fields a caller supplies; [`append`] fills in `timestamp` and `prev`.
#[derive(Debug, Clone, Default)]
pub struct NewEvent {
    pub actor: String,
    pub action: String,
    pub node_id: Option<String>,
    pub entry_id: Option<String>,
    pub decision: Option<String>,
    pub detail: Option<String>,
    pub generation: Option<u64>,
}

fn tip_path(log_path: &Path) -> PathBuf {
    log_path.with_extension("tip")
}

fn tip_label(year_month: &str) -> String {
    format!("audit-tip/{year_month}")
}

#[derive(Debug, Serialize, Deserialize)]
struct TipDoc {
    line_count: u64,
    last_hash: String,
    hmac: String,
}

fn json_err(path: &Path, source: serde_json::Error) -> StoreError {
    StoreError::Json {
        path: path.to_path_buf(),
        source,
    }
}

fn read_lines(path: &Path) -> Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = atomic::read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.lines().map(|l| l.to_string()).collect())
}

/// Serialises [`append`] within the process (ADR-175).
static APPEND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Append one record to `audit/<year_month>.log`, chaining it to the
/// current last line, then update and re-sign the `.tip` sidecar.
pub fn append(
    paths: &VaultPaths,
    root_key: &[u8; 32],
    year_month: &str,
    event: NewEvent,
    now: i64,
) -> Result<AuditRecord> {
    // One append at a time in this process. The broker serves every connection on its own thread and an append
    // is read-modify-write (log, then tip): two at once both chained to the same last line, one record was lost
    // and the tip was signed over the lost one, so `verify` failed for good (found 2026-11-27, ADR-175). A
    // poisoned lock is taken anyway: the guard protects no data of its own, only the ordering of file writes.
    // Across processes the vault lock (`flock`, ADR-076) already keeps a second broker out of the vault.
    let _serial = APPEND_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = paths.audit_log(year_month);
    let mut lines = read_lines(&path)?;

    let prev = match lines.last() {
        Some(last) => sha256_hex(last.as_bytes()),
        None => GENESIS_PREV.to_string(),
    };
    let id = format!(
        "a_{}",
        &sha256_hex(format!("{year_month}|{}|{prev}", lines.len()).as_bytes())[..12]
    );

    let record = AuditRecord {
        id,
        timestamp: now,
        actor: event.actor,
        action: event.action,
        node_id: event.node_id,
        entry_id: event.entry_id,
        decision: event.decision,
        detail: event.detail,
        generation: event.generation,
        prev,
    };
    let line = serde_json::to_string(&record).map_err(|e| json_err(&path, e))?;
    let line_hash = sha256_hex(line.as_bytes());
    lines.push(line);

    // K-9, ADR-156: decide before writing whether the log as it stands is the
    // one the tip signed. If it is not, the record is still written (the log
    // keeps recording) but the tip is left as it was, so `verify` keeps
    // reporting the damage instead of the next request signing over it.
    let may_sign = tip_vouches_for(
        root_key,
        year_month,
        &tip_path(&path),
        &lines[..lines.len() - 1],
    );

    let mut contents = lines.join("\n");
    contents.push('\n');
    atomic::write(&path, contents.as_bytes())?;

    if !may_sign {
        return Ok(record);
    }
    let tip = signed_tip(root_key, year_month, lines.len() as u64, line_hash);
    let tip_bytes = serde_json::to_vec(&tip).map_err(|e| json_err(&tip_path(&path), e))?;
    atomic::write(&tip_path(&path), &tip_bytes)?;

    Ok(record)
}

/// K-9, ADR-156: whether the month's tip, verified under `root_key`, vouches
/// for `lines` (the log as it stands before an append), so the append may sign
/// a new tip over it. It does when the tip names exactly these lines, or when
/// the log is one line ahead of the tip and that line chains to it: the trace
/// a crash (or a failed tip write) leaves between the log write and the tip
/// write of one append. A month with no lines and no tip is new. Anything else
/// (a shorter log, a missing or unparsable tip, a tip signed under another
/// key) does not vouch, and the tip is left for `verify` to report.
fn tip_vouches_for(
    root_key: &[u8; 32],
    year_month: &str,
    tip_file: &Path,
    lines: &[String],
) -> bool {
    let Ok(bytes) = atomic::read(tip_file) else {
        // No tip: a new month, or the first append of one crashed after its log write.
        return match lines {
            [] => !tip_file.exists(),
            [only] => serde_json::from_str::<AuditRecord>(only)
                .map(|r| r.prev == GENESIS_PREV)
                .unwrap_or(false),
            _ => false,
        };
    };
    let Ok(tip) = serde_json::from_slice::<TipDoc>(&bytes) else {
        return false;
    };
    let Some(tag) = hexutil::decode_32(&tip.hmac) else {
        return false;
    };
    let signed_bytes = format!("{}|{}", tip.line_count, tip.last_hash);
    if !credmgr_core::signing::verify(
        root_key,
        &tip_label(year_month),
        signed_bytes.as_bytes(),
        &tag,
    ) {
        return false;
    }
    let n = lines.len() as u64;
    let hash_at = |count: u64| -> Option<String> {
        let i = usize::try_from(count).ok()?.checked_sub(1)?;
        lines.get(i).map(|l| sha256_hex(l.as_bytes()))
    };
    if tip.line_count == n {
        return hash_at(n).as_deref() == Some(tip.last_hash.as_str());
    }
    if tip.line_count + 1 == n {
        let chained = lines
            .last()
            .and_then(|l| serde_json::from_str::<AuditRecord>(l).ok())
            .is_some_and(|r| r.prev == tip.last_hash);
        return chained && hash_at(tip.line_count).as_deref() == Some(tip.last_hash.as_str());
    }
    false
}

/// A tip sidecar for `line_count`/`last_hash`, signed under `root_key`.
fn signed_tip(root_key: &[u8; 32], year_month: &str, line_count: u64, last_hash: String) -> TipDoc {
    let signed_bytes = format!("{line_count}|{last_hash}");
    let tag =
        credmgr_core::signing::sign(root_key, &tip_label(year_month), signed_bytes.as_bytes());
    TipDoc {
        line_count,
        last_hash,
        hmac: hexutil::encode(&tag),
    }
}

/// Where `year_month`'s tip sidecar lives (ADR-076: root-key rotation stages
/// a re-signed copy at exactly this path).
pub fn tip_file(paths: &VaultPaths, year_month: &str) -> PathBuf {
    tip_path(&paths.audit_log(year_month))
}

/// Every month that has an audit log, oldest first.
pub fn year_months(paths: &VaultPaths) -> Result<Vec<String>> {
    let mut months = year_months_descending(paths)?;
    months.reverse();
    Ok(months)
}

/// The tip sidecar for `year_month` re-signed under `new_root`, **only if the
/// whole month verifies under `old_root` first** — the hash chain, the tip's
/// HMAC, and the tip's agreement with the log. Re-signing a log that already
/// fails verification would stamp a truncation or an edit as authentic, so a
/// month that does not verify is an `Err` and is left exactly as it is, so
/// *the rotation* does not hide the damage. It keeps failing verification
/// after later appends too: since ADR-156 (K-9) [`append`] signs a new tip only
/// when the old one vouches for the log as it stands. Returns the bytes to
/// write; touches nothing (ADR-076).
pub fn resigned_tip(
    paths: &VaultPaths,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    year_month: &str,
) -> Result<Vec<u8>> {
    verify(paths, old_root, year_month)?;
    let path = paths.audit_log(year_month);
    let tip_file = tip_path(&path);
    // `verify` is Ok for a log with neither lines nor a tip; there is nothing
    // to re-sign then, and reading the tip below says so.
    let tip: TipDoc =
        serde_json::from_slice(&atomic::read(&tip_file)?).map_err(|e| json_err(&tip_file, e))?;
    let resigned = signed_tip(new_root, year_month, tip.line_count, tip.last_hash);
    serde_json::to_vec(&resigned).map_err(|e| json_err(&tip_file, e))
}

/// Walk the chain from the first line to the last, verifying every `prev`
/// link, then check the result against the signed `.tip` sidecar to catch
/// truncation (or a tampered-and-not-re-signed final line) that an
/// internally-consistent-but-short chain wouldn't otherwise reveal. A log with
/// no lines whose tip is there was emptied; with neither, the month never was.
pub fn verify(paths: &VaultPaths, root_key: &[u8; 32], year_month: &str) -> Result<()> {
    walk_month(paths, root_key, year_month, &mut |_| {
        ControlFlow::Continue(())
    })
    .map(|_| ())
}

/// [`verify`], handing each record to `visit` on the way. `Break` from `visit` ends the walk there: nothing is then
/// known of the rest, and the tip is not looked at.
fn walk_month(
    paths: &VaultPaths,
    root_key: &[u8; 32],
    year_month: &str,
    visit: &mut dyn FnMut(&AuditRecord) -> ControlFlow<()>,
) -> Result<ControlFlow<()>> {
    let path = paths.audit_log(year_month);
    let (lines, tip_bytes) = {
        // An append writes the log and then its tip; read between the two, a healthy month would look cut.
        let _no_append = APPEND_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (read_lines(&path)?, atomic::read(&tip_path(&path)))
    };
    if lines.is_empty() {
        return if atomic::exists(&tip_path(&path)) {
            Err(StoreError::AuditChainBroken { path, at_line: 0 })
        } else {
            Ok(ControlFlow::Continue(()))
        };
    }

    let mut expected_prev = GENESIS_PREV.to_string();
    let mut last_hash = String::new();
    for (i, line) in lines.iter().enumerate() {
        let record: AuditRecord = serde_json::from_str(line).map_err(|e| json_err(&path, e))?;
        if record.prev != expected_prev {
            return Err(StoreError::AuditChainBroken {
                path: path.clone(),
                at_line: i,
            });
        }
        if visit(&record).is_break() {
            return Ok(ControlFlow::Break(()));
        }
        last_hash = sha256_hex(line.as_bytes());
        expected_prev.clone_from(&last_hash);
    }

    let tip: TipDoc =
        serde_json::from_slice(&tip_bytes?).map_err(|e| json_err(&tip_path(&path), e))?;
    let tag = hexutil::decode_32(&tip.hmac).ok_or_else(|| StoreError::AuditChainBroken {
        path: tip_path(&path),
        at_line: lines.len(),
    })?;
    let signed_bytes = format!("{}|{}", tip.line_count, tip.last_hash);
    if !credmgr_core::signing::verify(
        root_key,
        &tip_label(year_month),
        signed_bytes.as_bytes(),
        &tag,
    ) {
        return Err(StoreError::AuditChainBroken {
            path: tip_path(&path),
            at_line: lines.len(),
        });
    }

    if tip.line_count != lines.len() as u64 || tip.last_hash != last_hash {
        return Err(StoreError::AuditChainBroken {
            path,
            at_line: lines.len(),
        });
    }

    Ok(ControlFlow::Continue(()))
}

/// What [`walk_window`] can say about a stretch of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Every month is there and verifies: what the walk did not meet did not happen.
    Whole,
    /// A month is missing, empty, unreadable or does not verify: nothing may be concluded from what was not met.
    NotKnown,
    /// `visit` ended the walk.
    Stopped,
}

/// Whether the log is whole over the months from `from` to `to` (unix seconds, both included), newest month first, with
/// each record handed to `visit` on the way (ADR-194 point 6). The one test behind every claim that something was *not* used.
///
/// Months are not chained to each other, so a deleted month cannot be told from one in which nothing was recorded:
/// both are `NotKnown`. The month of `to` counts too: whoever asks has just signed in, which is a record.
/// A record is handed over before its month's tip is checked, so only `Whole` makes a conclusion safe.
pub fn walk_window(
    paths: &VaultPaths,
    root_key: &[u8; 32],
    from: i64,
    to: i64,
    visit: &mut dyn FnMut(&AuditRecord) -> ControlFlow<()>,
) -> Window {
    let first = civil_month(from);
    let mut month = civil_month(to);
    let mut months = Vec::new();
    while month >= first {
        let name = month_name(month);
        // The cheap question for every month before the first one is read.
        if !std::fs::metadata(paths.audit_log(&name)).is_ok_and(|m| m.len() > 0) {
            return Window::NotKnown;
        }
        months.push(name);
        month = match month {
            (y, 1) => (y - 1, 12),
            (y, m) => (y, m - 1),
        };
    }
    for name in &months {
        match walk_month(paths, root_key, name, visit) {
            Ok(ControlFlow::Continue(())) => {}
            Ok(ControlFlow::Break(())) => return Window::Stopped,
            Err(_) => return Window::NotKnown,
        }
    }
    Window::Whole
}

/// `audit/*.log`'s year-month filenames sorted descending — lexicographic
/// order on `YYYY-MM` is chronological order, so this is "most recent month
/// first" with no date parsing needed.
fn year_months_descending(paths: &VaultPaths) -> Result<Vec<String>> {
    let dir = paths.audit_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut months: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| StoreError::Io {
            path: dir.clone(),
            source: e,
        })?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".log"))
                .map(|s| s.to_string())
        })
        .collect();
    months.sort();
    months.reverse();
    Ok(months)
}

/// The last `limit` records across every monthly log, newest first —
/// walks months backwards so a caller near a month boundary still sees
/// contiguous history instead of an empty tail. Plaintext, like
/// `registry.json`: no `root_key` needed, so this reads correctly while the
/// vault is locked (`10_API_AND_MCP.md`'s "List / read metadata" row).
pub fn tail(paths: &VaultPaths, limit: usize) -> Result<Vec<AuditRecord>> {
    let mut out = Vec::new();
    for year_month in year_months_descending(paths)? {
        let path = paths.audit_log(&year_month);
        for line in read_lines(&path)?.iter().rev() {
            let record: AuditRecord = serde_json::from_str(line).map_err(|e| json_err(&path, e))?;
            out.push(record);
            if out.len() >= limit {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// Every record with `from <= timestamp < to`, oldest first (`audit.report`, ADR-134). Reads only the
/// monthly logs the period can touch. Plaintext, like [`tail`]: no root key needed.
pub fn range(paths: &VaultPaths, from: i64, to: i64) -> Result<Vec<AuditRecord>> {
    let first = year_month_for(from);
    let last = year_month_for(to.saturating_sub(1).max(from));
    let mut out = Vec::new();
    for year_month in year_months(paths)? {
        if year_month < first || year_month > last {
            continue;
        }
        let path = paths.audit_log(&year_month);
        for line in read_lines(&path)? {
            let record: AuditRecord =
                serde_json::from_str(&line).map_err(|e| json_err(&path, e))?;
            if record.timestamp >= from && record.timestamp < to {
                out.push(record);
            }
        }
    }
    Ok(out)
}

/// A single record by id, or `None` if no monthly log holds it. Linear scan
/// — there is no index, and a vault's own audit history is not large enough
/// to need one (`13_TEST_PLAN.md` scales this build against one owner's
/// vault, not a multi-tenant log store).
pub fn get(paths: &VaultPaths, id: &str) -> Result<Option<AuditRecord>> {
    for year_month in year_months_descending(paths)? {
        let path = paths.audit_log(&year_month);
        for line in read_lines(&path)? {
            let record: AuditRecord =
                serde_json::from_str(&line).map_err(|e| json_err(&path, e))?;
            if record.id == id {
                return Ok(Some(record));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(action: &str) -> NewEvent {
        NewEvent {
            actor: "cli".to_string(),
            action: action.to_string(),
            node_id: Some("a".to_string()),
            entry_id: None,
            decision: Some("allow".to_string()),
            detail: None,
            generation: None,
        }
    }

    /// Mid-month in 2026-`month`.
    fn at(month: i64) -> i64 {
        1_767_225_600 + (month - 1) * 30 * 86_400 + 15 * 86_400
    }

    /// Three records in each of 2026-03 .. 2026-06.
    fn four_months() -> (tempfile::TempDir, VaultPaths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        for month in 3..=6 {
            for i in 0..3 {
                let t = at(month) + i;
                append(&paths, &[5; 32], &year_month_for(t), ev("entry.reveal"), t).unwrap();
            }
        }
        (dir, paths)
    }

    fn window(paths: &VaultPaths, from: i64, to: i64) -> (Window, usize) {
        let mut seen = 0;
        let w = walk_window(paths, &[5; 32], from, to, &mut |_| {
            seen += 1;
            ControlFlow::Continue(())
        });
        (w, seen)
    }

    #[test]
    fn a_window_is_whole_only_when_every_month_of_it_is_there_and_verifies() {
        let (_d, paths) = four_months();
        assert_eq!(year_months(&paths).unwrap().len(), 4);
        assert_eq!(window(&paths, at(3), at(6)), (Window::Whole, 12));
        assert_eq!(window(&paths, at(4), at(5)), (Window::Whole, 6));
        assert_eq!(window(&paths, at(2), at(6)).0, Window::NotKnown);
        assert_eq!(window(&paths, at(3), at(7)).0, Window::NotKnown);
        let stopped = walk_window(&paths, &[5; 32], at(3), at(6), &mut |_| {
            ControlFlow::Break(())
        });
        assert_eq!(stopped, Window::Stopped);
        // Over a year's end.
        let (dec, jan) = (at(1) - 30 * 86_400, at(1));
        for t in [dec, jan] {
            append(&paths, &[5; 32], &year_month_for(t), ev("vault.unlock"), t).unwrap();
        }
        assert_eq!(window(&paths, dec, jan), (Window::Whole, 2));
    }

    #[test]
    fn a_log_that_was_cut_is_not_known() {
        type Cut = fn(&Path);
        let cuts: [(&str, Cut); 6] = [
            ("deleted", |log| std::fs::remove_file(log).unwrap()),
            ("emptied", |log| std::fs::write(log, b"").unwrap()),
            ("emptied, and its tip deleted", |log| {
                std::fs::write(log, b"").unwrap();
                std::fs::remove_file(tip_path(log)).unwrap();
            }),
            ("without its tip", |log| {
                std::fs::remove_file(tip_path(log)).unwrap();
            }),
            ("a line gone from the middle", |log| drop_line(log, 1)),
            ("the last line gone", |log| drop_line(log, 2)),
        ];
        for (label, cut) in cuts {
            let (_d, paths) = four_months();
            cut(&paths.audit_log("2026-05"));
            assert_eq!(window(&paths, at(3), at(6)).0, Window::NotKnown, "{label}");
            assert_eq!(window(&paths, at(6), at(6)).0, Window::Whole, "{label}");
        }
    }

    fn drop_line(log: &Path, n: usize) {
        let text = std::fs::read_to_string(log).unwrap();
        let kept: Vec<&str> = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != n)
            .map(|(_, l)| l)
            .collect();
        std::fs::write(log, kept.join("\n") + "\n").unwrap();
    }

    #[test]
    fn an_emptied_or_deleted_month_that_has_a_tip_does_not_verify() {
        let (_d, paths) = four_months();
        let log = paths.audit_log("2026-05");
        std::fs::write(&log, b"").unwrap();
        assert!(verify(&paths, &[5; 32], "2026-05").is_err());
        assert!(resigned_tip(&paths, &[5; 32], &[6; 32], "2026-05").is_err());
        std::fs::remove_file(&log).unwrap();
        assert!(verify(&paths, &[5; 32], "2026-05").is_err());
        verify(&paths, &[5; 32], "2026-08").expect("a month that never was");
    }

    #[test]
    fn chain_of_several_records_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        for i in 0..5 {
            append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
        }
        verify(&paths, &rk, "2026-08").unwrap();
    }

    /// The 2026-11-27 press found a live vault whose tip named a line the log no longer held: the broker serves
    /// each connection on its own thread, and two appends that read the same last line both wrote "line N", so
    /// one record was lost and the tip was left signed over the lost one - `verify` failed from then on.
    #[test]
    fn concurrent_appends_keep_every_record_and_a_verifying_tip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = std::sync::Arc::new(VaultPaths::new(dir.path().to_path_buf()));
        let rk = [5u8; 32];
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let paths = std::sync::Arc::clone(&paths);
                std::thread::spawn(move || {
                    for i in 0..25 {
                        append(
                            &paths,
                            &rk,
                            "2026-08",
                            ev("vault.status"),
                            1_700_000_000 + t * 100 + i,
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(
            read_lines(&paths.audit_log("2026-08")).unwrap().len(),
            200,
            "no record may be lost"
        );
        verify(&paths, &rk, "2026-08").unwrap();
    }

    #[test]
    fn empty_log_verifies_trivially() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        verify(&paths, &[5u8; 32], "2026-08").unwrap();
    }

    #[test]
    fn editing_a_middle_line_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        for i in 0..4 {
            append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
        }
        let path = paths.audit_log("2026-08");
        let mut lines = read_lines(&path).unwrap();
        let mut rec: AuditRecord = serde_json::from_str(&lines[1]).unwrap();
        rec.decision = Some("deny".to_string()); // tamper, prev unchanged
        lines[1] = serde_json::to_string(&rec).unwrap();
        let mut contents = lines.join("\n");
        contents.push('\n');
        atomic::write(&path, contents.as_bytes()).unwrap();

        let err = verify(&paths, &rk, "2026-08").unwrap_err();
        assert!(matches!(
            err,
            StoreError::AuditChainBroken { at_line: 2, .. }
        ));
    }

    #[test]
    fn truncating_the_tail_is_caught_by_the_tip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        for i in 0..4 {
            append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
        }
        let path = paths.audit_log("2026-08");
        let lines = read_lines(&path).unwrap();
        let truncated = lines[..2].join("\n") + "\n"; // drop the last two lines
        atomic::write(&path, truncated.as_bytes()).unwrap();

        // Internally consistent as a 2-line chain — only the tip catches this.
        let err = verify(&paths, &rk, "2026-08").unwrap_err();
        assert!(matches!(err, StoreError::AuditChainBroken { .. }));
    }

    #[test]
    fn a_truncated_tail_is_not_signed_over_by_the_next_append() {
        // K-9, ADR-156: the next request writes its record but leaves the tip.
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        for i in 0..4 {
            append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
        }
        let path = paths.audit_log("2026-08");
        let lines = read_lines(&path).unwrap();
        atomic::write(&path, (lines[..2].join("\n") + "\n").as_bytes()).unwrap();

        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_100).unwrap();
        assert_eq!(
            read_lines(&path).unwrap().len(),
            3,
            "the record is still written"
        );
        assert!(
            verify(&paths, &rk, "2026-08").is_err(),
            "and the damage still shows"
        );
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_101).unwrap();
        assert!(
            verify(&paths, &rk, "2026-08").is_err(),
            "however many requests follow"
        );

        // A whole month emptied out is not a new month either.
        atomic::write(&path, b"").unwrap();
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_102).unwrap();
        assert!(verify(&paths, &rk, "2026-08").is_err());
    }

    #[test]
    fn a_tip_one_line_behind_after_a_crash_is_signed_forward() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        for i in 0..3 {
            append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
        }
        let tip = tip_file(&paths, "2026-08");
        let tip_before = atomic::read(&tip).unwrap();
        append(&paths, &rk, "2026-08", ev("entry.reveal"), 1_700_000_010).unwrap();
        // The crash: the log write landed, the tip write did not.
        atomic::write(&tip, &tip_before).unwrap();
        assert!(verify(&paths, &rk, "2026-08").is_err());
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_011).unwrap();
        verify(&paths, &rk, "2026-08").expect("one line of lag is a crash, signed forward");

        // The first append of a month crashing before its tip.
        append(&paths, &rk, "2026-09", ev("entry.list"), 1_700_000_020).unwrap();
        std::fs::remove_file(tip_file(&paths, "2026-09")).unwrap();
        append(&paths, &rk, "2026-09", ev("entry.list"), 1_700_000_021).unwrap();
        verify(&paths, &rk, "2026-09").unwrap();

        // Two lines of lag are not a crash of one append.
        let tip_before = atomic::read(&tip).unwrap();
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_030).unwrap();
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_031).unwrap();
        atomic::write(&tip, &tip_before).unwrap();
        append(&paths, &rk, "2026-08", ev("entry.list"), 1_700_000_032).unwrap();
        assert!(verify(&paths, &rk, "2026-08").is_err());
    }

    #[test]
    fn a_tip_signed_under_another_key_is_not_signed_over() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        append(
            &paths,
            &[5u8; 32],
            "2026-08",
            ev("entry.reveal"),
            1_700_000_000,
        )
        .unwrap();
        append(
            &paths,
            &[6u8; 32],
            "2026-08",
            ev("entry.reveal"),
            1_700_000_001,
        )
        .unwrap();
        assert!(verify(&paths, &[6u8; 32], "2026-08").is_err());
    }

    #[test]
    fn tampered_tip_hmac_is_caught() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        append(&paths, &rk, "2026-08", ev("unlock"), 1_700_000_000).unwrap();

        let tip = tip_path(&paths.audit_log("2026-08"));
        let mut doc: TipDoc = serde_json::from_slice(&atomic::read(&tip).unwrap()).unwrap();
        doc.line_count = 99;
        atomic::write(&tip, &serde_json::to_vec(&doc).unwrap()).unwrap();

        let err = verify(&paths, &rk, "2026-08").unwrap_err();
        assert!(matches!(err, StoreError::AuditChainBroken { .. }));
    }

    #[test]
    fn year_month_for_matches_known_utc_dates() {
        // Ground truth from `date -u -r <epoch> +%Y-%m-%d`, not memory.
        for (epoch, expected) in [
            (0, "1970-01"),
            (946_684_800, "2000-01"),   // 2000-01-01
            (1_609_459_200, "2021-01"), // 2021-01-01
            (1_800_000_000, "2027-01"), // 2027-01-15
            (1_735_689_600, "2025-01"), // 2025-01-01
            (1_743_465_600, "2025-04"), // 2025-04-01
        ] {
            assert_eq!(year_month_for(epoch), expected, "epoch {epoch}");
        }
    }

    #[test]
    fn never_records_a_value_field_by_construction() {
        // `AuditRecord` has no field capable of holding a secret value —
        // `detail` is free text but this test documents the contract at
        // the type level: there is no `value`/`secret`/`fieldLabel` field
        // to accidentally populate.
        let rec = AuditRecord {
            id: "a_000000000000".into(),
            timestamp: 0,
            actor: "x".into(),
            action: "y".into(),
            node_id: None,
            entry_id: None,
            decision: None,
            detail: None,
            generation: None,
            prev: GENESIS_PREV.to_string(),
        };
        let v = serde_json::to_value(rec).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|s| s.as_str()).collect();
        assert_eq!(
            keys.iter().collect::<std::collections::HashSet<_>>(),
            [
                "id",
                "timestamp",
                "actor",
                "action",
                "nodeId",
                "entryId",
                "decision",
                "detail",
                "generation",
                "prev"
            ]
            .iter()
            .collect()
        );
    }

    #[test]
    fn appended_records_get_unique_non_empty_ids() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        let mut ids = std::collections::HashSet::new();
        for i in 0..5 {
            let rec = append(
                &paths,
                &rk,
                "2026-08",
                ev("entry.reveal"),
                1_700_000_000 + i,
            )
            .unwrap();
            assert!(rec.id.starts_with("a_"));
            assert!(ids.insert(rec.id), "ids must be unique");
        }
    }

    #[test]
    fn tail_returns_newest_first_and_respects_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        let mut appended = Vec::new();
        for i in 0..5 {
            appended.push(
                append(
                    &paths,
                    &rk,
                    "2026-08",
                    ev("entry.reveal"),
                    1_700_000_000 + i,
                )
                .unwrap(),
            );
        }
        let last_three = tail(&paths, 3).unwrap();
        assert_eq!(last_three.len(), 3);
        assert_eq!(
            last_three.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
            vec![
                appended[4].id.clone(),
                appended[3].id.clone(),
                appended[2].id.clone(),
            ],
            "newest first"
        );
    }

    #[test]
    fn tail_walks_backwards_across_a_month_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        let july = append(&paths, &rk, "2026-07", ev("vault.unlock"), 1_700_000_000).unwrap();
        let august = append(&paths, &rk, "2026-08", ev("entry.reveal"), 1_700_100_000).unwrap();
        let both = tail(&paths, 10).unwrap();
        assert_eq!(
            both.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
            vec![august.id, july.id],
            "August (later month) must come before July even though each log has only one line"
        );
    }

    #[test]
    fn tail_on_an_empty_vault_is_an_empty_list_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        assert_eq!(tail(&paths, 10).unwrap(), Vec::new());
    }

    #[test]
    fn get_finds_a_record_by_id_and_none_for_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::new(dir.path().to_path_buf());
        let rk = [5u8; 32];
        let rec = append(&paths, &rk, "2026-08", ev("entry.reveal"), 1_700_000_000).unwrap();
        let found = get(&paths, &rec.id).unwrap().expect("must find it");
        assert_eq!(found, rec);
        assert!(get(&paths, "a_does_not_exist").unwrap().is_none());
    }
}
