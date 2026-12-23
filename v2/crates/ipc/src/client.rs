//! The client side (`docs/36_IPC_CRATE.md §4.5`). PR-1 moved the broker's start probe here; PR-3 adds
//! [`round_trip`] and the request-id helpers (F-3) for the CLI, the MCP server and the desktop shell. PR-6 adds
//! the request-newline check, the server check (IPC-9a, `trust.rs`), the write deadline and the reply cap (F-4).

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::endpoint::Endpoint;
use crate::error::IpcError;
use crate::framing::RESPONSE_LINE_MAX;
use crate::sys;
use crate::timed::{deadline, write_line, Timed};

/// Doc 36 §9 Q-4 (ADR-182): every client gives the broker 30 s to take a request.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How a client talks to the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOptions {
    /// `None`: wait for ever (the CLI and the MCP server, as before X03). The shell passes 30 s (its
    /// `READ_TIMEOUT`). A timeout means "no answer in time", never "it did not happen" (TO-1).
    pub read_timeout: Option<Duration>,
    /// X03 PR-6 (§9 Q-4): the deadline for writing the whole request; 30 s by default, for every client. A broker
    /// that does not take a request in 30 s is wedged; a request cut short is never valid JSON, so nothing
    /// half-runs.
    pub write_timeout: Option<Duration>,
    /// X03 PR-6 (§4.5.1): further executables accepted as the broker, beside the sibling `credmgrd` (and the app
    /// bundle's on macOS). The shell passes the one its launch agent starts; the CLI passes nothing.
    pub also_trust: Vec<PathBuf>,
}

impl Default for ClientOptions {
    /// No read timeout, a 30 s write deadline, nothing trusted beyond the defaults.
    fn default() -> ClientOptions {
        ClientOptions {
            read_timeout: None,
            write_timeout: Some(WRITE_TIMEOUT),
            also_trust: Vec::new(),
        }
    }
}

/// One round trip: connect, check the server, write `request_line` and a newline, read one reply line, close.
/// Checks nothing about the content: the caller builds and parses the JSON.
///
/// X03 PR-6: a `request_line` that holds a newline is refused before connecting ([`IpcError::NewlineInRequest`]),
/// so a caller can never frame two requests as one. After `connect` and before a byte is written, the listening
/// process must run as this owner from a trusted `credmgrd` (§4.5.1); otherwise [`IpcError::ForeignServer`], and
/// nothing is sent. The request is written under `write_timeout`, a deadline for the whole line.
///
/// The reply is read into a buffer that is wiped when dropped, and every buffer it outgrows is wiped too (F-5); no
/// other copy of it is kept here. It ends at the first newline, which it keeps; a reply cut off by the end of the
/// stream is returned as far as it got. End of stream before any byte is [`IpcError::Closed`]. A reply longer than
/// [`RESPONSE_LINE_MAX`] with its newline is [`IpcError::TooLarge`] (F-4).
pub fn round_trip(
    endpoint: &Endpoint,
    request_line: &[u8],
    opts: &ClientOptions,
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    if request_line.contains(&b'\n') {
        return Err(IpcError::NewlineInRequest);
    }
    let stream = sys::connect(&endpoint.0).map_err(|e| match e {
        IpcError::Io(e) => connect_error(e),
        other => other,
    })?;
    crate::trust::check_server(&stream, &opts.also_trust)?;
    sys::set_read_timeout(&stream, opts.read_timeout)?;
    let mut stream = Timed::new(stream);
    stream.write_deadline = deadline(opts.write_timeout);
    write_line(&mut stream, request_line)?;
    stream.write_deadline = None;
    let reply =
        read_reply(&mut stream, RESPONSE_LINE_MAX).map_err(|e| match opts.read_timeout {
            Some(limit)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                IpcError::TimedOut(limit)
            }
            _ => IpcError::Io(e),
        })?;
    let Some(reply) = reply else {
        return Err(IpcError::TooLarge {
            limit: RESPONSE_LINE_MAX,
        });
    };
    if reply.is_empty() {
        return Err(IpcError::Closed);
    }
    Ok(reply)
}

/// ENOENT and ECONNREFUSED say no broker is there; anything else is some other connect failure.
fn connect_error(e: io::Error) -> IpcError {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => IpcError::NotRunning(e),
        _ => IpcError::Connect(e),
    }
}

/// Reads up to and including the first newline, or to the end of the stream, from a stream nobody else reads.
/// `None` once more than `limit` bytes have come without a newline within them (F-4); what was read is wiped.
fn read_reply<R: Read>(stream: &mut R, limit: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut reply = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = match stream.read(&mut chunk[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(Some(reply));
        }
        let part = &chunk[..n];
        let (take, done) = match part.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (n, false),
        };
        if reply.len() + take > limit {
            return Ok(None);
        }
        extend_wiped(&mut reply, &part[..take]);
        if done {
            return Ok(Some(reply));
        }
    }
}

/// Appends `more`, moving to a larger buffer by hand when needed so the outgrown one is wiped rather than left to
/// the allocator (a plain `Vec` reallocation would leave the old bytes behind).
fn extend_wiped(buf: &mut Zeroizing<Vec<u8>>, more: &[u8]) {
    if buf.capacity() - buf.len() < more.len() {
        let wanted = (buf.len() + more.len())
            .max(buf.capacity().saturating_mul(2))
            .max(4096);
        let mut bigger = Zeroizing::new(Vec::with_capacity(wanted));
        bigger.extend_from_slice(buf);
        drop(std::mem::replace(buf, bigger));
    }
    buf.extend_from_slice(more);
}

/// Whether a broker serves `endpoint`: a connect succeeds — the same test the listener's bind uses (Review M4) —
/// or (X03 PR-6) `run/broker.lock` is held, by a broker that has not bound yet or is in rotation recovery. `Err` only for a mechanism this target lacks; callers treat `Err` as "refuse", never as
/// "not serving".
pub fn broker_is_serving(endpoint: &Endpoint) -> Result<bool, IpcError> {
    sys::broker_is_serving(&endpoint.0)
}

static NEXT_REQUEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// F-3: a request id, decimal, monotonic per process, from 1. Not a clock and not random: it only proves that a
/// reply belongs to the request that produced it.
pub fn next_request_id() -> String {
    NEXT_REQUEST_ID
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .to_string()
}

/// F-3: whether a reply whose `id` is `got` answers the request sent with `sent`. It must be the same id, or `"?"`,
/// which the broker sends with its answer to a request line it could not read (a real answer to this caller). The
/// caller extracts `got` from the JSON; the crate parses none.
pub fn check_echo(sent: &str, got: &str) -> bool {
    got == sent || got == "?"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_echo_refuses_a_foreign_id_and_accepts_question_mark() {
        assert!(check_echo("4", "4"));
        assert!(check_echo("4", "?"));
        assert!(!check_echo("4", "5"));
        assert!(!check_echo("4", ""));
        assert!(!check_echo("4", "4 "));
    }

    #[test]
    fn request_ids_are_decimal_and_increase() {
        let a: u64 = next_request_id().parse().unwrap();
        let b: u64 = next_request_id().parse().unwrap();
        assert!(a >= 1 && b > a);
    }

    fn read_all(r: &mut impl Read) -> Zeroizing<Vec<u8>> {
        read_reply(r, RESPONSE_LINE_MAX)
            .unwrap()
            .expect("under the cap")
    }

    #[test]
    fn a_reply_ends_at_its_first_newline_or_at_the_end_of_the_stream() {
        let mut two = io::Cursor::new(b"{\"id\":\"1\"}\nmore\n".to_vec());
        assert_eq!(read_all(&mut two).as_slice(), b"{\"id\":\"1\"}\n");
        let mut cut = io::Cursor::new(b"{\"id\"".to_vec());
        assert_eq!(read_all(&mut cut).as_slice(), b"{\"id\"");
        let mut empty = io::Cursor::new(Vec::new());
        assert!(read_all(&mut empty).is_empty());
        // A reply longer than one read and than the first buffer.
        let mut long = vec![b'x'; 50_000];
        long.push(b'\n');
        let got = read_all(&mut io::Cursor::new(long.clone()));
        assert_eq!(got.as_slice(), long.as_slice());
    }

    /// F-4 at its edge, with a small cap: a line of exactly `limit` bytes with its newline is read, one byte more
    /// is refused, and so is an unterminated reply that runs past the cap.
    #[test]
    fn the_reply_cap_counts_the_newline() {
        let limit = 20_000; // more than two 8 KiB reads
        let mut at = vec![b'x'; limit - 1];
        at.push(b'\n');
        let got = read_reply(&mut io::Cursor::new(at.clone()), limit).unwrap();
        assert_eq!(got.as_deref().map(Vec::as_slice), Some(at.as_slice()));
        let mut over = vec![b'x'; limit];
        over.push(b'\n');
        assert!(read_reply(&mut io::Cursor::new(over), limit)
            .unwrap()
            .is_none());
        assert!(read_reply(&mut io::repeat(b'x'), limit).unwrap().is_none());
    }

    /// F-4 (`docs/36_IPC_CRATE.md §7.7`): a reply over 256 MiB is refused, and the client stops reading at the cap
    /// instead of holding the rest. The stream would go on for ever: only the cap ends the read.
    #[test]
    fn a_reply_over_256_mib_is_refused() {
        assert_eq!(RESPONSE_LINE_MAX, 256 * 1024 * 1024);
        let mut endless = io::repeat(b'x');
        assert!(read_reply(&mut endless, RESPONSE_LINE_MAX)
            .unwrap()
            .is_none());
        let shown = IpcError::TooLarge {
            limit: RESPONSE_LINE_MAX,
        };
        assert_eq!(shown.code(), "too_large");
        assert_eq!(
            shown.to_string(),
            "credmgrd sent a reply larger than 256 MiB"
        );
    }

    /// The request-newline check (§4.5, §8.5): a line holding an LF is refused before any connect — here no
    /// broker listens, and the answer is still the newline, not "not running".
    #[test]
    fn a_request_line_with_a_newline_is_refused_before_connect() {
        let dir = tempfile::tempdir().unwrap();
        let Ok(endpoint) = Endpoint::for_vault_dir(dir.path()) else {
            return; // a target with no endpoint at all (Windows 2.0.0)
        };
        for line in [&b"{}\n{}"[..], b"{}\n", b"\n"] {
            let err = round_trip(&endpoint, line, &ClientOptions::default()).unwrap_err();
            assert!(matches!(err, IpcError::NewlineInRequest), "{err:?}");
            assert_eq!(err.code(), "newline_in_request");
        }
        let err = round_trip(&endpoint, b"{}", &ClientOptions::default()).unwrap_err();
        assert!(matches!(err, IpcError::NotRunning(_)), "{err:?}");
    }

    #[test]
    fn every_client_has_a_30_second_write_deadline_by_default() {
        let d = ClientOptions::default();
        assert_eq!(d.read_timeout, None);
        assert_eq!(d.write_timeout, Some(Duration::from_secs(30)));
        assert!(d.also_trust.is_empty());
    }

    /// X03 PR-6, measured before the server check is wired (`docs/36_IPC_CRATE.md §7.7`, §2.6 item 4, S-1): the
    /// credentials read on the *connecting* end of the socket are those of the process that listens — here a child
    /// process, so the answer cannot be this process's own by accident. Linux (`SO_PEERCRED`) is expected to pass.
    /// macOS (`LOCAL_PEERCRED` + `LOCAL_PEERPID`) is not measured in this pull request: this test is the measurement
    /// on a macOS runner, and if it fails there, §9 Q-6's accepted answer applies (the owner check alone on macOS
    /// until IPC-9) before the executable check may be relied on.
    #[cfg(unix)]
    #[test]
    fn the_client_end_reports_the_listening_process() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(crate::RUN_DIR)).unwrap();
        let mut server = crate::testchild::ChildServer::spawn(dir.path());
        let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
        let mut stream = sys::connect(&endpoint.0).unwrap();
        let (owner, pid) = sys::peer_credentials(&stream).unwrap();
        assert_eq!(
            crate::OwnerId(owner),
            crate::OwnerId::current().unwrap(),
            "the listener's owner"
        );
        assert_ne!(pid, std::process::id(), "not the connecting process");
        assert_eq!(pid, server.pid(), "the listening child's pid");
        // Asked and answered before the client goes: macOS no longer names a peer that has already hung up, so a
        // client that only connects and drops is `eof` or `refused` depending on who runs first.
        std::io::Write::write_all(&mut stream, b"{\"id\":\"1\"}\n").unwrap();
        let mut reply = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(&stream), &mut reply).unwrap();
        assert_eq!(reply, "{\"id\":\"1\",\"ok\":true}\n");
        assert_eq!(server.next_event(), "line");
    }
}
