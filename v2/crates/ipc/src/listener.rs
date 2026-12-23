//! The broker's listener (`docs/36_IPC_CRATE.md §4.4`): bind, accept, identify before any byte (I-1), the owner
//! gate (I-2), and one connection's request lines and replies, under the limits of §4.7 and §8.5 (X03 PR-6).

use std::io::{self, BufReader};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::endpoint::Endpoint;
use crate::error::IpcError;
use crate::framing::{read_line_capped, LineRead, REQUEST_LINE_MAX};
use crate::lock::BrokerLock;
use crate::owner::OwnerId;
use crate::peer::PeerIdentity;
use crate::process::SystemProcessTable;
use crate::sys;
use crate::timed::{deadline, write_line, Timed};

/// TO-2 (doc 28 Q-3, accepted): a request line not complete 10 minutes after the broker started to wait for it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Doc 36 §9 Q-2 (ADR-182): a reply not written in 60 s.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Doc 36 §9 Q-2 (ADR-182): connections accepted at once.
const MAX_CONNECTIONS: usize = 128;
/// Doc 36 §8.5: the pause before `accept` is tried again after running out of descriptors or memory.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Limits on the listener (`docs/36_IPC_CRATE.md §4.4`, §4.7, §8.5). [`ListenerOptions::default`] is the broker's
/// setting from X03 PR-6; [`ListenerOptions::unlimited`] is the setting before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerOptions {
    /// A connection that has not delivered one complete line within this time of starting to read it is closed
    /// (TO-2). A deadline per line, not a per-read timeout (§8.5): before each read the socket's timeout is set to
    /// what remains. The broker is not timed while it works on a request.
    pub idle_timeout: Option<Duration>,
    /// A reply that cannot be written within this time is dropped and the connection closed; a deadline for the
    /// whole reply, as for a line.
    pub write_timeout: Option<Duration>,
    /// At most this many accepted connections at once; at the limit, [`Listener::accept`] waits for one to close,
    /// and further clients queue in the kernel's backlog. `Some(0)` is refused.
    pub max_connections: Option<usize>,
}

impl ListenerOptions {
    /// PR-1's zero-change setting: no limit of any kind, as before X03 PR-6.
    pub fn unlimited() -> ListenerOptions {
        ListenerOptions {
            idle_timeout: None,
            write_timeout: None,
            max_connections: None,
        }
    }
}

/// The PR-6 setting: 10 minutes per request line (doc 28 Q-3, accepted), 60 s per reply and 128 connections at
/// once (doc 36 §9 Q-2, ADR-182).
impl Default for ListenerOptions {
    fn default() -> ListenerOptions {
        ListenerOptions {
            idle_timeout: Some(IDLE_TIMEOUT),
            write_timeout: Some(WRITE_TIMEOUT),
            max_connections: Some(MAX_CONNECTIONS),
        }
    }
}

/// The two timeouts a connection carries from the listener.
#[derive(Debug, Clone, Copy)]
struct Timeouts {
    idle: Option<Duration>,
    write: Option<Duration>,
}

/// The connection count behind `max_connections`.
struct Slots {
    max: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

impl Slots {
    /// Waits until fewer than `max` connections hold a slot, and takes one.
    fn take(self: &Arc<Slots>) -> Slot {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        while *used >= self.max {
            used = self
                .freed
                .wait(used)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *used += 1;
        Slot(Some(Arc::clone(self)))
    }
}

/// One connection's place under `max_connections`, given back when the connection (or the refused
/// [`Incoming`]) is dropped. `Slot(None)` when there is no limit.
struct Slot(Option<Arc<Slots>>);

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(slots) = self.0.take() {
            let mut used = slots.used.lock().unwrap_or_else(PoisonError::into_inner);
            *used = used.saturating_sub(1);
            slots.freed.notify_one();
        }
    }
}

/// What a failed `accept` calls for; `sys::accept_retry` sorts the errors (doc 36 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptRetry {
    /// `EINTR`, `ECONNABORTED`: try again at once.
    Now,
    /// `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`: wait [`ACCEPT_PAUSE`], then try again.
    AfterPause,
    /// Anything else: return it, which ends the broker's loop, as before X03 PR-6.
    Fail,
}

/// `attempt` until it succeeds or fails with an error `classify` calls [`AcceptRetry::Fail`].
fn accept_with_retry<T>(
    mut attempt: impl FnMut() -> io::Result<T>,
    classify: impl Fn(&io::Error) -> AcceptRetry,
    mut pause: impl FnMut(Duration),
) -> io::Result<T> {
    loop {
        match attempt() {
            Ok(value) => return Ok(value),
            Err(e) => match classify(&e) {
                AcceptRetry::Now => {}
                AcceptRetry::AfterPause => pause(ACCEPT_PAUSE),
                AcceptRetry::Fail => return Err(e),
            },
        }
    }
}

/// Tests only: how many times an `accept` paused for a descriptor, so a test child can show it ran out.
#[cfg(test)]
pub(crate) static ACCEPT_PAUSES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The bound endpoint, the vault's [`BrokerLock`] (held for as long as the listener lives), and the limits.
pub struct Listener {
    inner: sys::ListenerRepr,
    _lock: BrokerLock,
    timeouts: Timeouts,
    slots: Option<Arc<Slots>>,
}

impl Listener {
    /// Unix (X03 PR-6, doc 36 §4.4, L-3): with `lock` held — so no other broker of this version can be in the
    /// same steps — a connect test first refuses with [`IpcError::AlreadyServing`] if a broker that takes no lock
    /// (rc.3 and older) still answers; then whatever non-directory sits at the socket path is removed (a directory
    /// refuses, [`IpcError::RunDirUnsafe`]), the socket is bound beside its path, set `0600` and renamed into place (L-3), the umask untouched. The run
    /// folder was checked and made `0700` by [`BrokerLock::acquire`]. Windows 2.0.0: `Unsupported`.
    pub fn bind(
        endpoint: &Endpoint,
        lock: BrokerLock,
        opts: ListenerOptions,
    ) -> Result<Listener, IpcError> {
        if lock.endpoint() != endpoint {
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the broker lock was taken for another vault",
            )));
        }
        if opts.max_connections == Some(0) {
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a listener must accept at least one connection",
            )));
        }
        let timeouts = Timeouts {
            idle: opts.idle_timeout,
            write: opts.write_timeout,
        };
        let slots = opts.max_connections.map(|max| {
            Arc::new(Slots {
                max,
                used: Mutex::new(0),
                freed: Condvar::new(),
            })
        });
        sys::bind_listener(&endpoint.0).map(|inner| Listener {
            inner,
            _lock: lock,
            timeouts,
            slots,
        })
    }

    /// Blocking. At `max_connections` it first waits for an accepted connection to close (§8.5). `EINTR` and
    /// `ECONNABORTED` are retried at once; on `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM` it waits 100 ms and
    /// retries rather than returning. Any other error is returned, and ends the broker's loop, as before X03 PR-6.
    /// The moment of the accept is kept for I-3a.
    pub fn accept(&self) -> Result<Incoming, IpcError> {
        let slot = match &self.slots {
            Some(slots) => slots.take(),
            None => Slot(None),
        };
        let stream = accept_with_retry(
            || sys::accept(&self.inner),
            sys::accept_retry,
            |pause| {
                #[cfg(test)]
                ACCEPT_PAUSES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(pause);
            },
        )
        .map_err(IpcError::Io)?;
        Ok(Incoming {
            stream,
            accepted: sys::now_moment(),
            timeouts: self.timeouts,
            slot,
        })
    }
}

/// An accepted connection that has not been identified. It has no read or write method: identification comes
/// before any byte (I-1), by type.
pub struct Incoming {
    stream: sys::Stream,
    /// When `accept` returned, in the clock the process table's start times count in (I-3a).
    accepted: sys::Moment,
    timeouts: Timeouts,
    slot: Slot,
}

impl Incoming {
    /// Reads the peer's credentials (I-1), its start time right after them (I-3; `None` when it started after
    /// the accept, I-3a) and its working folder (I-4), and compares the owner (I-2). On refusal the connection is
    /// closed with no byte read or written, and the caller logs the [`Refusal`].
    pub fn identify(self, broker_owner: &OwnerId) -> Result<Connection, Refusal> {
        let (owner, pid) =
            sys::peer_credentials(&self.stream).map_err(|_| Refusal::Unidentified)?;
        let peer = PeerIdentity::observe(
            &SystemProcessTable,
            OwnerId(owner),
            pid,
            &self.accepted,
            &sys::cwd_of,
        );
        owner_gate(&peer, broker_owner)?;
        Ok(Connection {
            reader: BufReader::new(Timed::new(self.stream)),
            peer,
            timeouts: self.timeouts,
            _slot: self.slot,
        })
    }
}

/// `02 §3` point 1: reject anything not the broker's own owner. Hard gate.
fn owner_gate(peer: &PeerIdentity, broker_owner: &OwnerId) -> Result<(), Refusal> {
    if peer.owner() == broker_owner {
        Ok(())
    } else {
        Err(Refusal::NotOwner)
    }
}

/// Why [`Incoming::identify`] closed a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The peer's credentials could not be read at all.
    Unidentified,
    /// The peer runs as another account than the broker.
    NotOwner,
}

impl Refusal {
    /// The diagnostic log's label: `peer result=<code>`.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Unidentified => "unidentified",
            Refusal::NotOwner => "not_owner",
        }
    }
}

/// An identified connection from the broker's own owner.
pub struct Connection {
    reader: BufReader<Timed>,
    peer: PeerIdentity,
    timeouts: Timeouts,
    /// Its place under `max_connections`, given back when the connection is dropped.
    _slot: Slot,
}

impl Connection {
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// One request line, at most [`REQUEST_LINE_MAX`] bytes with its newline, appended to a buffer the caller
    /// wipes between requests (K-10 (a), ADR-156). With an idle timeout the whole line must arrive within it,
    /// counted from this call (TO-2); a missed deadline is `Err` of kind `TimedOut`, and the connection cannot be
    /// framed again.
    pub fn read_request(&mut self, buf: &mut Zeroizing<Vec<u8>>) -> io::Result<LineRead> {
        self.reader.get_mut().read_deadline = deadline(self.timeouts.idle);
        let read = read_line_capped(&mut self.reader, buf, REQUEST_LINE_MAX);
        self.reader.get_mut().read_deadline = None;
        read
    }

    /// Writes `line` and a newline as one vectored write, under the write timeout (a deadline for the whole
    /// reply). Nothing is copied: the caller owns, and wipes, the only buffer. A missed deadline is `Err` of kind
    /// `TimedOut`; the caller drops the connection.
    pub fn write_reply(&mut self, line: &[u8]) -> io::Result<()> {
        let timed = self.reader.get_mut();
        timed.write_deadline = deadline(self.timeouts.write);
        let written = write_line(timed, line);
        timed.write_deadline = None;
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The port of the broker's `peer_uid_gate_rejects_any_non_owning_uid` (`server.rs` before X03): the gate
    /// admits the broker's own owner and nobody else, whatever the other owner is.
    #[test]
    fn owner_gate_refuses_any_other_owner() {
        let broker = OwnerId::for_test(501);
        let me = PeerIdentity::for_test(OwnerId::for_test(501), 1, None);
        assert_eq!(owner_gate(&me, &broker), Ok(()));
        for other in [0, 500, 502, 65534, u32::MAX - 1, u32::MAX] {
            let peer = PeerIdentity::for_test(OwnerId::for_test(other), 1, None);
            assert_eq!(
                owner_gate(&peer, &broker),
                Err(Refusal::NotOwner),
                "owner {other} must be refused"
            );
        }
        // The pid and the working folder play no part in the gate.
        let elsewhere = PeerIdentity::for_test(OwnerId::for_test(501), 4242, Some("/elsewhere"));
        assert_eq!(owner_gate(&elsewhere, &broker), Ok(()));
    }

    /// Doc 36 §4.4, §8.5 (X03 PR-6): `accept` retries `EINTR`/`ECONNABORTED` at once and the out-of-resource
    /// errors after a pause, and returns anything else. Deterministic: the attempts and the pauses are scripted.
    #[test]
    fn accept_retries_transient_errors_and_returns_the_rest() {
        let mut script = vec![
            Err(AcceptRetry::Now),
            Err(AcceptRetry::AfterPause),
            Err(AcceptRetry::Now),
            Err(AcceptRetry::AfterPause),
            Ok(7),
        ]
        .into_iter();
        let mut pauses = Vec::new();
        let got = accept_with_retry(
            || match script.next().expect("no attempt after success") {
                Ok(v) => Ok(v),
                Err(kind) => Err(io::Error::other(format!("{kind:?}"))),
            },
            |e| match e.to_string().as_str() {
                "Now" => AcceptRetry::Now,
                "AfterPause" => AcceptRetry::AfterPause,
                _ => AcceptRetry::Fail,
            },
            |d| pauses.push(d),
        );
        assert_eq!(got.unwrap(), 7);
        assert_eq!(pauses, vec![ACCEPT_PAUSE, ACCEPT_PAUSE]);

        let mut attempts = 0;
        let got: io::Result<()> = accept_with_retry(
            || {
                attempts += 1;
                Err(io::Error::other("Fail"))
            },
            |_| AcceptRetry::Fail,
            |_| panic!("no pause for a fatal error"),
        );
        assert_eq!(got.unwrap_err().to_string(), "Fail");
        assert_eq!(attempts, 1, "a fatal error is returned at once");
    }

    /// Doc 36 §8.5 (X03 PR-6, §9 Q-3): a listener whose process has no descriptor left keeps waiting instead of
    /// ending; before PR-6 the first `EMFILE` from `accept` ended the broker. The child shows that its `accept`
    /// paused for a descriptor, then serves a client once the descriptors are back.
    ///
    /// The kernels differ on the client that was waiting. Linux keeps it queued, so `accept` fails again and again
    /// and that client is served in the end. macOS (measured 2026-12-23) reports `EMFILE` once, closes that one
    /// client, which reads the end of the stream, and the next `accept` waits for the next client.
    #[cfg(unix)]
    #[test]
    fn fd_exhaustion_does_not_stop_the_broker() {
        use crate::testchild::ChildServer;
        use std::io::{BufRead, Write as _};
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let mut child = ChildServer::spawn_hoarding(dir.path());
        let endpoint = Endpoint::for_vault_dir(dir.path()).unwrap();
        // Queued in the backlog: the child's `accept` now fails with `EMFILE` until it has a descriptor again.
        let client = sys::connect(&endpoint.0).unwrap();
        let give_up = Instant::now() + Duration::from_secs(60);
        loop {
            child.send("count");
            let event = child.next_event();
            let pauses: usize = event
                .strip_prefix("pauses=")
                .unwrap_or_else(|| panic!("unexpected report {event:?}"))
                .parse()
                .unwrap();
            if pauses >= if cfg!(target_os = "macos") { 1 } else { 2 } {
                break;
            }
            assert!(
                Instant::now() < give_up,
                "accept never ran out of descriptors"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        child.send("free");
        assert_eq!(child.next_event(), "freed");

        let mut client = client;
        if cfg!(target_os = "macos") {
            let mut nothing = String::new();
            // Closed cleanly, not left hanging: the end of the stream, or a reset.
            assert_eq!(
                BufReader::new(&client).read_line(&mut nothing).unwrap_or(0),
                0
            );
            client = sys::connect(&endpoint.0).unwrap();
        }
        client.write_all(b"{\"id\":\"1\"}\n").unwrap();
        let mut reply = String::new();
        BufReader::new(&client).read_line(&mut reply).unwrap();
        assert_eq!(
            reply, "{\"id\":\"1\",\"ok\":true}\n",
            "the same listener served it"
        );
        assert_eq!(child.next_event(), "line");
    }

    #[test]
    fn the_default_limits_are_the_documented_ones() {
        let d = ListenerOptions::default();
        assert_eq!(d.idle_timeout, Some(Duration::from_secs(600)));
        assert_eq!(d.write_timeout, Some(Duration::from_secs(60)));
        assert_eq!(d.max_connections, Some(128));
    }

    #[test]
    fn a_listener_of_no_connections_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let Ok(endpoint) = Endpoint::for_vault_dir(dir.path()) else {
            return; // a target with no endpoint at all (Windows 2.0.0)
        };
        let lock = BrokerLock::acquire(&endpoint, Duration::ZERO).unwrap();
        let opts = ListenerOptions {
            max_connections: Some(0),
            ..ListenerOptions::unlimited()
        };
        assert!(matches!(
            Listener::bind(&endpoint, lock, opts),
            Err(IpcError::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
    }
}
