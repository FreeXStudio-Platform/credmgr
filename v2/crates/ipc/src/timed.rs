//! Deadlines on a stream (`docs/36_IPC_CRATE.md §8.5`; X03 PR-6). A socket timeout alone is reset by every byte
//! that moves, so a peer that sends or takes one byte at a time could hold a connection for ever. Here a deadline
//! covers a whole request line or a whole reply: before each read or write, the socket's timeout is set to what
//! remains. The listener and the client both use it.

use std::io::{self, IoSlice, Read, Write};
use std::time::{Duration, Instant};

use crate::sys;

/// `now + timeout`, or no deadline for no timeout (or one too far off to count).
pub(crate) fn deadline(timeout: Option<Duration>) -> Option<Instant> {
    timeout.and_then(|t| Instant::now().checked_add(t))
}

/// What remains until `deadline`, or `TimedOut` if nothing does.
fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(timed_out())
    } else {
        Ok(left)
    }
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the connection missed its deadline",
    )
}

/// A socket timeout that fired reads as `WouldBlock` on Unix; under a deadline it is the deadline that was missed.
fn as_timed_out(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => timed_out(),
        _ => e,
    }
}

/// A stream under the current line's or reply's deadline. With no deadline set, reads and writes go straight
/// through, and the socket's timeouts are never touched.
pub(crate) struct Timed {
    /// Private, so a caller outside this module never sees the Windows `Stream` (an empty enum) through it.
    stream: sys::Stream,
    pub(crate) read_deadline: Option<Instant>,
    pub(crate) write_deadline: Option<Instant>,
}

impl Timed {
    pub(crate) fn new(stream: sys::Stream) -> Timed {
        Timed {
            stream,
            read_deadline: None,
            write_deadline: None,
        }
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(deadline) = self.read_deadline else {
            return self.stream.read(buf);
        };
        sys::set_read_timeout(&self.stream, Some(time_left(deadline)?))?;
        self.stream.read(buf).map_err(as_timed_out)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(deadline) = self.write_deadline else {
            return self.stream.write(buf);
        };
        sys::set_write_timeout(&self.stream, Some(time_left(deadline)?))?;
        self.stream.write(buf).map_err(as_timed_out)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let Some(deadline) = self.write_deadline else {
            return self.stream.write_vectored(bufs);
        };
        sys::set_write_timeout(&self.stream, Some(time_left(deadline)?))?;
        self.stream.write_vectored(bufs).map_err(as_timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// `line` and an LF, in as many vectored writes as the stream takes (std's `write_all_vectored` is unstable).
/// Nothing is copied: the caller owns, and wipes, the only buffer.
pub(crate) fn write_line(w: &mut impl Write, line: &[u8]) -> io::Result<()> {
    let newline = [b'\n'];
    let mut slices = [IoSlice::new(line), IoSlice::new(&newline)];
    let mut rest = &mut slices[..];
    while !rest.is_empty() {
        match w.write_vectored(rest) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the connection took no more of the line",
                ))
            }
            Ok(n) => IoSlice::advance_slices(&mut rest, n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that takes at most `step` bytes per call, to show a line split over many writes arrives whole.
    struct Trickle {
        got: Vec<u8>,
        step: usize,
    }

    impl Write for Trickle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len().min(self.step);
            self.got.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_and_its_newline_arrive_whole_however_the_writes_split() {
        for step in [1, 2, 3, 7, 100] {
            let mut w = Trickle {
                got: Vec::new(),
                step,
            };
            write_line(&mut w, b"{\"id\":\"1\"}").unwrap();
            assert_eq!(w.got, b"{\"id\":\"1\"}\n", "step {step}");
        }
    }
}
