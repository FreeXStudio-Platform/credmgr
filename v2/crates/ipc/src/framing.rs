//! Newline-delimited request lines under a cap (`docs/36_IPC_CRATE.md §4.3`; K-10 (a), ADR-156). The JSON half —
//! the `id: "?"` answers — stays in the broker's `server.rs`.

use std::io::{self, BufRead, Read};

/// K-10 (a), ADR-156: the most bytes one request line may hold, newline
/// included. Twice the 64 MiB `entry.create_batch` limit, so a full batch
/// still fits after JSON escaping of ordinary text; a batch whose values are
/// mostly escaped characters may be refused here before its own check.
pub const REQUEST_LINE_MAX: usize = 128 * 1024 * 1024;

/// F-4 (X03 PR-6): the most bytes one reply line may hold on the client, newline included. Twice the request
/// limit; a longer reply is refused with `IpcError::TooLarge` and not read further.
pub const RESPONSE_LINE_MAX: usize = 256 * 1024 * 1024;

/// What [`read_line_capped`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    /// End of stream before any byte of a new line.
    Eof,
    /// One line (or a final unterminated one) is in the buffer.
    Line,
    /// More than `limit` bytes arrived without a newline; the buffer holds a
    /// prefix only and the stream cannot be framed again.
    TooLong,
}

/// Read one newline-terminated line into `buf`, never holding more than
/// `limit + 1` bytes of it. `pub` so the limit can be tested small. (The
/// broker's `read_request_line` before X03, moved unchanged.)
pub fn read_line_capped<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> io::Result<LineRead> {
    let n = reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(LineRead::Eof);
    }
    if buf.len() > limit && buf.last() != Some(&b'\n') {
        return Ok(LineRead::TooLong);
    }
    Ok(LineRead::Line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_line_over_the_limit_is_cut_off_and_one_at_the_limit_is_read() {
        let mut buf = Vec::new();
        let mut at_limit = io::Cursor::new(b"0123456\nnext\n".to_vec());
        assert_eq!(
            read_line_capped(&mut at_limit, &mut buf, 8).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"0123456\n");
        buf.clear();
        assert_eq!(
            read_line_capped(&mut at_limit, &mut buf, 8).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"next\n");
        buf.clear();
        assert_eq!(
            read_line_capped(&mut at_limit, &mut buf, 8).unwrap(),
            LineRead::Eof
        );

        let mut over = io::Cursor::new(vec![b'x'; 64]);
        buf.clear();
        assert_eq!(
            read_line_capped(&mut over, &mut buf, 8).unwrap(),
            LineRead::TooLong
        );
        assert_eq!(buf.len(), 9, "never more than limit + 1 bytes are held");

        let mut unterminated = io::Cursor::new(b"{}".to_vec());
        buf.clear();
        assert_eq!(
            read_line_capped(&mut unterminated, &mut buf, 8).unwrap(),
            LineRead::Line
        );
    }

    /// K-10 (a), ADR-156, as built: the cap is 128 MiB of line content, and the newline that ends it may be the
    /// byte after the cap (the read takes one byte more than `limit`). A line of `limit` bytes and its newline is
    /// read; one byte more than `limit` with no newline among them is too long. Doc 28 §2.2 and doc 36 §4.3 say
    /// "newline included"; the code accepts one byte more, and X03 PR-1 keeps the code's behaviour.
    #[test]
    fn the_request_cap_is_128_mib_and_its_newline_may_follow_it() {
        assert_eq!(REQUEST_LINE_MAX, 128 * 1024 * 1024);
        let limit = 16;
        let mut longest = vec![b'a'; limit];
        longest.push(b'\n');
        let mut buf = Vec::new();
        assert_eq!(
            read_line_capped(&mut io::Cursor::new(longest.clone()), &mut buf, limit).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, longest, "limit bytes and the newline are read whole");
        let mut over = vec![b'a'; limit + 1];
        over.push(b'\n');
        buf.clear();
        assert_eq!(
            read_line_capped(&mut io::Cursor::new(over), &mut buf, limit).unwrap(),
            LineRead::TooLong
        );
        assert_eq!(buf.len(), limit + 1);
    }
}
