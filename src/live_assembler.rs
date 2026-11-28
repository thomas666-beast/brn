//! Incremental frame reading for live sessions.
//!
//! A live session polls reads with a short timeout so one thread can
//! interleave reading, writing, and timers. `read_exact` would lose
//! bytes when a timeout interrupts a frame, so this reader keeps its
//! partial state between calls.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::frame::{FrameHeader, FrameKind, HEADER_LEN};

#[derive(Debug)]
pub(crate) enum ReadProgress {
    /// No byte of a new frame is available yet.
    Idle,
    /// A frame has started but is not complete.
    Partial,
    /// One complete encrypted-frame body. Still untrusted.
    Frame(Zeroizing<Vec<u8>>),
    /// The stream ended cleanly between frames.
    Eof,
}

pub(crate) struct FrameAssembler {
    header: [u8; HEADER_LEN],
    header_filled: usize,
    body: Option<Zeroizing<Vec<u8>>>,
    body_filled: usize,
    started_at: Option<Instant>,
}

impl FrameAssembler {
    pub(crate) fn new() -> Self {
        Self {
            header: [0; HEADER_LEN],
            header_filled: 0,
            body: None,
            body_filled: 0,
            started_at: None,
        }
    }

    /// True when a frame has started and has not completed within `limit`.
    pub(crate) fn overdue(&self, now: Instant, limit: Duration) -> bool {
        match self.started_at {
            Some(started) => now.saturating_duration_since(started) >= limit,
            None => false,
        }
    }

    /// Reads until one frame completes or no more bytes are available.
    ///
    /// The header is validated before any body allocation, and only
    /// encrypted frames are accepted. After an error the caller must
    /// discard the connection.
    pub(crate) fn poll<R: Read>(
        &mut self,
        reader: &mut R,
        now: Instant,
    ) -> io::Result<ReadProgress> {
        loop {
            let result = match self.body.as_mut() {
                None => reader.read(&mut self.header[self.header_filled..]),
                Some(body) => reader.read(&mut body[self.body_filled..]),
            };

            let count = match result {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(if self.started_at.is_some() {
                        ReadProgress::Partial
                    } else {
                        ReadProgress::Idle
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return self.end_of_stream();
                }
                Err(error) => return Err(error),
            };

            if count == 0 {
                return self.end_of_stream();
            }

            if self.started_at.is_none() {
                self.started_at = Some(now);
            }

            if self.body.is_none() {
                self.header_filled += count;

                if self.header_filled == HEADER_LEN {
                    self.start_body()?;
                }

                continue;
            }

            self.body_filled += count;

            let expected = self.body.as_ref().map_or(0, |body| body.len());

            if self.body_filled == expected {
                let body = self
                    .body
                    .take()
                    .ok_or_else(|| io::Error::other("frame body missing"))?;

                self.reset();

                return Ok(ReadProgress::Frame(body));
            }
        }
    }

    fn start_body(&mut self) -> io::Result<()> {
        let header = FrameHeader::decode(&self.header)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

        if header.kind() != FrameKind::Encrypted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live sessions accept only encrypted frames",
            ));
        }

        // The header check above bounds this allocation.
        self.body = Some(Zeroizing::new(vec![0; header.body_len() as usize]));
        self.body_filled = 0;

        Ok(())
    }

    fn end_of_stream(&self) -> io::Result<ReadProgress> {
        if self.started_at.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection ended inside a frame",
            ));
        }

        Ok(ReadProgress::Eof)
    }

    fn reset(&mut self) {
        self.header_filled = 0;
        self.body_filled = 0;
        self.started_at = None;
    }
}
