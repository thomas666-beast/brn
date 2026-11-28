//! Validated limits and timers for a live session.

use std::io;
use std::time::Duration;

/// Largest application message a live session can carry.
///
/// Smaller than the request/response limit so that the type byte and any
/// negotiated padding always fit in one encrypted frame.
pub const MAX_LIVE_MESSAGE_LEN: usize = 32 * 1024;

const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUEUE_MESSAGES: usize = 1024;

const MIN_TIMER: Duration = Duration::from_millis(100);
const MAX_HEARTBEAT: Duration = Duration::from_secs(60 * 60);
const MAX_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_EXPIRY_MARGIN: Duration = Duration::from_secs(5 * 60);
const MIN_POLL: Duration = Duration::from_millis(1);
const MAX_POLL: Duration = Duration::from_secs(1);

/// Limits and timers for a full-duplex live session.
///
/// Every value is bounded. [`LiveConfig::validate`] runs when a session
/// is established, and an invalid configuration is rejected before any
/// key material is exchanged.
///
/// Both peers must use a `max_message_len` at least as large as the
/// other's messages: a peer message above the local limit is a protocol
/// violation that ends the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveConfig {
    pub(crate) max_message_len: usize,
    pub(crate) max_queued_outbound_bytes: usize,
    pub(crate) max_queued_outbound_messages: usize,
    pub(crate) max_queued_inbound_bytes: usize,
    pub(crate) max_queued_inbound_messages: usize,
    pub(crate) heartbeat_interval: Duration,
    pub(crate) pong_timeout: Duration,
    pub(crate) write_stall_timeout: Duration,
    pub(crate) frame_timeout: Duration,
    pub(crate) close_timeout: Duration,
    pub(crate) max_backpressure_stall: Duration,
    pub(crate) key_expiry_margin: Duration,
    pub(crate) poll_interval: Duration,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            max_message_len: 16 * 1024,
            max_queued_outbound_bytes: 256 * 1024,
            max_queued_outbound_messages: 64,
            max_queued_inbound_bytes: 256 * 1024,
            max_queued_inbound_messages: 64,
            heartbeat_interval: Duration::from_secs(15),
            pong_timeout: Duration::from_secs(10),
            write_stall_timeout: Duration::from_secs(10),
            frame_timeout: Duration::from_secs(10),
            close_timeout: Duration::from_secs(3),
            max_backpressure_stall: Duration::from_secs(30),
            key_expiry_margin: Duration::from_secs(5),
            poll_interval: Duration::from_millis(10),
        }
    }
}

impl LiveConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Largest application message this endpoint sends or accepts.
    pub fn with_max_message_len(mut self, bytes: usize) -> Self {
        self.max_message_len = bytes;
        self
    }

    /// Bounds on messages accepted by `send` but not yet written.
    pub fn with_outbound_queue(mut self, messages: usize, bytes: usize) -> Self {
        self.max_queued_outbound_messages = messages;
        self.max_queued_outbound_bytes = bytes;
        self
    }

    /// Bounds on received messages not yet taken by `recv`.
    ///
    /// When full, BRN stops reading from the socket, which applies TCP
    /// backpressure to the peer.
    pub fn with_inbound_queue(mut self, messages: usize, bytes: usize) -> Self {
        self.max_queued_inbound_messages = messages;
        self.max_queued_inbound_bytes = bytes;
        self
    }

    /// Sends a ping after this long without any authenticated frame.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Ends the session if a ping is unanswered for this long.
    pub fn with_pong_timeout(mut self, timeout: Duration) -> Self {
        self.pong_timeout = timeout;
        self
    }

    /// Ends the session if a single write cannot make progress this long.
    pub fn with_write_stall_timeout(mut self, timeout: Duration) -> Self {
        self.write_stall_timeout = timeout;
        self
    }

    /// Ends the session if a frame starts but does not finish this fast.
    pub fn with_frame_timeout(mut self, timeout: Duration) -> Self {
        self.frame_timeout = timeout;
        self
    }

    /// How long a closing endpoint waits for the peer's close message.
    pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout = timeout;
        self
    }

    /// Ends the session if the inbound queue stays full this long.
    pub fn with_max_backpressure_stall(mut self, stall: Duration) -> Self {
        self.max_backpressure_stall = stall;
        self
    }

    /// Starts an orderly close this long before the key lifetime ends.
    pub fn with_key_expiry_margin(mut self, margin: Duration) -> Self {
        self.key_expiry_margin = margin;
        self
    }

    /// Longest the I/O thread blocks waiting for inbound bytes.
    ///
    /// This is also the worst-case latency before a message queued on an
    /// idle connection starts to be written.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Checks every value against its hard bound.
    pub fn validate(&self) -> io::Result<()> {
        if self.max_message_len == 0 || self.max_message_len > MAX_LIVE_MESSAGE_LEN {
            return Err(invalid("live message limit is out of range"));
        }

        check_queue(
            self.max_queued_outbound_messages,
            self.max_queued_outbound_bytes,
            self.max_message_len,
        )?;
        check_queue(
            self.max_queued_inbound_messages,
            self.max_queued_inbound_bytes,
            self.max_message_len,
        )?;

        check_duration(self.heartbeat_interval, MIN_TIMER, MAX_HEARTBEAT)?;
        check_duration(self.pong_timeout, MIN_TIMER, MAX_TIMEOUT)?;
        check_duration(self.write_stall_timeout, MIN_TIMER, MAX_TIMEOUT)?;
        check_duration(self.frame_timeout, MIN_TIMER, MAX_TIMEOUT)?;
        check_duration(self.close_timeout, MIN_TIMER, MAX_CLOSE_TIMEOUT)?;
        check_duration(self.max_backpressure_stall, MIN_TIMER, MAX_HEARTBEAT)?;
        check_duration(self.key_expiry_margin, Duration::ZERO, MAX_EXPIRY_MARGIN)?;
        check_duration(self.poll_interval, MIN_POLL, MAX_POLL)?;

        Ok(())
    }
}

fn check_queue(messages: usize, bytes: usize, max_message_len: usize) -> io::Result<()> {
    // A queue must always be able to hold one maximum-size message.
    if messages == 0 || messages > MAX_QUEUE_MESSAGES {
        return Err(invalid("live queue message bound is out of range"));
    }

    if bytes < max_message_len || bytes > MAX_QUEUE_BYTES {
        return Err(invalid("live queue byte bound is out of range"));
    }

    Ok(())
}

fn check_duration(value: Duration, min: Duration, max: Duration) -> io::Result<()> {
    if value < min || value > max {
        return Err(invalid("live timer is out of range"));
    }

    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
