//! The live-session I/O thread.
//!
//! One thread owns the stream, the sending key owner, and the receiving
//! key owner. It loops over: begin/continue close, write, read, timers.
//! Application threads never touch the stream or a key: they only use
//! the bounded queues in `Shared`.
//!
//! Why one thread: a TLS connection cannot be read and written from two
//! threads at once, and a blocking read must never prevent heartbeats or
//! writes. Reads therefore poll with a short timeout and writes are
//! limited to a few frames per loop, so both peers keep draining each
//! other even under heavy bidirectional traffic. Any remaining stall is
//! bounded by the write-stall timeout and ends the session.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConnection, ServerConnection, StreamOwned};

use crate::envelope::MessagePurpose;
use crate::epoch::{EpochReceiver, EpochSender};
use crate::frame::FrameKind;
use crate::live_assembler::{FrameAssembler, ReadProgress};
use crate::live_config::LiveConfig;
use crate::live_liveness::{Liveness, LivenessAction};
use crate::live_shared::{Outcome, Shared};
use crate::live_wire::{CloseReason, LiveMessage};
use crate::transport::DeadlineTcpStream;
use crate::wire::write_frame;

/// Poll interval while there is work to write.
const BUSY_POLL: Duration = Duration::from_millis(1);

/// Write budget for the best-effort close sent after a failure.
const NOTIFY_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Frames written or read per loop pass, so neither direction starves.
const MAX_FRAMES_PER_PASS: usize = 16;

/// Plaintext bytes always kept back so a close message can be sealed.
const CLOSE_RESERVE_BYTES: u64 = 1024;

/// Upper bound on padding added to one sealed message.
const PADDING_SLACK: u64 = 300;

/// Messages always kept back: the close, plus a pong in flight.
const SPARE_MESSAGES: u64 = 2;

/// What the I/O thread needs from its stream.
pub(crate) trait LiveTransport: Read + Write + Send + 'static {
    /// Sets how long one read and one write may block.
    fn set_live_timeouts(&mut self, read: Duration, write: Duration) -> io::Result<()>;

    /// Best-effort orderly shutdown. Must not block for long.
    fn shutdown_transport(&mut self);
}

impl LiveTransport for StreamOwned<ClientConnection, DeadlineTcpStream> {
    fn set_live_timeouts(&mut self, read: Duration, write: Duration) -> io::Result<()> {
        self.sock.set_operation_timeouts(read, write)
    }

    fn shutdown_transport(&mut self) {
        self.conn.send_close_notify();

        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }

        self.sock.shutdown();
    }
}

impl LiveTransport for StreamOwned<ServerConnection, DeadlineTcpStream> {
    fn set_live_timeouts(&mut self, read: Duration, write: Duration) -> io::Result<()> {
        self.sock.set_operation_timeouts(read, write)
    }

    fn shutdown_transport(&mut self) {
        self.conn.send_close_notify();

        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }

        self.sock.shutdown();
    }
}

/// Why the loop stopped.
enum Stop {
    /// Orderly end of the session.
    Finished(CloseReason),
    /// Terminal failure of both directions.
    Failed {
        error: io::Error,
        reason: CloseReason,
        /// Whether a best-effort close should still be attempted.
        notify_peer: bool,
    },
}

type Flow = Result<(), Stop>;

impl Stop {
    fn protocol(message: &'static str) -> Self {
        Self::Failed {
            error: io::Error::new(io::ErrorKind::InvalidData, message),
            reason: CloseReason::ProtocolError,
            notify_peer: true,
        }
    }

    /// Authentication, sequence, format, or expiry failure on receive.
    fn receive(error: io::Error) -> Self {
        let reason = if error.kind() == io::ErrorKind::TimedOut {
            CloseReason::KeyExpired
        } else {
            CloseReason::ProtocolError
        };

        Self::Failed {
            error,
            reason,
            notify_peer: true,
        }
    }

    /// Stream failure: the peer cannot be told.
    fn transport(error: io::Error) -> Self {
        let reason = if error.kind() == io::ErrorKind::TimedOut {
            CloseReason::Timeout
        } else {
            CloseReason::ProtocolError
        };

        Self::Failed {
            error,
            reason,
            notify_peer: false,
        }
    }

    /// Sealing failure: the sending key is gone, so nothing can be sent.
    fn seal(error: io::Error) -> Self {
        let reason = if error.kind() == io::ErrorKind::TimedOut {
            CloseReason::KeyExpired
        } else {
            CloseReason::KeyLimit
        };

        Self::Failed {
            error,
            reason,
            notify_peer: false,
        }
    }

    fn timeout(message: &'static str, reason: CloseReason, notify_peer: bool) -> Self {
        Self::Failed {
            error: io::Error::new(io::ErrorKind::TimedOut, message),
            reason,
            notify_peer,
        }
    }
}

struct Pump<T: LiveTransport> {
    transport: T,
    sender: EpochSender,
    receiver: EpochReceiver,
    shared: Arc<Shared>,
    config: LiveConfig,
    assembler: FrameAssembler,
    liveness: Liveness,
    pending_pong: Option<u64>,
    our_close: Option<CloseReason>,
    peer_close: Option<CloseReason>,
    /// The reason reported to the application: whoever closed first.
    outcome_reason: Option<CloseReason>,
    close_sent_at: Option<Instant>,
    paused_since: Option<Instant>,
    current_poll: Duration,
}

/// Starts the I/O thread. Ownership of both key owners moves into it.
pub(crate) fn spawn<T: LiveTransport>(
    mut transport: T,
    sender: EpochSender,
    receiver: EpochReceiver,
    shared: Arc<Shared>,
    config: LiveConfig,
) -> io::Result<thread::JoinHandle<()>> {
    transport.set_live_timeouts(config.poll_interval, config.write_stall_timeout)?;

    let pump = Pump {
        transport,
        sender,
        receiver,
        shared,
        config,
        assembler: FrameAssembler::new(),
        liveness: Liveness::new(&config, Instant::now()),
        pending_pong: None,
        our_close: None,
        peer_close: None,
        outcome_reason: None,
        close_sent_at: None,
        paused_since: None,
        current_poll: config.poll_interval,
    };

    thread::Builder::new()
        .name("brn-live".to_owned())
        .spawn(move || pump.run())
}

impl<T: LiveTransport> Pump<T> {
    fn run(mut self) {
        let stop = loop {
            if let Err(stop) = self.pass() {
                break stop;
            }
        };

        self.finish(stop);
    }

    fn pass(&mut self) -> Flow {
        let now = Instant::now();

        self.begin_close(now)?;
        self.write_phase(now)?;
        self.read_phase()?;
        self.timer_phase(Instant::now())?;
        self.check_done()
    }

    // ----- ending --------------------------------------------------------

    fn finish(mut self, stop: Stop) {
        match stop {
            Stop::Finished(reason) => {
                self.shared.finish(Outcome::Graceful(reason));
            }
            Stop::Failed {
                error,
                reason,
                notify_peer,
            } => {
                // Both application directions stop first; telling the
                // peer why is a best-effort courtesy afterwards.
                self.shared.finish(Outcome::Failed {
                    kind: error.kind(),
                    message: error.to_string(),
                });

                if notify_peer && self.our_close.is_none() {
                    let _ = self
                        .transport
                        .set_live_timeouts(BUSY_POLL, NOTIFY_WRITE_TIMEOUT);
                    let _ = self.write_message(&LiveMessage::Close(reason), Instant::now());
                }
            }
        }

        self.sender.disable();
        self.receiver.disable();
        self.transport.shutdown_transport();
    }

    fn check_done(&self) -> Flow {
        match (self.our_close, self.peer_close) {
            (Some(_), Some(peer)) => Err(Stop::Finished(self.outcome_reason.unwrap_or(peer))),
            _ => Ok(()),
        }
    }

    // ----- closing -------------------------------------------------------

    /// Why no further application data may be sealed, if so.
    fn key_limit_reason(&self, now: Instant) -> Option<CloseReason> {
        if self.sender.remaining_lifetime(now) <= self.config.key_expiry_margin {
            return Some(CloseReason::KeyExpired);
        }

        let (bytes, messages) = self.sender.remaining_capacity();
        let largest = self.config.max_message_len as u64 + 1 + PADDING_SLACK;

        if messages <= SPARE_MESSAGES || bytes < largest + CLOSE_RESERVE_BYTES {
            return Some(CloseReason::KeyLimit);
        }

        None
    }

    fn begin_close(&mut self, now: Instant) -> Flow {
        if self.shared.is_abandoned() {
            // The last handle is gone: do not wait for the peer.
            if self.our_close.is_none() {
                self.send_close(CloseReason::Shutdown, now)?;
            }

            return Err(Stop::Finished(CloseReason::Shutdown));
        }

        if self.our_close.is_some() {
            return Ok(());
        }

        let limit = self.key_limit_reason(now);
        let requested = self.shared.close_requested();
        let responding = self.peer_close.is_some();

        // Flush queued messages first, unless the key budget forbids it.
        if limit.is_none() && (requested.is_some() || responding) && self.shared.outbound_pending()
        {
            return Ok(());
        }

        let reason = match (requested, responding, limit) {
            (Some(reason), _, _) => reason,
            (None, true, _) => CloseReason::Normal,
            (None, false, Some(limit)) => limit,
            (None, false, None) => return Ok(()),
        };

        if limit.is_some() {
            self.shared.mark_closing();
        }

        let result = self.send_close(reason, now);

        // The peer already declared the session over. If our
        // acknowledgement cannot be delivered (it may have disconnected
        // right after its close), that must not replace its
        // authenticated reason with a transport error.
        if result.is_err() && responding {
            return Err(Stop::Finished(self.outcome_reason.unwrap_or(reason)));
        }

        result
    }

    fn send_close(&mut self, reason: CloseReason, now: Instant) -> Flow {
        self.write_message(&LiveMessage::Close(reason), now)?;

        self.our_close = Some(reason);
        self.close_sent_at = Some(now);

        if self.outcome_reason.is_none() {
            self.outcome_reason = Some(reason);
        }

        self.shared.mark_closing();

        Ok(())
    }

    // ----- writing -------------------------------------------------------

    fn write_message(&mut self, message: &LiveMessage, now: Instant) -> Flow {
        let inner = message.encode();

        let sealed = self
            .sender
            .seal(MessagePurpose::Live, inner.as_slice(), now)
            .map_err(Stop::seal)?;

        write_frame(&mut self.transport, FrameKind::Encrypted, sealed.body())
            .map_err(Stop::transport)?;

        self.transport.flush().map_err(Stop::transport)
    }

    fn write_phase(&mut self, now: Instant) -> Flow {
        if self.our_close.is_some() {
            // Nothing may follow our close message.
            self.pending_pong = None;

            return Ok(());
        }

        // A pong never waits behind queued application data.
        if let Some(nonce) = self.pending_pong.take() {
            self.write_message(&LiveMessage::Pong(nonce), now)?;
        }

        for _ in 0..MAX_FRAMES_PER_PASS {
            if self.key_limit_reason(now).is_some() {
                // begin_close ends the session on the next pass.
                break;
            }

            let Some(payload) = self.shared.take_outbound() else {
                break;
            };

            self.write_message(&LiveMessage::Data(payload), now)?;
        }

        Ok(())
    }

    // ----- reading -------------------------------------------------------

    fn set_poll(&mut self, poll: Duration) -> Flow {
        if poll != self.current_poll {
            self.transport
                .set_live_timeouts(poll, self.config.write_stall_timeout)
                .map_err(Stop::transport)?;

            self.current_poll = poll;
        }

        Ok(())
    }

    fn read_phase(&mut self) -> Flow {
        if self.peer_close.is_some() {
            // Nothing may follow the peer's close message.
            return Ok(());
        }

        if !self.shared.inbound_has_room() {
            // Backpressure: stop reading so TCP slows the peer down.
            let now = Instant::now();

            if self.paused_since.is_none() {
                self.paused_since = Some(now);
            }

            self.liveness.suspend(now);
            thread::sleep(self.config.poll_interval);

            return Ok(());
        }

        self.paused_since = None;

        let busy = self.pending_pong.is_some()
            || self.shared.outbound_pending()
            || self.shared.close_requested().is_some();

        self.set_poll(if busy {
            BUSY_POLL
        } else {
            self.config.poll_interval
        })?;

        for _ in 0..MAX_FRAMES_PER_PASS {
            let progress = self
                .assembler
                .poll(&mut self.transport, Instant::now())
                .map_err(Stop::transport)?;

            match progress {
                ReadProgress::Idle | ReadProgress::Partial => break,
                ReadProgress::Eof => {
                    return Err(Stop::Failed {
                        error: io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "connection ended without an authenticated close",
                        ),
                        reason: CloseReason::ProtocolError,
                        notify_peer: false,
                    });
                }
                ReadProgress::Frame(body) => {
                    self.handle_frame(body.as_slice(), Instant::now())?;

                    if self.peer_close.is_some() || !self.shared.inbound_has_room() {
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    fn handle_frame(&mut self, body: &[u8], now: Instant) -> Flow {
        let opened = self
            .receiver
            .open(body, MessagePurpose::Live, now)
            .map_err(Stop::receive)?;

        let message = LiveMessage::decode(opened.body()).map_err(Stop::receive)?;

        drop(opened);

        self.liveness.on_receive(now);

        match message {
            LiveMessage::Data(payload) => {
                if payload.len() > self.config.max_message_len {
                    return Err(Stop::protocol(
                        "peer message exceeds the live message limit",
                    ));
                }

                self.shared.push_inbound(payload).map_err(Stop::receive)?;
            }
            LiveMessage::Ping(nonce) => {
                self.liveness.on_peer_ping(now).map_err(Stop::receive)?;

                if self.pending_pong.is_some() {
                    return Err(Stop::protocol("peer pinged before its pong was sent"));
                }

                self.pending_pong = Some(nonce);
            }
            LiveMessage::Pong(nonce) => {
                self.liveness.on_pong(nonce).map_err(Stop::receive)?;
            }
            LiveMessage::Close(reason) => {
                self.peer_close = Some(reason);

                if self.outcome_reason.is_none() {
                    self.outcome_reason = Some(reason);
                }

                self.shared.mark_closing();
            }
        }

        Ok(())
    }

    // ----- timers --------------------------------------------------------

    fn timer_phase(&mut self, now: Instant) -> Flow {
        if self.assembler.overdue(now, self.config.frame_timeout) {
            return Err(Stop::timeout(
                "incomplete frame deadline expired",
                CloseReason::Timeout,
                true,
            ));
        }

        let stalled = self.paused_since.is_some_and(|since| {
            now.saturating_duration_since(since) >= self.config.max_backpressure_stall
        });

        if stalled {
            return Err(Stop::timeout(
                "inbound queue stayed full: the application is not reading",
                CloseReason::Overloaded,
                true,
            ));
        }

        let waited_too_long = self
            .close_sent_at
            .is_some_and(|sent| now.saturating_duration_since(sent) >= self.config.close_timeout);

        if waited_too_long && self.peer_close.is_none() {
            return Err(Stop::timeout(
                "peer did not acknowledge close",
                CloseReason::Timeout,
                false,
            ));
        }

        // Heartbeats run only while the session is fully open.
        if self.our_close.is_none() && self.peer_close.is_none() && self.paused_since.is_none() {
            match self.liveness.poll(now) {
                LivenessAction::Nothing => {}
                LivenessAction::SendPing(nonce) => {
                    self.write_message(&LiveMessage::Ping(nonce), now)?;
                }
                LivenessAction::TimedOut => {
                    return Err(Stop::timeout(
                        "peer heartbeat timed out",
                        CloseReason::Timeout,
                        true,
                    ));
                }
            }
        }

        Ok(())
    }
}
