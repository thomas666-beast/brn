//! State shared between application threads and the live I/O thread.
//!
//! Both queues are bounded by message count and by bytes. Senders block
//! (up to their own timeout) when the outbound queue is full; the I/O
//! thread stops reading when the inbound queue is full. No lock is held
//! across I/O.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::live_config::LiveConfig;
use crate::live_wire::CloseReason;

/// The result of waiting for an inbound live message.
pub enum LiveRecv {
    /// One authenticated application message.
    Message(Vec<u8>),
    /// The wait ended without a message. The session is still open.
    Timeout,
    /// The peer or this endpoint ended the session in an orderly way.
    ///
    /// Messages received before the close are always delivered first.
    Closed(CloseReason),
}

impl fmt::Debug for LiveRecv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(body) => f
                .debug_struct("Message")
                .field("len", &body.len())
                .field("body", &"[REDACTED]")
                .finish(),
            Self::Timeout => f.write_str("Timeout"),
            Self::Closed(reason) => f.debug_tuple("Closed").field(reason).finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Outcome {
    /// Orderly end. Already-received messages stay deliverable.
    Graceful(CloseReason),
    /// Terminal failure. Both directions are disabled at once.
    Failed {
        kind: io::ErrorKind,
        message: String,
    },
}

#[derive(Debug, Clone)]
enum Phase {
    Open,
    Closing,
    Done(Outcome),
}

#[derive(Debug, Clone, Copy)]
struct QueueLimits {
    max_message_len: usize,
    outbound_bytes: usize,
    outbound_messages: usize,
    inbound_bytes: usize,
    inbound_messages: usize,
}

struct State {
    outbound: VecDeque<Zeroizing<Vec<u8>>>,
    outbound_bytes: usize,
    inbound: VecDeque<Zeroizing<Vec<u8>>>,
    inbound_bytes: usize,
    phase: Phase,
    close_request: Option<CloseReason>,
    abandoned: bool,
}

impl State {
    fn check_open(&self) -> io::Result<()> {
        match &self.phase {
            Phase::Open => Ok(()),
            Phase::Closing => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "live session is closing",
            )),
            Phase::Done(outcome) => Err(outcome_error(outcome)),
        }
    }
}

fn outcome_error(outcome: &Outcome) -> io::Error {
    match outcome {
        Outcome::Graceful(reason) => io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("live session closed: {reason:?}"),
        ),
        Outcome::Failed { kind, message } => io::Error::new(*kind, message.clone()),
    }
}

pub(crate) struct Shared {
    state: Mutex<State>,
    data_ready: Condvar,
    space_ready: Condvar,
    limits: QueueLimits,
}

impl Shared {
    pub(crate) fn new(config: &LiveConfig) -> Self {
        Self {
            state: Mutex::new(State {
                outbound: VecDeque::new(),
                outbound_bytes: 0,
                inbound: VecDeque::new(),
                inbound_bytes: 0,
                phase: Phase::Open,
                close_request: None,
                abandoned: false,
            }),
            data_ready: Condvar::new(),
            space_ready: Condvar::new(),
            limits: QueueLimits {
                max_message_len: config.max_message_len,
                outbound_bytes: config.max_queued_outbound_bytes,
                outbound_messages: config.max_queued_outbound_messages,
                inbound_bytes: config.max_queued_inbound_bytes,
                inbound_messages: config.max_queued_inbound_messages,
            },
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic elsewhere must not turn into a second panic here.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ----- application side -------------------------------------------

    /// Queues one message, waiting up to `timeout` for space.
    ///
    /// A full queue is backpressure, not a failure: the session stays
    /// open. A zero timeout never waits and reports `WouldBlock`.
    pub(crate) fn enqueue(&self, data: &[u8], timeout: Duration) -> io::Result<()> {
        if data.len() > self.limits.max_message_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "message exceeds the live message limit",
            ));
        }

        let started = Instant::now();
        let mut state = self.lock();

        loop {
            state.check_open()?;

            let has_room = state.outbound.len() < self.limits.outbound_messages
                && state.outbound_bytes + data.len() <= self.limits.outbound_bytes;

            if has_room {
                state.outbound_bytes += data.len();
                state.outbound.push_back(Zeroizing::new(data.to_vec()));

                return Ok(());
            }

            let remaining = timeout.saturating_sub(started.elapsed());

            if remaining.is_zero() {
                let kind = if timeout.is_zero() {
                    io::ErrorKind::WouldBlock
                } else {
                    io::ErrorKind::TimedOut
                };

                return Err(io::Error::new(kind, "live send queue is full"));
            }

            let (guard, _) = self
                .space_ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);

            state = guard;
        }
    }

    /// Takes the next message, waiting up to `timeout`.
    pub(crate) fn dequeue(&self, timeout: Duration) -> io::Result<LiveRecv> {
        let started = Instant::now();
        let mut state = self.lock();

        loop {
            if let Some(mut payload) = state.inbound.pop_front() {
                state.inbound_bytes = state.inbound_bytes.saturating_sub(payload.len());

                return Ok(LiveRecv::Message(std::mem::take(&mut *payload)));
            }

            match &state.phase {
                Phase::Done(Outcome::Graceful(reason)) => return Ok(LiveRecv::Closed(*reason)),
                Phase::Done(outcome @ Outcome::Failed { .. }) => {
                    return Err(outcome_error(outcome));
                }
                Phase::Open | Phase::Closing => {}
            }

            let remaining = timeout.saturating_sub(started.elapsed());

            if remaining.is_zero() {
                return Ok(LiveRecv::Timeout);
            }

            let (guard, _) = self
                .data_ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);

            state = guard;
        }
    }

    /// Asks the I/O thread for an orderly close. New sends are refused.
    pub(crate) fn request_close(&self, reason: CloseReason) {
        {
            let mut state = self.lock();

            if matches!(state.phase, Phase::Open) {
                state.phase = Phase::Closing;
                state.close_request = Some(reason);
            }
        }

        self.space_ready.notify_all();
    }

    /// The last handle was dropped: close without waiting for the peer.
    pub(crate) fn abandon(&self) {
        {
            let mut state = self.lock();

            state.abandoned = true;

            if matches!(state.phase, Phase::Open) {
                state.phase = Phase::Closing;
            }
        }

        self.space_ready.notify_all();
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.lock().phase, Phase::Done(_))
    }

    /// Waits for the session to end. `None` means the wait timed out.
    pub(crate) fn wait_done(&self, timeout: Duration) -> Option<Outcome> {
        let started = Instant::now();
        let mut state = self.lock();

        loop {
            if let Phase::Done(outcome) = &state.phase {
                return Some(outcome.clone());
            }

            let remaining = timeout.saturating_sub(started.elapsed());

            if remaining.is_zero() {
                return None;
            }

            let (guard, _) = self
                .data_ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);

            state = guard;
        }
    }

    // ----- I/O thread side ---------------------------------------------

    pub(crate) fn take_outbound(&self) -> Option<Zeroizing<Vec<u8>>> {
        let payload = {
            let mut state = self.lock();
            let payload = state.outbound.pop_front()?;

            state.outbound_bytes = state.outbound_bytes.saturating_sub(payload.len());

            payload
        };

        self.space_ready.notify_all();

        Some(payload)
    }

    pub(crate) fn outbound_pending(&self) -> bool {
        !self.lock().outbound.is_empty()
    }

    /// True when the queue can accept one maximum-size message.
    pub(crate) fn inbound_has_room(&self) -> bool {
        let state = self.lock();

        state.inbound.len() < self.limits.inbound_messages
            && state.inbound_bytes + self.limits.max_message_len <= self.limits.inbound_bytes
    }

    pub(crate) fn push_inbound(&self, payload: Zeroizing<Vec<u8>>) -> io::Result<()> {
        {
            let mut state = self.lock();

            let fits = state.inbound.len() < self.limits.inbound_messages
                && state.inbound_bytes + payload.len() <= self.limits.inbound_bytes;

            if !fits {
                return Err(io::Error::other("inbound live queue overflow"));
            }

            state.inbound_bytes += payload.len();
            state.inbound.push_back(payload);
        }

        self.data_ready.notify_all();

        Ok(())
    }

    pub(crate) fn close_requested(&self) -> Option<CloseReason> {
        self.lock().close_request
    }

    pub(crate) fn is_abandoned(&self) -> bool {
        self.lock().abandoned
    }

    /// Stops accepting new sends because the session is ending.
    pub(crate) fn mark_closing(&self) {
        {
            let mut state = self.lock();

            if matches!(state.phase, Phase::Open) {
                state.phase = Phase::Closing;
            }
        }

        self.space_ready.notify_all();
    }

    /// Ends the session once. Wakes every blocked application call.
    ///
    /// A failure also discards undelivered inbound messages, so both
    /// directions stop at the same moment. An orderly close keeps them
    /// deliverable.
    pub(crate) fn finish(&self, outcome: Outcome) {
        {
            let mut state = self.lock();

            if matches!(state.phase, Phase::Done(_)) {
                return;
            }

            state.outbound.clear();
            state.outbound_bytes = 0;

            if matches!(outcome, Outcome::Failed { .. }) {
                state.inbound.clear();
                state.inbound_bytes = 0;
            }

            state.phase = Phase::Done(outcome);
        }

        self.data_ready.notify_all();
        self.space_ready.notify_all();
    }
}
