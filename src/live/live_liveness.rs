//! Heartbeat state for a live session. Pure: time is passed in.

use std::io;
use std::time::{Duration, Instant};

use crate::live_config::LiveConfig;

/// Closest allowed spacing between pings received from the peer.
///
/// Each ping makes this endpoint seal and send a pong, so an
/// authenticated peer must not be able to drive unbounded work.
pub(crate) const MIN_PEER_PING_SPACING: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LivenessAction {
    Nothing,
    SendPing(u64),
    TimedOut,
}

#[derive(Debug, Clone, Copy)]
struct Outstanding {
    nonce: u64,
    sent_at: Instant,
}

#[derive(Debug)]
pub(crate) struct Liveness {
    heartbeat_interval: Duration,
    pong_timeout: Duration,
    last_receive: Instant,
    outstanding: Option<Outstanding>,
    next_nonce: u64,
    last_peer_ping: Option<Instant>,
}

impl Liveness {
    pub(crate) fn new(config: &LiveConfig, now: Instant) -> Self {
        Self {
            heartbeat_interval: config.heartbeat_interval,
            pong_timeout: config.pong_timeout,
            last_receive: now,
            outstanding: None,
            next_nonce: 1,
            last_peer_ping: None,
        }
    }

    /// Any authenticated frame is evidence that the peer is alive.
    pub(crate) fn on_receive(&mut self, now: Instant) {
        self.last_receive = now;
    }

    /// Restarts the clocks while this endpoint is the bottleneck.
    ///
    /// Used while reading is paused for inbound backpressure, so the
    /// local application's slowness is not blamed on the peer. A separate
    /// stall limit bounds how long this may continue.
    pub(crate) fn suspend(&mut self, now: Instant) {
        self.last_receive = now;

        if let Some(outstanding) = self.outstanding.as_mut() {
            outstanding.sent_at = now;
        }
    }

    pub(crate) fn poll(&mut self, now: Instant) -> LivenessAction {
        if let Some(outstanding) = self.outstanding {
            let reference = outstanding.sent_at.max(self.last_receive);

            return if now.saturating_duration_since(reference) >= self.pong_timeout {
                LivenessAction::TimedOut
            } else {
                LivenessAction::Nothing
            };
        }

        if now.saturating_duration_since(self.last_receive) >= self.heartbeat_interval {
            let nonce = self.next_nonce;

            self.next_nonce = self.next_nonce.saturating_add(1);
            self.outstanding = Some(Outstanding {
                nonce,
                sent_at: now,
            });

            return LivenessAction::SendPing(nonce);
        }

        LivenessAction::Nothing
    }

    /// Accepts only the pong for the one outstanding ping.
    pub(crate) fn on_pong(&mut self, nonce: u64) -> io::Result<()> {
        match self.outstanding {
            Some(outstanding) if outstanding.nonce == nonce => {
                self.outstanding = None;
                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsolicited or mismatched pong",
            )),
        }
    }

    pub(crate) fn on_peer_ping(&mut self, now: Instant) -> io::Result<()> {
        let too_close = self.last_peer_ping.is_some_and(|previous| {
            now.saturating_duration_since(previous) < MIN_PEER_PING_SPACING
        });

        if too_close {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer ping rate exceeded",
            ));
        }

        self.last_peer_ping = Some(now);

        Ok(())
    }
}
