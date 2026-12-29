//! Public handles for full-duplex live sessions.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::auth::ClientIdentity;
use crate::epoch::KeyEpoch;
use crate::live_config::LiveConfig;
use crate::live_pump::{LiveTransport, spawn};
use crate::live_shared::{LiveRecv, Outcome, Shared};
use crate::live_wire::CloseReason;
use crate::net::ConnectionInfo;

struct Inner {
    shared: Arc<Shared>,
    pump: Mutex<Option<JoinHandle<()>>>,
    config: LiveConfig,
    identity: Option<ClientIdentity>,
    connection_info: Option<ConnectionInfo>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // The last handle is gone. Ask the I/O thread for an orderly
        // close: it flushes already-queued messages, sends a close with
        // reason `Shutdown`, waits up to the close timeout for the peer,
        // then drops both keys and exits. The dropping thread never waits.
        self.shared.request_close(CloseReason::Shutdown);
    }
}

impl Inner {
    fn join_pump(&self) {
        let handle = self
            .pump
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();

        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    fn close(&self) -> io::Result<()> {
        self.shared.request_close(CloseReason::Normal);

        let limit =
            self.config.close_timeout + self.config.write_stall_timeout + Duration::from_secs(1);

        match self.shared.wait_done(limit) {
            Some(Outcome::Graceful(_)) => {
                self.join_pump();

                Ok(())
            }
            Some(Outcome::Failed { kind, message }) => {
                self.join_pump();

                Err(io::Error::new(kind, message))
            }
            None => {
                self.shared.abandon();

                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "live session did not finish closing",
                ))
            }
        }
    }
}

/// A full-duplex encrypted session.
///
/// Created by `establish_live` on an authenticated connection that
/// negotiated live mode. After key establishment either endpoint may
/// send at any time, without waiting for a request or response.
///
/// All methods take `&self`, so the session can be shared between
/// threads. [`LiveSession::split`] separates the two directions.
///
/// # Guarantees
///
/// - Every message is authenticated and encrypted with a key owned by
///   exactly one direction, with its own sequence counter.
/// - Messages in one direction arrive in order, without gaps or repeats.
/// - Queues are bounded. A full outbound queue makes `send` wait (and
///   then report `TimedOut`/`WouldBlock` without ending the session); a
///   full inbound queue stops socket reads, which slows the peer.
/// - A heartbeat detects a dead peer, and an authenticated close
///   distinguishes an orderly end from a truncated connection.
/// - Any protocol or cryptographic failure ends the session for both
///   directions at once: pending `send` and `recv` calls return the
///   error, queued messages are discarded, and both keys are dropped.
/// - The application-key lifetime and usage limits still apply. There
///   is no in-place rekey: near a limit the session closes in an orderly
///   way with [`CloseReason::KeyLimit`] or [`CloseReason::KeyExpired`],
///   and a new connection is required.
///
/// `send` returning `Ok` means the message was queued, not delivered.
///
/// Dropping the last handle starts an orderly close in the background:
/// messages already queued are still written, then a close with reason
/// [`CloseReason::Shutdown`] is sent. The dropping thread does not wait.
/// Call [`LiveSession::close`] to wait for the peer's acknowledgement.
pub struct LiveSession {
    inner: Arc<Inner>,
}

impl LiveSession {
    /// Queues one message, waiting up to `timeout` if the queue is full.
    ///
    /// Errors that do not end the session: `InvalidInput` (message too
    /// large) and `TimedOut`/`WouldBlock` (backpressure). Any other
    /// error means the session is closed or failed.
    pub fn send(&self, message: &[u8], timeout: Duration) -> io::Result<()> {
        self.inner.shared.enqueue(message, timeout)
    }

    /// Queues one message without waiting.
    pub fn try_send(&self, message: &[u8]) -> io::Result<()> {
        self.inner.shared.enqueue(message, Duration::ZERO)
    }

    /// Waits up to `timeout` for the next message.
    ///
    /// Returned messages are owned `Vec<u8>` values and are not
    /// automatically zeroized by BRN.
    pub fn recv(&self, timeout: Duration) -> io::Result<LiveRecv> {
        self.inner.shared.dequeue(timeout)
    }

    /// Flushes queued messages, then ends the session in an orderly way.
    ///
    /// Returns `Ok` once the peer has acknowledged with its own close.
    /// If it does not within the close timeout the session is still
    /// closed, and this returns `TimedOut`.
    pub fn close(&self) -> io::Result<()> {
        self.inner.close()
    }

    /// Whether the session has ended. Performs no I/O.
    pub fn is_closed(&self) -> bool {
        self.inner.shared.is_done()
    }

    /// On a server, the identity the application authenticator returned.
    pub fn identity(&self) -> Option<&ClientIdentity> {
        self.inner.identity.as_ref()
    }

    /// On a server, the endpoint addresses captured during setup.
    pub fn connection_info(&self) -> Option<&ConnectionInfo> {
        self.inner.connection_info.as_ref()
    }

    /// Separates the sending and receiving directions.
    ///
    /// The session ends when both halves are dropped.
    pub fn split(self) -> (LiveSender, LiveReceiver) {
        (
            LiveSender {
                inner: Arc::clone(&self.inner),
            },
            LiveReceiver { inner: self.inner },
        )
    }
}

impl fmt::Debug for LiveSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSession")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

/// The sending half of a split [`LiveSession`].
pub struct LiveSender {
    inner: Arc<Inner>,
}

impl LiveSender {
    /// See [`LiveSession::send`].
    pub fn send(&self, message: &[u8], timeout: Duration) -> io::Result<()> {
        self.inner.shared.enqueue(message, timeout)
    }

    /// See [`LiveSession::try_send`].
    pub fn try_send(&self, message: &[u8]) -> io::Result<()> {
        self.inner.shared.enqueue(message, Duration::ZERO)
    }

    /// See [`LiveSession::close`].
    pub fn close(&self) -> io::Result<()> {
        self.inner.close()
    }

    /// See [`LiveSession::is_closed`].
    pub fn is_closed(&self) -> bool {
        self.inner.shared.is_done()
    }
}

impl fmt::Debug for LiveSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSender").finish_non_exhaustive()
    }
}

/// The receiving half of a split [`LiveSession`].
pub struct LiveReceiver {
    inner: Arc<Inner>,
}

impl LiveReceiver {
    /// See [`LiveSession::recv`].
    pub fn recv(&self, timeout: Duration) -> io::Result<LiveRecv> {
        self.inner.shared.dequeue(timeout)
    }

    /// See [`LiveSession::is_closed`].
    pub fn is_closed(&self) -> bool {
        self.inner.shared.is_done()
    }
}

impl fmt::Debug for LiveReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveReceiver").finish_non_exhaustive()
    }
}

/// Splits a confirmed epoch and starts the I/O thread.
pub(crate) fn start<T: LiveTransport>(
    transport: T,
    epoch: KeyEpoch,
    config: LiveConfig,
    identity: Option<ClientIdentity>,
    connection_info: Option<ConnectionInfo>,
) -> io::Result<LiveSession> {
    config.validate()?;

    let (sender, receiver) = epoch.into_halves()?;

    // One byte for the message type, then the application message.
    let format_limit = sender.max_application_payload_len()?;

    if config.max_message_len + 1 > format_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "live message limit does not fit the negotiated frame format",
        ));
    }

    let shared = Arc::new(Shared::new(&config));
    let handle = spawn(transport, sender, receiver, Arc::clone(&shared), config)?;

    Ok(LiveSession {
        inner: Arc::new(Inner {
            shared,
            pump: Mutex::new(Some(handle)),
            config,
            identity,
            connection_info,
        }),
    })
}
