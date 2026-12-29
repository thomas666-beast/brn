//! BRN provides blocking, authenticated client/server communication.
//!
//! # Connection setup
//!
//! A client progresses through these public connection types:
//!
//! - [`PendingClient`]: TLS and BRN version negotiation have completed.
//! - [`AuthenticatedClient`]: the server has accepted the credentials.
//! - [`ReadyClient`]: application keys have been established and confirmed.
//!
//! The server uses the corresponding [`PendingServer`],
//! [`AuthenticatedServer`], and [`ReadyServer`] types.
//!
//! Application operations are available only on ready connections.
//!
//! # Sequential request/response
//!
//! [`ReadyClient::request`] sends one request and receives its response.
//! Its operation budget covers the complete exchange.
//!
//! The server calls [`ReadyServer::receive_request`] and then
//! [`ReadyServer::respond`]. It must respond before receiving another
//! request. Each server operation has its own budget; application work
//! between them is not included in either operation's budget.
//!
//! BRN does not provide multiplexed requests or server-initiated
//! application messages through this API. For independent messages in
//! both directions, see the optional live mode below.
//!
//! # Live sessions
//!
//! Live mode is an explicit, opt-in session mode. A client requests it
//! with [`PendingClient::connect_with_mode`], and a server must be built
//! with [`Server::with_session_modes`] to grant it. After authentication,
//! `establish_live` on [`AuthenticatedClient`] or [`AuthenticatedServer`]
//! returns a [`LiveSession`]: both endpoints may then send and receive
//! independently over the same connection.
//!
//! Live mode uses its own protocol identifier (`brn/3`). Connections that
//! do not use it behave exactly as before. A live session has bounded
//! queues with backpressure, a heartbeat, an authenticated close message,
//! and one coordinated terminal failure state; see [`LiveSession`] and
//! [`LiveConfig`].
//!
//! # Application payloads
//!
//! Each request or response may contain at most
//! [`MAX_APPLICATION_PAYLOAD_LEN`] plaintext bytes. Empty payloads are
//! supported. The limit counts bytes, not characters.
//!
//! Returned application payloads are owned `Vec<u8>` values. Applications
//! are responsible for their use, copies, storage, and cleanup; these
//! returned vectors are not automatically zeroized by BRN.
//!
//! # Timeouts and expiration
//!
//! [`ConnectionTimeouts`] configures TLS-handshake, BRN-negotiation,
//! and underlying per-operation socket timeouts.
//!
//! Authentication, key establishment, and application operations also
//! accept explicit phase budgets. Application-operation budgets are
//! capped by the remaining application-key lifetime.
//!
//! Deadlines do not provide hard real-time guarantees or preempt
//! arbitrary application CPU work. Application authentication verifiers
//! must enforce their own backend-operation timeouts.
//!
//! Key expiration is checked during operations. BRN does not run a
//! background timer that automatically closes idle ready connections.
//!
//! # Failure behavior
//!
//! An error from a ready connection's application operation closes its
//! local session and disables its application-key epoch. That connection
//! cannot be reused; establish a new connection instead.
//!
//! A failed request does not establish whether the peer already processed
//! it. BRN does not automatically retry application requests.
//!
//! # Identity and shutdown
//!
//! A server-side [`ClientIdentity`] identifies the authenticated client;
//! it does not by itself authorize a particular application operation.
//!
//! The public connection `close` methods release the connection without
//! performing a graceful TLS shutdown.

//!
//! # QUIC
//!
//! With the `quic` feature, the `quic` module offers the same authentication
//! over QUIC: many concurrent requests and streamed bodies on one connection.

#![forbid(unsafe_code)]

#[path = "connection/api.rs"]
mod api;
#[path = "auth/auth.rs"]
mod auth;
#[path = "auth/auth_exchange.rs"]
mod auth_exchange;
#[path = "auth/auth_wire.rs"]
mod auth_wire;
#[path = "connection/client.rs"]
mod client;
#[path = "crypto/envelope.rs"]
mod envelope;
#[path = "crypto/epoch.rs"]
mod epoch;
#[path = "files/file_connection.rs"]
mod file_connection;
#[path = "files/file_disk.rs"]
mod file_disk;
#[path = "files/file_download.rs"]
pub mod file_download;
#[path = "files/file_source.rs"]
mod file_source;
#[path = "files/file_state.rs"]
mod file_state;
#[path = "files/file_store.rs"]
mod file_store;
#[path = "files/file_transfer.rs"]
mod file_transfer;
#[path = "files/file_upload.rs"]
mod file_upload;
#[path = "files/file_verify.rs"]
mod file_verify;
#[path = "files/file_wire.rs"]
mod file_wire;
#[path = "protocol/frame.rs"]
mod frame;
#[path = "connection/handshake.rs"]
mod handshake;
#[path = "crypto/key_exchange.rs"]
mod key_exchange;
#[path = "crypto/key_wire.rs"]
mod key_wire;
#[path = "crypto/keys.rs"]
mod keys;
#[path = "connection/limiter.rs"]
mod limiter;
#[path = "live/live.rs"]
mod live;
#[path = "live/live_assembler.rs"]
mod live_assembler;
#[path = "live/live_config.rs"]
mod live_config;
#[path = "live/live_liveness.rs"]
mod live_liveness;
#[path = "live/live_pump.rs"]
mod live_pump;
#[path = "live/live_shared.rs"]
mod live_shared;
#[path = "live/live_wire.rs"]
mod live_wire;
#[path = "connection/negotiation.rs"]
mod negotiation;
#[path = "connection/net.rs"]
pub mod net;
#[path = "crypto/open.rs"]
mod open;
#[path = "crypto/padding.rs"]
mod padding;
#[path = "connection/phase.rs"]
mod phase;
#[path = "connection/policy.rs"]
mod policy;
#[path = "crypto/seal.rs"]
mod seal;
#[path = "crypto/secure_io.rs"]
mod secure_io;
#[path = "crypto/sequence.rs"]
mod sequence;
#[path = "connection/server.rs"]
mod server;
#[path = "connection/session.rs"]
mod session;
#[path = "connection/state.rs"]
mod state;
#[path = "connection/tls.rs"]
mod tls;
#[path = "connection/transport.rs"]
mod transport;
#[path = "connection/turn.rs"]
mod turn;
#[path = "protocol/wire.rs"]
mod wire;

#[cfg(feature = "quic")]
pub mod quic;

pub use api::{
    AuthenticatedClient, AuthenticatedServer, ConnectionTimeouts, ModePolicy, PaddingPolicy,
    PendingClient, PendingServer, ReadyClient, ReadyServer, Server, SessionMode,
};

pub use auth::{AuthenticationError, Authenticator, ClientIdentity, InvalidIdentity};
pub use epoch::ApplicationKeyCapacity;
pub use file_connection::{FileUploadConnection, FileUploadRotation};
pub use file_source::FileUploadSource;
pub use file_transfer::{FileCleanupReport, FileTransferLimits, FileTransferService};
pub use file_upload::{FileUpload, FileUploadStatus, MAX_FILE_CHUNK_LEN};
pub use limiter::{ConnectionLimiter, ConnectionPermit};
pub use live::{LiveReceiver, LiveSender, LiveSession};
pub use live_config::{LiveConfig, MAX_LIVE_MESSAGE_LEN};
pub use live_shared::LiveRecv;
pub use live_wire::CloseReason;

/// Maximum plaintext payload size for one application request or response.
///
/// This limit excludes BRN framing, encrypted-envelope metadata, and
/// the authentication tag. It counts bytes, not characters.
///
/// Empty payloads are supported. Applications may check this limit before
/// calling a sending operation. Passing an oversized payload to a ready
/// connection's sending operation returns an error and closes that
/// connection.
pub const MAX_APPLICATION_PAYLOAD_LEN: usize = seal::MAX_PLAINTEXT_LEN;

#[cfg(test)]
#[path = "connection/tls_tests.rs"]
mod tls_tests;

#[cfg(test)]
#[path = "connection/connection_tests.rs"]
mod connection_tests;

#[cfg(test)]
#[path = "files/file_transfer_tests.rs"]
mod file_transfer_tests;

#[cfg(test)]
#[path = "live/live_tests.rs"]
mod live_tests;

// Parser harnesses are available only to tests and fuzzing builds.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
#[path = "fuzzing/fuzz_support.rs"]
pub mod fuzz_support;

#[cfg(any(test, fuzzing))]
#[doc(hidden)]
#[path = "fuzzing/fuzz_open.rs"]
pub mod fuzz_open;

#[cfg(any(test, fuzzing))]
#[doc(hidden)]
#[path = "fuzzing/fuzz_live.rs"]
pub mod fuzz_live;
