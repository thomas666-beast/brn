//! BRN over QUIC (ALPN `brn/4`), enabled by the `quic` feature.
//!
//! QUIC provides TLS 1.3, loss recovery, flow control and independent streams.
//! This crate adds client authentication, method routing and limits. The extra
//! application encryption layer of the TCP protocol is intentionally absent.
//!
//! ```text
//! first stream   client: credential            server: 0 (accepted)
//! every request  client: u8 n ++ method ++ u64 len ++ body
//!                server: u8 status ++ u64 len ++ body
//! ```
//! Early data (0-RTT) and session resumption are off, because early data can
//! be replayed.

mod blocking;
mod client;
mod server;
mod tls;
mod wire;

use std::time::Duration;

pub use crate::{AuthenticationError, Authenticator, ClientIdentity};
pub use blocking::BlockingClient;
pub use client::Client;
pub use server::{Download, Server, ShutdownHandle};

pub const ALPN: &[u8] = b"brn/4";
pub const MAX_CREDENTIAL_LEN: usize = 4096;

/// Size of one piece of a streamed body.
const CHUNK: usize = 64 * 1024;
/// What one streamed request is charged against the memory budget.
const STREAM_MEMORY: usize = 4 * CHUNK;

/// How the sender reacts to the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    Cubic,
    Bbr,
}

#[derive(Clone, Debug)]
pub struct Limits {
    /// Largest UDP payload. Above 1452 only helps on loopback or jumbo-frame
    /// networks; measure with the `quic_bench` example before raising it.
    pub max_datagram: u16,
    pub congestion: Congestion,
    /// Connections a server holds at once.
    pub max_connections: usize,
    /// Connections any one identity may hold.
    pub per_identity: usize,
    /// Requests in flight on one connection.
    pub streams_per_connection: u32,
    /// Largest body held in memory: unary requests and replies.
    pub max_message: usize,
    /// Largest streamed body.
    pub max_upload: u64,
    /// Request bytes the server holds at once, over all connections.
    pub memory_budget: usize,
    /// For the handshake, and again for authentication.
    pub handshake_timeout: Duration,
    /// To receive a unary request or, on the client, finish a call. For
    /// streams it applies to each piece.
    pub request_timeout: Duration,
    pub idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_datagram: 1452,
            congestion: Congestion::Cubic,
            max_connections: 50_000,
            per_identity: 64,
            streams_per_connection: 64,
            max_message: 1 << 20,
            max_upload: 4 << 30,
            memory_budget: 256 << 20,
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
        }
    }
}
