//! Authenticated live-session message types.
//!
//! A live message is the plaintext of one encrypted envelope whose
//! purpose is `MessagePurpose::Live`:
//!
//! ```text
//! type (1 byte) || body
//! ```
//!
//! The type byte is inside the AEAD plaintext, so it is authenticated
//! and, with padding enabled, indistinguishable on the wire.

use std::fmt;
use std::io;

use zeroize::Zeroizing;

const TYPE_DATA: u8 = 1;
const TYPE_PING: u8 = 2;
const TYPE_PONG: u8 = 3;
const TYPE_CLOSE: u8 = 4;

const NONCE_LEN: usize = 8;

/// Why a live session ended or is ending.
///
/// Carried in an authenticated close message, so a peer can tell an
/// orderly end from a truncated connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// An ordinary, requested close.
    Normal,
    /// The sender observed a protocol or cryptographic violation.
    ProtocolError,
    /// A heartbeat, frame, or close deadline expired.
    Timeout,
    /// A message-count or byte limit for the application key was reached.
    KeyLimit,
    /// The sender could not keep up with the peer's traffic.
    Overloaded,
    /// The sender's session handle was dropped.
    Shutdown,
    /// The application-key lifetime is about to end or has ended.
    KeyExpired,
}

impl CloseReason {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::ProtocolError => 1,
            Self::Timeout => 2,
            Self::KeyLimit => 3,
            Self::Overloaded => 4,
            Self::Shutdown => 5,
            Self::KeyExpired => 6,
        }
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Normal),
            1 => Some(Self::ProtocolError),
            2 => Some(Self::Timeout),
            3 => Some(Self::KeyLimit),
            4 => Some(Self::Overloaded),
            5 => Some(Self::Shutdown),
            6 => Some(Self::KeyExpired),
            _ => None,
        }
    }
}

/// One decoded live message.
///
/// Application bodies are zeroized when dropped.
pub(crate) enum LiveMessage {
    Data(Zeroizing<Vec<u8>>),
    Ping(u64),
    Pong(u64),
    Close(CloseReason),
}

impl LiveMessage {
    /// Encodes the plaintext handed to the sealer.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Data(payload) => {
                let mut bytes = Zeroizing::new(Vec::with_capacity(1 + payload.len()));

                bytes.push(TYPE_DATA);
                bytes.extend_from_slice(payload.as_slice());

                bytes
            }
            Self::Ping(nonce) => Self::encode_nonce(TYPE_PING, *nonce),
            Self::Pong(nonce) => Self::encode_nonce(TYPE_PONG, *nonce),
            Self::Close(reason) => Zeroizing::new(vec![TYPE_CLOSE, reason.code()]),
        }
    }

    fn encode_nonce(kind: u8, nonce: u64) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(1 + NONCE_LEN));

        bytes.push(kind);
        bytes.extend_from_slice(&nonce.to_be_bytes());

        bytes
    }

    /// Strictly decodes authenticated plaintext.
    ///
    /// Unknown types, wrong lengths, and unknown close reasons are
    /// errors: a peer that authenticates but violates the format is
    /// treated as a protocol failure.
    pub(crate) fn decode(inner: &[u8]) -> io::Result<Self> {
        let Some((&kind, body)) = inner.split_first() else {
            return Err(invalid("empty live message"));
        };

        match kind {
            TYPE_DATA => Ok(Self::Data(Zeroizing::new(body.to_vec()))),
            TYPE_PING => Ok(Self::Ping(decode_nonce(body)?)),
            TYPE_PONG => Ok(Self::Pong(decode_nonce(body)?)),
            TYPE_CLOSE => match body {
                [code] => CloseReason::from_code(*code)
                    .map(Self::Close)
                    .ok_or_else(|| invalid("unknown live close reason")),
                _ => Err(invalid("invalid live close message length")),
            },
            _ => Err(invalid("unknown live message type")),
        }
    }
}

fn decode_nonce(body: &[u8]) -> io::Result<u64> {
    let bytes: [u8; NONCE_LEN] = body
        .try_into()
        .map_err(|_| invalid("invalid live heartbeat length"))?;

    Ok(u64::from_be_bytes(bytes))
}

impl fmt::Debug for LiveMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data(payload) => f
                .debug_struct("Data")
                .field("len", &payload.len())
                .field("body", &"[REDACTED]")
                .finish(),
            Self::Ping(nonce) => f.debug_tuple("Ping").field(nonce).finish(),
            Self::Pong(nonce) => f.debug_tuple("Pong").field(nonce).finish(),
            Self::Close(reason) => f.debug_tuple("Close").field(reason).finish(),
        }
    }
}

impl PartialEq for LiveMessage {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Data(a), Self::Data(b)) => a.as_slice() == b.as_slice(),
            (Self::Ping(a), Self::Ping(b)) => a == b,
            (Self::Pong(a), Self::Pong(b)) => a == b,
            (Self::Close(a), Self::Close(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for LiveMessage {}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
