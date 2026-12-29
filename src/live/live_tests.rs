//! Live-session regression tests.
//!
//! Most tests run the real I/O thread over an in-memory duplex transport
//! so they are deterministic and fast; a few run the full TLS stack. The
//! `RawPeer` speaks the wire format directly, which lets tests craft
//! exactly the malformed, replayed, or hostile traffic a peer could send.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::envelope::MessagePurpose;
use crate::epoch::{EpochReceiver, EpochSender, KeyEpoch};
use crate::frame::{FrameKind, MAX_BODY_LEN};
use crate::keys::TemporaryKeys;
use crate::live::{LiveReceiver, LiveSender, LiveSession, start};
use crate::live_assembler::{FrameAssembler, ReadProgress};
use crate::live_config::{LiveConfig, MAX_LIVE_MESSAGE_LEN};
use crate::live_liveness::{Liveness, LivenessAction, MIN_PEER_PING_SPACING};
use crate::live_pump::LiveTransport;
use crate::live_shared::LiveRecv;
use crate::live_wire::{CloseReason, LiveMessage};
use crate::wire::write_frame;
use crate::{
    AuthenticationError, Authenticator, ClientIdentity, ConnectionTimeouts, ModePolicy,
    PaddingPolicy, PendingClient, Server, SessionMode,
};

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

fn material() -> TemporaryKeys {
    // Fixed test data only, never production key generation.
    let mut bytes = [0x11; 64];
    bytes[32..].fill(0x22);

    TemporaryKeys::from_bytes(&bytes).unwrap()
}

fn epochs() -> (KeyEpoch, KeyEpoch) {
    (
        KeyEpoch::for_client(material()).unwrap(),
        KeyEpoch::for_server(material()).unwrap(),
    )
}

fn data(bytes: &[u8]) -> LiveMessage {
    LiveMessage::Data(Zeroizing::new(bytes.to_vec()))
}

fn fast() -> LiveConfig {
    LiveConfig::new()
        .with_max_message_len(4096)
        .with_heartbeat_interval(Duration::from_millis(200))
        .with_pong_timeout(Duration::from_millis(400))
        .with_write_stall_timeout(Duration::from_millis(500))
        .with_frame_timeout(Duration::from_millis(500))
        .with_close_timeout(Duration::from_millis(500))
        .with_max_backpressure_stall(Duration::from_secs(2))
        .with_poll_interval(Duration::from_millis(2))
}

fn wait_until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;

    while Instant::now() < end {
        if condition() {
            return true;
        }

        thread::sleep(Duration::from_millis(5));
    }

    condition()
}

fn recv_message(session: &LiveSession, limit: Duration) -> Vec<u8> {
    let end = Instant::now() + limit;

    loop {
        match session.recv(Duration::from_millis(50)).unwrap() {
            LiveRecv::Message(message) => return message,
            LiveRecv::Timeout => assert!(Instant::now() < end, "timed out waiting for a message"),
            LiveRecv::Closed(reason) => panic!("session closed: {reason:?}"),
        }
    }
}

fn expect_closed(session: &LiveSession, limit: Duration) -> CloseReason {
    let end = Instant::now() + limit;

    loop {
        match session.recv(Duration::from_millis(50)).unwrap() {
            LiveRecv::Message(_) => {}
            LiveRecv::Timeout => assert!(Instant::now() < end, "timed out waiting for close"),
            LiveRecv::Closed(reason) => return reason,
        }
    }
}

fn expect_failure(session: &LiveSession, limit: Duration) -> io::Error {
    let end = Instant::now() + limit;

    loop {
        match session.recv(Duration::from_millis(50)) {
            Err(error) => return error,
            Ok(LiveRecv::Closed(reason)) => panic!("orderly close, not failure: {reason:?}"),
            Ok(_) => assert!(Instant::now() < end, "timed out waiting for failure"),
        }
    }
}

// ----- in-memory duplex transport -------------------------------------

struct PipeState {
    bytes: VecDeque<u8>,
    closed: bool,
}

struct Pipe {
    state: Mutex<PipeState>,
    changed: Condvar,
    capacity: usize,
}

impl Pipe {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PipeState {
                bytes: VecDeque::new(),
                closed: false,
            }),
            changed: Condvar::new(),
            capacity,
        })
    }

    fn close(&self) {
        self.state.lock().unwrap().closed = true;
        self.changed.notify_all();
    }
}

/// One end of an in-memory connection.
///
/// Reads time out with `WouldBlock`, like a socket read timeout. A write
/// into a full pipe waits, then times out, like a stalled peer. Dropping
/// an end behaves like closing a TCP connection.
struct MemoryTransport {
    incoming: Arc<Pipe>,
    outgoing: Arc<Pipe>,
    read_timeout: Duration,
    write_timeout: Duration,
}

fn memory_pair(capacity: usize) -> (MemoryTransport, MemoryTransport) {
    let a_to_b = Pipe::new(capacity);
    let b_to_a = Pipe::new(capacity);

    let first = MemoryTransport {
        incoming: Arc::clone(&b_to_a),
        outgoing: Arc::clone(&a_to_b),
        read_timeout: Duration::from_millis(10),
        write_timeout: Duration::from_secs(1),
    };

    let second = MemoryTransport {
        incoming: a_to_b,
        outgoing: b_to_a,
        read_timeout: Duration::from_millis(10),
        write_timeout: Duration::from_secs(1),
    };

    (first, second)
}

impl Read for MemoryTransport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let deadline = Instant::now() + self.read_timeout;
        let mut state = self.incoming.state.lock().unwrap();

        loop {
            if !state.bytes.is_empty() {
                let count = buffer.len().min(state.bytes.len());

                for slot in buffer[..count].iter_mut() {
                    *slot = state.bytes.pop_front().unwrap();
                }

                self.incoming.changed.notify_all();

                return Ok(count);
            }

            if state.closed {
                return Ok(0);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());

            if remaining.is_zero() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }

            state = self
                .incoming
                .changed
                .wait_timeout(state, remaining)
                .unwrap()
                .0;
        }
    }
}

impl Write for MemoryTransport {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let deadline = Instant::now() + self.write_timeout;
        let mut state = self.outgoing.state.lock().unwrap();

        loop {
            if state.closed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }

            let room = self.outgoing.capacity.saturating_sub(state.bytes.len());

            if room > 0 {
                let count = room.min(buffer.len());

                state.bytes.extend(&buffer[..count]);
                self.outgoing.changed.notify_all();

                return Ok(count);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());

            if remaining.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }

            state = self
                .outgoing
                .changed
                .wait_timeout(state, remaining)
                .unwrap()
                .0;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LiveTransport for MemoryTransport {
    fn set_live_timeouts(&mut self, read: Duration, write: Duration) -> io::Result<()> {
        self.read_timeout = read;
        self.write_timeout = write;

        Ok(())
    }

    fn shutdown_transport(&mut self) {
        self.outgoing.close();
    }
}

impl Drop for MemoryTransport {
    fn drop(&mut self) {
        self.outgoing.close();
        self.incoming.close();
    }
}

// ----- a peer that speaks the wire format directly ----------------------

struct RawPeer {
    transport: MemoryTransport,
    sender: EpochSender,
    receiver: EpochReceiver,
    assembler: FrameAssembler,
}

impl RawPeer {
    fn send(&mut self, message: &LiveMessage) {
        let inner = message.encode();
        let body = self.seal_inner(inner.as_slice());

        self.send_body(&body);
    }

    fn seal_inner(&mut self, inner: &[u8]) -> Vec<u8> {
        self.sender
            .seal(MessagePurpose::Live, inner, Instant::now())
            .unwrap()
            .body()
            .to_vec()
    }

    fn send_body(&mut self, body: &[u8]) {
        write_frame(&mut self.transport, FrameKind::Encrypted, body).unwrap();
        self.transport.flush().unwrap();
    }

    /// The next authenticated message, or `None` on end of stream/timeout.
    fn next(&mut self, wait: Duration) -> Option<LiveMessage> {
        let end = Instant::now() + wait;

        loop {
            match self.assembler.poll(&mut self.transport, Instant::now()) {
                Ok(ReadProgress::Frame(body)) => {
                    let opened = self
                        .receiver
                        .open(body.as_slice(), MessagePurpose::Live, Instant::now())
                        .unwrap();

                    return Some(LiveMessage::decode(opened.body()).unwrap());
                }
                Ok(ReadProgress::Eof) | Err(_) => return None,
                Ok(ReadProgress::Idle | ReadProgress::Partial) => {
                    if Instant::now() >= end {
                        return None;
                    }
                }
            }
        }
    }

    /// Skips heartbeat traffic and returns the first other message.
    fn next_non_ping(&mut self, wait: Duration) -> Option<LiveMessage> {
        let end = Instant::now() + wait;

        while Instant::now() < end {
            match self.next(end.saturating_duration_since(Instant::now()))? {
                LiveMessage::Ping(_) => {}
                other => return Some(other),
            }
        }

        None
    }
}

fn session_pair(config: LiveConfig) -> (LiveSession, LiveSession) {
    let (a, b) = memory_pair(1 << 20);
    let (client_epoch, server_epoch) = epochs();

    (
        start(a, client_epoch, config, None, None).unwrap(),
        start(b, server_epoch, config, None, None).unwrap(),
    )
}

fn raw_pair_with(
    client_epoch: KeyEpoch,
    peer_epoch: KeyEpoch,
    config: LiveConfig,
) -> (LiveSession, RawPeer) {
    let (a, mut b) = memory_pair(1 << 20);

    let client = start(a, client_epoch, config, None, None).unwrap();

    b.set_live_timeouts(Duration::from_millis(5), Duration::from_secs(1))
        .unwrap();

    let (sender, receiver) = peer_epoch.into_halves().unwrap();

    let peer = RawPeer {
        transport: b,
        sender,
        receiver,
        assembler: FrameAssembler::new(),
    };

    (client, peer)
}

fn raw_pair(config: LiveConfig) -> (LiveSession, RawPeer) {
    let (client_epoch, server_epoch) = epochs();

    raw_pair_with(client_epoch, server_epoch, config)
}

/// The session must be finished for both directions, and the peer must
/// have been told why.
fn assert_protocol_failure(client: &LiveSession, peer: &mut RawPeer) {
    let error = expect_failure(client, Duration::from_secs(2));

    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert!(client.is_closed());
    assert!(client.try_send(b"x").is_err());
    assert!(client.send(b"x", Duration::from_millis(10)).is_err());

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::ProtocolError))
    );
}

// ---------------------------------------------------------------------
// Message format
// ---------------------------------------------------------------------

#[test]
fn every_message_type_round_trips() {
    let reasons = [
        CloseReason::Normal,
        CloseReason::ProtocolError,
        CloseReason::Timeout,
        CloseReason::KeyLimit,
        CloseReason::Overloaded,
        CloseReason::Shutdown,
        CloseReason::KeyExpired,
    ];

    let mut messages = vec![
        data(b""),
        data(b"hello"),
        data(&[0xff; 1000]),
        LiveMessage::Ping(0),
        LiveMessage::Ping(u64::MAX),
        LiveMessage::Pong(7),
    ];

    messages.extend(reasons.into_iter().map(LiveMessage::Close));

    for message in messages {
        let encoded = message.encode();

        assert_eq!(LiveMessage::decode(encoded.as_slice()).unwrap(), message);
    }
}

#[test]
fn close_reason_codes_are_stable_and_complete() {
    for code in 0..=u8::MAX {
        match CloseReason::from_code(code) {
            Some(reason) => assert_eq!(reason.code(), code),
            None => assert!(code > 6),
        }
    }
}

#[test]
fn malformed_messages_are_rejected() {
    assert!(LiveMessage::decode(b"").is_err());

    // Unknown types, with and without bodies.
    for kind in (0..=u8::MAX).filter(|kind| !(1..=4).contains(kind)) {
        assert!(LiveMessage::decode(&[kind]).is_err());
        assert!(LiveMessage::decode(&[kind, 0, 0, 0]).is_err());
    }

    // Heartbeats carry exactly an eight-byte nonce.
    for kind in [2u8, 3] {
        for length in (0..=16).filter(|length| *length != 8) {
            let mut bytes = vec![kind];
            bytes.extend(std::iter::repeat_n(0, length));

            assert!(LiveMessage::decode(&bytes).is_err());
        }
    }

    // A close carries exactly one known reason.
    assert!(LiveMessage::decode(&[4]).is_err());
    assert!(LiveMessage::decode(&[4, 0, 0]).is_err());

    for code in 7..=u8::MAX {
        assert!(LiveMessage::decode(&[4, code]).is_err());
    }
}

#[test]
fn message_debug_output_hides_application_data() {
    let text = format!("{:?}", data(b"super secret"));

    assert!(!text.contains("secret"));
    assert!(text.contains("REDACTED"));

    let received = format!("{:?}", LiveRecv::Message(b"super secret".to_vec()));

    assert!(!received.contains("secret"));
}

// ---------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------

#[test]
fn default_and_fast_configurations_are_valid() {
    LiveConfig::new().validate().unwrap();
    fast().validate().unwrap();
}

#[test]
fn every_bound_is_enforced() {
    let ms = Duration::from_millis;
    let base = LiveConfig::new();

    let invalid = [
        base.with_max_message_len(0),
        base.with_max_message_len(MAX_LIVE_MESSAGE_LEN + 1),
        base.with_outbound_queue(0, 1 << 20),
        base.with_outbound_queue(1025, 1 << 20),
        base.with_outbound_queue(8, 1024),
        base.with_outbound_queue(8, (4 << 20) + 1),
        base.with_inbound_queue(0, 1 << 20),
        base.with_inbound_queue(1025, 1 << 20),
        base.with_inbound_queue(8, 1024),
        base.with_inbound_queue(8, (4 << 20) + 1),
        base.with_heartbeat_interval(ms(99)),
        base.with_heartbeat_interval(Duration::from_secs(3601)),
        base.with_pong_timeout(ms(99)),
        base.with_pong_timeout(Duration::from_secs(601)),
        base.with_write_stall_timeout(ms(99)),
        base.with_frame_timeout(Duration::from_secs(601)),
        base.with_close_timeout(ms(99)),
        base.with_close_timeout(Duration::from_secs(61)),
        base.with_max_backpressure_stall(ms(99)),
        base.with_key_expiry_margin(Duration::from_secs(301)),
        base.with_poll_interval(Duration::ZERO),
        base.with_poll_interval(Duration::from_secs(2)),
    ];

    for config in invalid {
        assert!(config.validate().is_err(), "{config:?}");
    }

    // The extremes themselves are allowed.
    base.with_max_message_len(MAX_LIVE_MESSAGE_LEN)
        .with_outbound_queue(1024, 4 << 20)
        .with_inbound_queue(1, MAX_LIVE_MESSAGE_LEN)
        .with_key_expiry_margin(Duration::ZERO)
        .with_poll_interval(ms(1))
        .validate()
        .unwrap();
}

#[test]
fn invalid_configuration_is_rejected_before_any_thread_starts() {
    let (a, _b) = memory_pair(1024);
    let (client_epoch, _) = epochs();

    let result = start(
        a,
        client_epoch,
        LiveConfig::new().with_max_message_len(0),
        None,
        None,
    );

    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

// ---------------------------------------------------------------------
// Frame reassembly
// ---------------------------------------------------------------------

fn frame_bytes(kind: FrameKind, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, kind, body).unwrap();
    bytes
}

/// Returns at most one byte per read and a timeout between bytes.
struct Trickle {
    bytes: Vec<u8>,
    position: usize,
    gap: bool,
}

impl Read for Trickle {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.gap = !self.gap;

        if self.gap {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }

        if self.position == self.bytes.len() {
            return Ok(0);
        }

        buffer[0] = self.bytes[self.position];
        self.position += 1;

        Ok(1)
    }
}

#[test]
fn assembler_keeps_partial_frames_across_timeouts() {
    let mut stream = frame_bytes(FrameKind::Encrypted, b"first body");
    stream.extend(frame_bytes(FrameKind::Encrypted, b"second"));

    let mut reader = Trickle {
        bytes: stream,
        position: 0,
        gap: false,
    };

    let mut assembler = FrameAssembler::new();
    let now = Instant::now();
    let mut frames = Vec::new();
    let mut saw_partial = false;

    loop {
        match assembler.poll(&mut reader, now).unwrap() {
            ReadProgress::Frame(body) => frames.push(body.to_vec()),
            ReadProgress::Partial => saw_partial = true,
            ReadProgress::Idle => {}
            ReadProgress::Eof => break,
        }
    }

    assert!(saw_partial);
    assert_eq!(frames, [b"first body".to_vec(), b"second".to_vec()]);
}

#[test]
fn assembler_rejects_invalid_frames_before_allocating_bodies() {
    let valid = frame_bytes(FrameKind::Encrypted, b"x");

    // Control frames never belong in a live session.
    let control = frame_bytes(FrameKind::Control, b"x");

    // Bad magic, zero length, and an oversized length.
    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xff;

    let mut zero = valid.clone();
    zero[5..9].copy_from_slice(&0u32.to_be_bytes());

    let mut huge = valid.clone();
    huge[5..9].copy_from_slice(&(MAX_BODY_LEN + 1).to_be_bytes());

    let mut huger = valid;
    huger[5..9].copy_from_slice(&u32::MAX.to_be_bytes());

    for bytes in [control, bad_magic, zero, huge, huger] {
        let mut reader = io::Cursor::new(bytes);
        let mut assembler = FrameAssembler::new();

        let error = assembler.poll(&mut reader, Instant::now()).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn assembler_distinguishes_clean_end_from_truncation() {
    let mut assembler = FrameAssembler::new();

    let mut empty = io::Cursor::new(Vec::<u8>::new());

    assert!(matches!(
        assembler.poll(&mut empty, Instant::now()).unwrap(),
        ReadProgress::Eof
    ));

    let whole = frame_bytes(FrameKind::Encrypted, b"abcdef");

    for length in 1..whole.len() {
        let mut reader = io::Cursor::new(whole[..length].to_vec());
        let mut assembler = FrameAssembler::new();

        let error = assembler.poll(&mut reader, Instant::now()).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{length}");
    }
}

#[test]
fn assembler_reports_overdue_frames_only_once_started() {
    let bytes = frame_bytes(FrameKind::Encrypted, b"abcdef");
    let limit = Duration::from_secs(5);
    let now = Instant::now();

    let mut assembler = FrameAssembler::new();

    assert!(!assembler.overdue(now + limit * 2, limit));

    let mut reader = Trickle {
        bytes: bytes[..3].to_vec(),
        position: 0,
        gap: true,
    };

    // Reads one byte, then times out: a frame has started.
    assert!(matches!(
        assembler.poll(&mut reader, now).unwrap(),
        ReadProgress::Partial
    ));
    assert!(!assembler.overdue(now + limit - Duration::from_millis(1), limit));
    assert!(assembler.overdue(now + limit, limit));
}

// ---------------------------------------------------------------------
// Heartbeat state
// ---------------------------------------------------------------------

#[test]
fn liveness_pings_after_silence_and_accepts_only_its_pong() {
    let config = LiveConfig::new()
        .with_heartbeat_interval(Duration::from_secs(10))
        .with_pong_timeout(Duration::from_secs(4));

    let t0 = Instant::now();
    let mut liveness = Liveness::new(&config, t0);
    let at = |seconds| t0 + Duration::from_secs(seconds);

    assert_eq!(liveness.poll(at(9)), LivenessAction::Nothing);

    let LivenessAction::SendPing(nonce) = liveness.poll(at(10)) else {
        panic!("expected a ping");
    };

    // Only one ping is ever outstanding.
    assert_eq!(liveness.poll(at(11)), LivenessAction::Nothing);

    assert!(liveness.on_pong(nonce + 1).is_err());
    assert_eq!(liveness.poll(at(13)), LivenessAction::Nothing);

    liveness.on_pong(nonce).unwrap();

    // A second pong for the same ping is unsolicited.
    assert!(liveness.on_pong(nonce).is_err());

    liveness.on_receive(at(14));

    assert_eq!(liveness.poll(at(23)), LivenessAction::Nothing);
    assert!(matches!(liveness.poll(at(24)), LivenessAction::SendPing(_)));
}

#[test]
fn liveness_times_out_an_unanswered_ping() {
    let config = LiveConfig::new()
        .with_heartbeat_interval(Duration::from_secs(10))
        .with_pong_timeout(Duration::from_secs(4));

    let t0 = Instant::now();
    let mut liveness = Liveness::new(&config, t0);

    assert!(matches!(
        liveness.poll(t0 + Duration::from_secs(10)),
        LivenessAction::SendPing(_)
    ));
    assert_eq!(
        liveness.poll(t0 + Duration::from_secs(13)),
        LivenessAction::Nothing
    );
    assert_eq!(
        liveness.poll(t0 + Duration::from_secs(14)),
        LivenessAction::TimedOut
    );
}

#[test]
fn liveness_treats_any_authenticated_frame_as_a_sign_of_life() {
    let config = LiveConfig::new()
        .with_heartbeat_interval(Duration::from_secs(10))
        .with_pong_timeout(Duration::from_secs(4));

    let t0 = Instant::now();
    let mut liveness = Liveness::new(&config, t0);

    assert!(matches!(
        liveness.poll(t0 + Duration::from_secs(10)),
        LivenessAction::SendPing(_)
    ));

    // Data arrives instead of a pong: the peer is alive, so the
    // deadline restarts from that frame.
    liveness.on_receive(t0 + Duration::from_secs(13));

    assert_eq!(
        liveness.poll(t0 + Duration::from_secs(16)),
        LivenessAction::Nothing
    );
    assert_eq!(
        liveness.poll(t0 + Duration::from_secs(17)),
        LivenessAction::TimedOut
    );
}

#[test]
fn liveness_suspension_does_not_blame_the_peer() {
    let config = LiveConfig::new()
        .with_heartbeat_interval(Duration::from_secs(10))
        .with_pong_timeout(Duration::from_secs(4));

    let t0 = Instant::now();
    let mut liveness = Liveness::new(&config, t0);

    assert!(matches!(
        liveness.poll(t0 + Duration::from_secs(10)),
        LivenessAction::SendPing(_)
    ));

    liveness.suspend(t0 + Duration::from_secs(13));

    assert_eq!(
        liveness.poll(t0 + Duration::from_secs(16)),
        LivenessAction::Nothing
    );
}

#[test]
fn liveness_limits_the_peer_ping_rate() {
    let t0 = Instant::now();
    let mut liveness = Liveness::new(&LiveConfig::new(), t0);

    liveness.on_peer_ping(t0).unwrap();

    assert!(liveness.on_peer_ping(t0).is_err());
    assert!(
        liveness
            .on_peer_ping(t0 + MIN_PEER_PING_SPACING - Duration::from_millis(1))
            .is_err()
    );
    assert!(liveness.on_peer_ping(t0 + MIN_PEER_PING_SPACING).is_ok());
}

// ---------------------------------------------------------------------
// Key ownership
// ---------------------------------------------------------------------

#[test]
fn split_halves_continue_counters_and_own_one_direction_each() {
    let (mut client, mut server) = epochs();

    // Key confirmation consumed sequence 0 in each direction.
    let confirmation = client.seal(MessagePurpose::KeyConfirmation, b"c").unwrap();
    server
        .open(confirmation.body(), MessagePurpose::KeyConfirmation)
        .unwrap();

    let (mut client_sender, mut client_receiver) = client.into_halves().unwrap();
    let (mut server_sender, mut server_receiver) = server.into_halves().unwrap();

    let now = Instant::now();

    let live = client_sender
        .seal(MessagePurpose::Live, b"one", now)
        .unwrap();

    assert_eq!(live.sequence(), 1);

    let opened = server_receiver
        .open(live.body(), MessagePurpose::Live, now)
        .unwrap();

    assert_eq!(opened.body(), b"one");

    // The two directions use different keys: a frame sealed for one
    // direction never opens in the other.
    let reply = server_sender
        .seal(MessagePurpose::Live, b"two", now)
        .unwrap();

    assert!(
        server_receiver
            .open(reply.body(), MessagePurpose::Live, now)
            .is_err()
    );

    // That failure disabled only that half.
    assert!(
        client_receiver
            .open(reply.body(), MessagePurpose::Live, now)
            .is_ok()
    );
    assert!(server_sender.seal(MessagePurpose::Live, b"x", now).is_ok());
}

#[test]
fn split_halves_report_and_enforce_limits_and_expiry() {
    let base = Instant::now();
    let (mut client, _) = epochs();

    client.set_expiry_for_test(base + Duration::from_secs(10));

    let (mut sender, mut receiver) = client.into_halves().unwrap();

    assert!(sender.remaining_lifetime(base) <= Duration::from_secs(10));
    assert_eq!(
        sender.remaining_lifetime(base + Duration::from_secs(11)),
        Duration::ZERO
    );

    sender.restrict_plaintext_capacity_for_test(10);

    assert_eq!(sender.remaining_capacity().0, 10);
    assert!(sender.max_application_payload_len().unwrap() > MAX_LIVE_MESSAGE_LEN);

    // A message that does not fit exhausts and disables the sender.
    assert!(sender.seal(MessagePurpose::Live, &[0; 11], base).is_err());
    assert_eq!(sender.remaining_capacity(), (0, 0));
    assert!(sender.seal(MessagePurpose::Live, b"x", base).is_err());

    // Expiry is enforced on both halves from the epoch's own deadline.
    let expired = base + Duration::from_secs(10);

    assert_eq!(
        receiver
            .open(&[0; 64], MessagePurpose::Live, expired)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );

    let (mut fresh, _) = epochs();
    fresh.set_expiry_for_test(base + Duration::from_secs(10));
    let (mut fresh_sender, _) = fresh.into_halves().unwrap();

    assert_eq!(
        fresh_sender
            .seal(MessagePurpose::Live, b"late", expired)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(fresh_sender.remaining_capacity(), (0, 0));
}

// ---------------------------------------------------------------------
// Independent traffic
// ---------------------------------------------------------------------

#[test]
fn both_endpoints_send_without_waiting_for_each_other() {
    let (client, server) = session_pair(fast());
    let wait = Duration::from_secs(1);

    // Nobody receives until everything has been sent: no turn-taking.
    for i in 0..50u8 {
        client.send(&[i], wait).unwrap();
        server.send(&[100 + i], wait).unwrap();
    }

    for i in 0..50u8 {
        assert_eq!(recv_message(&server, Duration::from_secs(2)), [i]);
        assert_eq!(recv_message(&client, Duration::from_secs(2)), [100 + i]);
    }

    client.close().unwrap();

    assert_eq!(
        expect_closed(&server, Duration::from_secs(2)),
        CloseReason::Normal
    );
}

#[test]
fn empty_and_maximum_size_messages_are_delivered() {
    let (client, server) = session_pair(fast());
    let largest = vec![0xAB; 4096];

    client.send(b"", Duration::from_secs(1)).unwrap();
    client.send(&largest, Duration::from_secs(1)).unwrap();

    assert!(recv_message(&server, Duration::from_secs(2)).is_empty());
    assert_eq!(recv_message(&server, Duration::from_secs(2)), largest);
}

fn spawn_senders(
    sender: Arc<LiveSender>,
    threads: usize,
    per_thread: usize,
) -> Vec<thread::JoinHandle<()>> {
    (0..threads)
        .map(|id| {
            let sender = Arc::clone(&sender);

            thread::spawn(move || {
                for counter in 0..per_thread {
                    let mut message = vec![id as u8];

                    message.extend_from_slice(&(counter as u32).to_be_bytes());
                    message.resize(5 + counter % 50, 0);

                    sender.send(&message, Duration::from_secs(10)).unwrap();
                }
            })
        })
        .collect()
}

fn spawn_checker(
    receiver: LiveReceiver,
    threads: usize,
    total: usize,
) -> thread::JoinHandle<Vec<u32>> {
    thread::spawn(move || {
        let mut next = vec![0u32; threads];
        let mut received = 0;
        let end = Instant::now() + Duration::from_secs(30);

        while received < total {
            match receiver.recv(Duration::from_millis(100)).unwrap() {
                LiveRecv::Message(message) => {
                    let id = usize::from(message[0]);
                    let counter =
                        u32::from_be_bytes([message[1], message[2], message[3], message[4]]);

                    // Ordered within each sending thread, none lost or repeated.
                    assert_eq!(counter, next[id]);

                    next[id] += 1;
                    received += 1;
                }
                LiveRecv::Timeout => assert!(Instant::now() < end, "traffic stalled"),
                LiveRecv::Closed(reason) => panic!("closed early: {reason:?}"),
            }
        }

        next
    })
}

#[test]
fn concurrent_bidirectional_traffic_is_complete_and_ordered() {
    const THREADS: usize = 4;
    const PER_THREAD: usize = 250;

    let (client, server) = session_pair(fast());
    let (client_sender, client_receiver) = client.split();
    let (server_sender, server_receiver) = server.split();

    let client_sender = Arc::new(client_sender);
    let server_sender = Arc::new(server_sender);

    let total = THREADS * PER_THREAD;

    let server_checker = spawn_checker(server_receiver, THREADS, total);
    let client_checker = spawn_checker(client_receiver, THREADS, total);

    let mut senders = spawn_senders(Arc::clone(&client_sender), THREADS, PER_THREAD);
    senders.extend(spawn_senders(
        Arc::clone(&server_sender),
        THREADS,
        PER_THREAD,
    ));

    for handle in senders {
        handle.join().unwrap();
    }

    for checker in [server_checker, client_checker] {
        assert_eq!(checker.join().unwrap(), vec![PER_THREAD as u32; THREADS]);
    }

    client_sender.close().unwrap();
}

#[test]
fn split_halves_work_independently_and_dropping_both_closes() {
    let (client, mut peer) = raw_pair(fast());
    let (sender, receiver) = client.split();

    drop(receiver);

    // The sending half alone keeps the session open.
    sender.send(b"still open", Duration::from_secs(1)).unwrap();

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(data(b"still open"))
    );
    assert!(!sender.is_closed());

    drop(sender);

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::Shutdown))
    );
}

// ---------------------------------------------------------------------
// Limits and backpressure
// ---------------------------------------------------------------------

#[test]
fn oversized_send_is_a_caller_error_that_leaves_the_session_open() {
    let (client, server) = session_pair(fast());

    let error = client
        .send(&vec![0; 4097], Duration::from_secs(1))
        .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    client.send(b"fine", Duration::from_secs(1)).unwrap();

    assert_eq!(recv_message(&server, Duration::from_secs(2)), b"fine");
}

#[test]
fn full_outbound_queue_is_backpressure_not_failure() {
    let config = fast()
        .with_outbound_queue(4, 16 * 1024)
        .with_inbound_queue(2, 8192);

    // A tiny pipe plus a tiny inbound queue make the peer "slow".
    let (a, b) = memory_pair(2048);
    let (client_epoch, server_epoch) = epochs();

    let client = start(a, client_epoch, config, None, None).unwrap();
    let server = start(b, server_epoch, config, None, None).unwrap();

    let mut queued = 0u8;
    let mut message = [7u8; 1000];
    let mut blocked = None;

    for _ in 0..5000 {
        message[0] = queued;

        match client.try_send(&message) {
            Ok(()) => queued += 1,
            Err(error) => {
                blocked = Some(error);
                break;
            }
        }

        thread::sleep(Duration::from_millis(1));
    }

    assert_eq!(blocked.unwrap().kind(), io::ErrorKind::WouldBlock);

    let waited = client
        .send(&message, Duration::from_millis(50))
        .unwrap_err();

    assert_eq!(waited.kind(), io::ErrorKind::TimedOut);
    assert!(!client.is_closed());

    // Once the peer reads, everything queued arrives, in order.
    for expected in 0..queued {
        let received = recv_message(&server, Duration::from_secs(3));

        assert_eq!(received.len(), 1000);
        assert_eq!(received[0], expected);
    }

    client.send(b"recovered", Duration::from_secs(3)).unwrap();

    assert_eq!(recv_message(&server, Duration::from_secs(3)), b"recovered");
    assert!(!client.is_closed());
    assert!(!server.is_closed());
}

#[test]
fn slow_consumer_is_disconnected_after_the_stall_limit() {
    let config = fast()
        .with_heartbeat_interval(Duration::from_secs(30))
        .with_inbound_queue(1, 4096)
        .with_max_backpressure_stall(Duration::from_millis(300));

    let (client, server) = session_pair(config);

    client.send(b"a", Duration::from_secs(1)).unwrap();
    client.send(b"b", Duration::from_secs(1)).unwrap();

    // The server application never calls recv.
    assert!(wait_until(Duration::from_secs(3), || server.is_closed()));

    let error = server.recv(Duration::from_millis(10)).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        expect_closed(&client, Duration::from_secs(3)),
        CloseReason::Overloaded
    );
}

#[test]
fn stalled_write_ends_the_session() {
    let (a, b) = memory_pair(256);
    let (client_epoch, _) = epochs();

    let client = start(a, client_epoch, fast(), None, None).unwrap();

    // The peer never reads, so a large message cannot be written.
    client.send(&[0; 3000], Duration::from_secs(1)).unwrap();

    let error = expect_failure(&client, Duration::from_secs(4));

    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(client.try_send(b"x").is_err());

    drop(b);
}

// ---------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------

#[test]
fn heartbeats_keep_an_idle_session_alive() {
    let (client, server) = session_pair(fast());

    // Far longer than the 400 ms pong timeout: only pings keep it alive.
    thread::sleep(Duration::from_millis(1500));

    assert!(!client.is_closed());
    assert!(!server.is_closed());
    assert!(matches!(
        client.recv(Duration::from_millis(1)).unwrap(),
        LiveRecv::Timeout
    ));

    client.send(b"still here", Duration::from_secs(1)).unwrap();

    assert_eq!(recv_message(&server, Duration::from_secs(2)), b"still here");
}

#[test]
fn a_ping_is_answered_with_the_same_nonce() {
    let (client, mut peer) = raw_pair(fast());

    peer.send(&LiveMessage::Ping(77));

    assert_eq!(
        peer.next(Duration::from_secs(1)),
        Some(LiveMessage::Pong(77))
    );
    assert!(!client.is_closed());
}

#[test]
fn an_unresponsive_peer_times_out_and_is_told() {
    let (client, mut peer) = raw_pair(fast());

    // The peer reads but never answers the heartbeat.
    assert!(matches!(
        peer.next(Duration::from_secs(2)),
        Some(LiveMessage::Ping(_))
    ));

    let error = expect_failure(&client, Duration::from_secs(3));

    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        peer.next(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::Timeout))
    );
}

// ---------------------------------------------------------------------
// Orderly close
// ---------------------------------------------------------------------

#[test]
fn close_delivers_queued_messages_before_the_close() {
    let (client, server) = session_pair(fast());

    for i in 0..10u8 {
        client.send(&[i], Duration::from_secs(1)).unwrap();
    }

    client.close().unwrap();

    assert!(client.is_closed());

    for i in 0..10u8 {
        assert_eq!(recv_message(&server, Duration::from_secs(2)), [i]);
    }

    assert_eq!(
        expect_closed(&server, Duration::from_secs(2)),
        CloseReason::Normal
    );

    // After the close, sending fails and receiving keeps reporting it.
    assert_eq!(
        server.try_send(b"late").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(matches!(
        server.recv(Duration::from_millis(1)).unwrap(),
        LiveRecv::Closed(CloseReason::Normal)
    ));
}

#[test]
fn simultaneous_close_succeeds_on_both_sides() {
    let (client, server) = session_pair(fast());

    let other = thread::spawn(move || server.close());

    client.close().unwrap();
    other.join().unwrap().unwrap();
}

#[test]
fn dropping_the_last_handle_closes_without_waiting() {
    let (client, mut peer) = raw_pair(fast());

    drop(client);

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::Shutdown))
    );

    // The I/O thread released the stream: the peer sees the end.
    assert!(peer.next(Duration::from_secs(2)).is_none());
}

#[test]
fn a_close_followed_by_disconnect_is_still_an_orderly_close() {
    let (client, mut peer) = raw_pair(fast());

    peer.send(&LiveMessage::Close(CloseReason::Overloaded));
    drop(peer);

    assert_eq!(
        expect_closed(&client, Duration::from_secs(2)),
        CloseReason::Overloaded
    );
}

#[test]
fn a_connection_that_ends_without_a_close_is_a_failure() {
    let (client, peer) = raw_pair(fast());

    drop(peer);

    let error = expect_failure(&client, Duration::from_secs(2));

    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(client.is_closed());
}

// ---------------------------------------------------------------------
// Key limits and lifetime
// ---------------------------------------------------------------------

#[test]
fn reaching_the_usage_limit_closes_in_an_orderly_way() {
    let config = fast().with_max_message_len(1024);
    let (a, b) = memory_pair(1 << 20);
    let (mut client_epoch, server_epoch) = epochs();

    // Enough for one message, not for another plus the close.
    client_epoch
        .restrict_capacity_for_test(3000, u64::MAX, None)
        .unwrap();

    let client = start(a, client_epoch, config, None, None).unwrap();
    let server = start(b, server_epoch, config, None, None).unwrap();

    client.send(&[1; 1000], Duration::from_secs(1)).unwrap();
    client.send(&[2; 1000], Duration::from_secs(1)).unwrap();

    assert_eq!(recv_message(&server, Duration::from_secs(2)), vec![1; 1000]);
    assert_eq!(
        expect_closed(&server, Duration::from_secs(2)),
        CloseReason::KeyLimit
    );
    assert_eq!(
        expect_closed(&client, Duration::from_secs(2)),
        CloseReason::KeyLimit
    );

    assert_eq!(
        client.try_send(b"x").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );

    // Not a failure: close() reports success.
    client.close().unwrap();
}

#[test]
fn key_lifetime_ends_the_session_before_it_expires() {
    let config = fast().with_key_expiry_margin(Duration::from_millis(600));
    let (a, b) = memory_pair(1 << 20);
    let (mut client_epoch, mut server_epoch) = epochs();

    for epoch in [&mut client_epoch, &mut server_epoch] {
        epoch
            .restrict_capacity_for_test(u64::MAX, u64::MAX, Some(Duration::from_millis(1500)))
            .unwrap();
    }

    let client = start(a, client_epoch, config, None, None).unwrap();
    let server = start(b, server_epoch, config, None, None).unwrap();

    assert_eq!(
        expect_closed(&client, Duration::from_secs(5)),
        CloseReason::KeyExpired
    );
    assert_eq!(
        expect_closed(&server, Duration::from_secs(5)),
        CloseReason::KeyExpired
    );
}

// ---------------------------------------------------------------------
// Hostile peers: every violation is one terminal failure
// ---------------------------------------------------------------------

#[test]
fn a_tampered_frame_disables_both_directions_and_discards_queued_messages() {
    let (client, mut peer) = raw_pair(fast());

    for i in 0..3u8 {
        peer.send(&data(&[i]));
    }

    let inner = data(b"tampered").encode();
    let mut body = peer.seal_inner(inner.as_slice());
    let last = body.len() - 1;

    body[last] ^= 1;
    peer.send_body(&body);

    // Wait without calling recv, so the three valid messages stay queued.
    assert!(wait_until(Duration::from_secs(2), || client.is_closed()));

    // Both directions are dead, and authentic-but-undelivered data is
    // discarded rather than delivered from a failed session.
    let error = client.recv(Duration::from_millis(10)).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(client.try_send(b"x").is_err());

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::ProtocolError))
    );
}

#[test]
fn a_replayed_frame_is_rejected() {
    let (client, mut peer) = raw_pair(fast());

    let inner = data(b"once").encode();
    let body = peer.seal_inner(inner.as_slice());

    peer.send_body(&body);
    peer.send_body(&body);

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn a_skipped_sequence_number_is_rejected() {
    let (client, mut peer) = raw_pair(fast());

    let first = data(b"dropped").encode();
    let second = data(b"delivered").encode();

    let _withheld = peer.seal_inner(first.as_slice());
    let body = peer.seal_inner(second.as_slice());

    peer.send_body(&body);

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn a_reflected_frame_is_rejected() {
    // The "peer" seals with the client-to-server key, as if it replayed
    // the client's own traffic back at it.
    let (client_epoch, _) = epochs();
    let reflector = KeyEpoch::for_client(material()).unwrap();

    let (client, mut peer) = raw_pair_with(client_epoch, reflector, fast());

    peer.send(&data(b"reflected"));

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn an_unsolicited_pong_is_a_protocol_error() {
    let (client, mut peer) = raw_pair(fast());

    peer.send(&LiveMessage::Pong(1));

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn a_ping_flood_is_a_protocol_error() {
    let (client, mut peer) = raw_pair(fast());

    peer.send(&LiveMessage::Ping(1));
    peer.send(&LiveMessage::Ping(2));

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn an_authenticated_message_of_unknown_type_is_a_protocol_error() {
    let (client, mut peer) = raw_pair(fast());

    let body = peer.seal_inner(&[9, 1, 2, 3]);

    peer.send_body(&body);

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn a_peer_message_above_the_local_limit_is_a_protocol_error() {
    let (client, mut peer) = raw_pair(fast().with_max_message_len(1024));

    peer.send(&data(&[0; 2000]));

    assert_protocol_failure(&client, &mut peer);
}

#[test]
fn garbage_on_the_wire_fails_without_a_reply() {
    let (client, mut peer) = raw_pair(fast());

    peer.transport.write_all(&[0xAA; 32]).unwrap();

    let error = expect_failure(&client, Duration::from_secs(2));

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(client.is_closed());
}

#[test]
fn a_frame_that_never_completes_times_out() {
    let (client, mut peer) = raw_pair(fast());

    let inner = data(b"slow").encode();
    let body = peer.seal_inner(inner.as_slice());
    let bytes = frame_bytes(FrameKind::Encrypted, &body);

    // Everything but the last few bytes, then silence.
    peer.transport.write_all(&bytes[..bytes.len() - 3]).unwrap();

    let error = expect_failure(&client, Duration::from_secs(3));

    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::Timeout))
    );
}

#[test]
fn failure_is_terminal_and_wakes_blocked_callers() {
    let (a, b) = memory_pair(256);
    let (client_epoch, _) = epochs();

    let config = fast().with_outbound_queue(1, 4096);
    let client = Arc::new(start(a, client_epoch, config, None, None).unwrap());

    // The I/O thread takes the first message and blocks writing it; the
    // second fills the single queue slot, so the next send must wait.
    client.send(&[0; 3000], Duration::from_secs(1)).unwrap();
    client.send(&[0; 3000], Duration::from_secs(1)).unwrap();

    let blocked = {
        let client = Arc::clone(&client);

        thread::spawn(move || client.send(&[1; 100], Duration::from_secs(30)))
    };

    let receiver = {
        let client = Arc::clone(&client);

        thread::spawn(move || client.recv(Duration::from_secs(30)))
    };

    // The stalled write ends the session; both calls return promptly
    // with the failure instead of waiting out their own timeouts.
    let started = Instant::now();

    assert!(blocked.join().unwrap().is_err());
    assert!(receiver.join().unwrap().is_err());
    assert!(started.elapsed() < Duration::from_secs(10));

    drop(b);
}

// ---------------------------------------------------------------------
// Full stack: TLS, negotiation, authentication, key establishment
// ---------------------------------------------------------------------

fn fixture(name: &str) -> io::Result<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("certs")
        .join(name);

    fs::read(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot read development fixture {}: {error}",
                path.display()
            ),
        )
    })
}

fn accept_one(listener: &TcpListener, timeout: Duration) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;

    let started = Instant::now();

    loop {
        if started.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "test server timed out waiting for a connection",
            ));
        }

        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;

                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

// Test double only. This is not a credential-verification algorithm.
struct LiveAuthenticator;

impl Authenticator for LiveAuthenticator {
    fn authenticate(&self, credentials: &[u8]) -> Result<ClientIdentity, AuthenticationError> {
        assert_eq!(credentials, b"live-test-credential");

        ClientIdentity::new("live-client").map_err(|_| AuthenticationError::Unavailable)
    }
}

const CREDENTIAL: &[u8] = b"live-test-credential";

fn tls_timeouts() -> io::Result<ConnectionTimeouts> {
    ConnectionTimeouts::new(
        Duration::from_secs(5),
        Duration::from_secs(3),
        Duration::from_secs(2),
    )
}

fn v3_server(
    padding: PaddingPolicy,
    modes: ModePolicy,
) -> io::Result<(Server, TcpListener, SocketAddr)> {
    let certificate = fixture("server.cert.der")?;
    let key = fixture("server.key.der")?;

    let server = Server::new(&[certificate.as_slice()], &key, tls_timeouts()?)?
        .with_session_modes(padding, modes);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;

    Ok((server, listener, address))
}

fn v3_client(
    address: SocketAddr,
    padding: PaddingPolicy,
    mode: SessionMode,
) -> io::Result<PendingClient> {
    let ca = fixture("ca.cert.der")?;

    PendingClient::connect_with_mode(
        address,
        "localhost",
        &[ca.as_slice()],
        Duration::from_secs(2),
        tls_timeouts()?,
        padding,
        mode,
    )
}

fn live_config() -> LiveConfig {
    LiveConfig::new().with_poll_interval(Duration::from_millis(2))
}

fn join<T>(handle: thread::JoinHandle<T>) -> io::Result<T> {
    handle
        .join()
        .map_err(|_| io::Error::other("test thread panicked"))
}

fn live_round_trip(padding: PaddingPolicy) -> io::Result<()> {
    let (server, listener, address) = v3_server(padding, ModePolicy::LiveOnly)?;

    let server_thread = thread::spawn(move || -> io::Result<String> {
        let socket = accept_one(&listener, Duration::from_secs(5))?;

        let session = server
            .accept(socket)?
            .authenticate(&LiveAuthenticator, Duration::from_secs(3))?
            .establish_live(Duration::from_secs(3), live_config())?;

        let identity = session
            .identity()
            .map(|identity| identity.as_str().to_owned())
            .ok_or_else(|| io::Error::other("server session has no identity"))?;

        assert!(session.connection_info().is_some());

        // The server speaks first, without any request.
        session.send(b"server hello", Duration::from_secs(2))?;

        loop {
            match session.recv(Duration::from_secs(5))? {
                LiveRecv::Message(message) => session.send(&message, Duration::from_secs(2))?,
                LiveRecv::Timeout => return Err(io::Error::other("echo server idle")),
                LiveRecv::Closed(reason) => {
                    assert_eq!(reason, CloseReason::Normal);

                    return Ok(identity);
                }
            }
        }
    });

    let client_result = (|| -> io::Result<()> {
        let session = v3_client(address, padding, SessionMode::Live)?
            .authenticate(CREDENTIAL, Duration::from_secs(3))?
            .establish_live(Duration::from_secs(3), live_config())?;

        assert!(session.identity().is_none());

        match session.recv(Duration::from_secs(3))? {
            LiveRecv::Message(message) => assert_eq!(message, b"server hello"),
            other => panic!("expected the server greeting, got {other:?}"),
        }

        let (sender, receiver) = session.split();
        let sender = Arc::new(sender);

        // Send and receive at the same time on the same connection.
        let writer = {
            let sender = Arc::clone(&sender);

            thread::spawn(move || -> io::Result<()> {
                for i in 0..100u32 {
                    sender.send(&i.to_be_bytes(), Duration::from_secs(5))?;
                }

                Ok(())
            })
        };

        for i in 0..100u32 {
            match receiver.recv(Duration::from_secs(5))? {
                LiveRecv::Message(message) => assert_eq!(message, i.to_be_bytes()),
                other => panic!("unexpected {other:?}"),
            }
        }

        join(writer)??;

        sender.close()
    })();

    let server_result = join(server_thread)?;

    client_result?;

    assert_eq!(server_result?, "live-client");

    Ok(())
}

#[test]
fn live_session_runs_over_tls_without_padding() -> io::Result<()> {
    live_round_trip(PaddingPolicy::Disabled)
}

#[test]
fn live_session_runs_over_tls_with_required_padding() -> io::Result<()> {
    live_round_trip(PaddingPolicy::Required)
}

fn mismatched_modes_fail_closed(modes: ModePolicy, requested: SessionMode) -> io::Result<()> {
    let (server, listener, address) = v3_server(PaddingPolicy::Optional, modes)?;

    let server_thread = thread::spawn(move || -> io::Result<()> {
        let socket = accept_one(&listener, Duration::from_secs(5))?;

        server.accept(socket).map(|_| ())
    });

    let client_result = v3_client(address, PaddingPolicy::Optional, requested).map(|_| ());

    // Neither side may continue, and nothing silently downgrades.
    assert!(join(server_thread)?.is_err());
    assert!(client_result.is_err());

    Ok(())
}

#[test]
fn a_live_client_is_refused_by_a_request_response_only_server() -> io::Result<()> {
    mismatched_modes_fail_closed(ModePolicy::RequestResponseOnly, SessionMode::Live)
}

#[test]
fn a_request_response_client_is_refused_by_a_live_only_server() -> io::Result<()> {
    mismatched_modes_fail_closed(ModePolicy::LiveOnly, SessionMode::RequestResponse)
}

#[test]
fn request_response_behaves_the_same_when_negotiated_over_v3() -> io::Result<()> {
    let (server, listener, address) = v3_server(PaddingPolicy::Optional, ModePolicy::Either)?;

    let server_thread = thread::spawn(move || -> io::Result<()> {
        let socket = accept_one(&listener, Duration::from_secs(5))?;

        let mut ready = server
            .accept(socket)?
            .authenticate(&LiveAuthenticator, Duration::from_secs(3))?
            .establish_keys(Duration::from_secs(3))?;

        assert_eq!(ready.receive_request(Duration::from_secs(3))?, b"ping");
        ready.respond(b"pong", Duration::from_secs(3))?;
        ready.close();

        Ok(())
    });

    let client_result = (|| -> io::Result<()> {
        let mut ready = v3_client(
            address,
            PaddingPolicy::Optional,
            SessionMode::RequestResponse,
        )?
        .authenticate(CREDENTIAL, Duration::from_secs(3))?
        .establish_keys(Duration::from_secs(3))?;

        assert_eq!(ready.request(b"ping", Duration::from_secs(3))?, b"pong");
        ready.close();

        Ok(())
    })();

    join(server_thread)??;

    client_result
}

#[test]
fn a_live_connection_refuses_request_response_key_establishment() -> io::Result<()> {
    let (server, listener, address) = v3_server(PaddingPolicy::Optional, ModePolicy::LiveOnly)?;

    let server_thread = thread::spawn(move || -> io::Result<()> {
        let socket = accept_one(&listener, Duration::from_secs(5))?;

        server
            .accept(socket)?
            .authenticate(&LiveAuthenticator, Duration::from_secs(3))?
            .establish_live(Duration::from_secs(3), live_config())
            .map(|_| ())
    });

    let authenticated = v3_client(address, PaddingPolicy::Optional, SessionMode::Live)?
        .authenticate(CREDENTIAL, Duration::from_secs(3))?;

    let error = authenticated
        .establish_keys(Duration::from_secs(3))
        .err()
        .expect("request/response keys must be refused on a live connection");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    // The connection was closed, so the server cannot finish either.
    assert!(join(server_thread)?.is_err());

    Ok(())
}

#[test]
fn establishing_live_without_negotiating_it_is_refused() -> io::Result<()> {
    let certificate = fixture("server.cert.der")?;
    let key = fixture("server.key.der")?;
    let ca = fixture("ca.cert.der")?;

    // A plain v1 server and client: live mode was never negotiated.
    let server = Server::new(&[certificate.as_slice()], &key, tls_timeouts()?)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;

    let server_thread = thread::spawn(move || -> io::Result<()> {
        let socket = accept_one(&listener, Duration::from_secs(5))?;

        server
            .accept(socket)?
            .authenticate(&LiveAuthenticator, Duration::from_secs(3))?
            .establish_keys(Duration::from_secs(3))
            .map(|_| ())
    });

    let authenticated = PendingClient::connect(
        address,
        "localhost",
        &[ca.as_slice()],
        Duration::from_secs(2),
        tls_timeouts()?,
    )?
    .authenticate(CREDENTIAL, Duration::from_secs(3))?;

    let error = authenticated
        .establish_live(Duration::from_secs(3), live_config())
        .unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(join(server_thread)?.is_err());

    Ok(())
}

#[test]
fn one_listener_serves_v1_and_live_clients_by_negotiated_mode() -> io::Result<()> {
    let certificate = fixture("server.cert.der")?;
    let key = fixture("server.key.der")?;
    let ca = fixture("ca.cert.der")?;

    let server = Server::new(&[certificate.as_slice()], &key, tls_timeouts()?)?
        .with_session_modes(PaddingPolicy::Optional, ModePolicy::Either)
        .with_v1_compatibility();

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;

    // Two connections, handled in the order they arrive, each routed by
    // the mode it negotiated.
    let server_thread = thread::spawn(move || -> io::Result<Vec<SessionMode>> {
        let mut seen = Vec::new();

        for _ in 0..2 {
            let socket = accept_one(&listener, Duration::from_secs(5))?;

            let authenticated = server
                .accept(socket)?
                .authenticate(&LiveAuthenticator, Duration::from_secs(3))?;

            let mode = authenticated.session_mode();

            seen.push(mode);

            match mode {
                SessionMode::RequestResponse => {
                    let mut ready = authenticated.establish_keys(Duration::from_secs(3))?;

                    assert_eq!(
                        ready.receive_request(Duration::from_secs(3))?,
                        b"v1 request"
                    );
                    ready.respond(b"v1 response", Duration::from_secs(3))?;
                    ready.close();
                }
                SessionMode::Live => {
                    let session =
                        authenticated.establish_live(Duration::from_secs(3), live_config())?;

                    match session.recv(Duration::from_secs(3))? {
                        LiveRecv::Message(message) => {
                            session.send(&message, Duration::from_secs(2))?;
                        }
                        other => panic!("unexpected {other:?}"),
                    }

                    assert!(matches!(
                        session.recv(Duration::from_secs(3))?,
                        LiveRecv::Closed(CloseReason::Normal)
                    ));
                }
            }
        }

        Ok(seen)
    });

    let client_result = (|| -> io::Result<()> {
        // An existing v1 client, unchanged.
        let mut ready = PendingClient::connect(
            address,
            "localhost",
            &[ca.as_slice()],
            Duration::from_secs(2),
            tls_timeouts()?,
        )?
        .authenticate(CREDENTIAL, Duration::from_secs(3))?
        .establish_keys(Duration::from_secs(3))?;

        assert_eq!(
            ready.request(b"v1 request", Duration::from_secs(3))?,
            b"v1 response"
        );
        ready.close();

        // A live client on the same port.
        let session = v3_client(address, PaddingPolicy::Optional, SessionMode::Live)?
            .authenticate(CREDENTIAL, Duration::from_secs(3))?
            .establish_live(Duration::from_secs(3), live_config())?;

        session.send(b"live hello", Duration::from_secs(2))?;

        match session.recv(Duration::from_secs(3))? {
            LiveRecv::Message(message) => assert_eq!(message, b"live hello"),
            other => panic!("unexpected {other:?}"),
        }

        session.close()
    })();

    let seen = join(server_thread)??;

    client_result?;

    assert_eq!(seen, [SessionMode::RequestResponse, SessionMode::Live]);

    Ok(())
}

#[test]
fn dropping_the_last_handle_still_delivers_queued_messages() {
    let (client, mut peer) = raw_pair(fast());

    for i in 0..5u8 {
        client.send(&[i], Duration::from_secs(1)).unwrap();
    }

    // Nothing waits for the peer, yet nothing queued is lost.
    drop(client);

    for i in 0..5u8 {
        assert_eq!(peer.next_non_ping(Duration::from_secs(2)), Some(data(&[i])));
    }

    assert_eq!(
        peer.next_non_ping(Duration::from_secs(2)),
        Some(LiveMessage::Close(CloseReason::Shutdown))
    );
}
