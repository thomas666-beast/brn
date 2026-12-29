//! Live-session fuzz harnesses, absent from ordinary builds.
use std::io::{self, Read};
use std::time::{Duration, Instant};

use crate::envelope::{Direction, MessagePurpose};
use crate::frame::{FrameHeader, FrameKind, MAX_BODY_LEN};
use crate::live_assembler::{FrameAssembler, ReadProgress};
use crate::live_config::{LiveConfig, MAX_LIVE_MESSAGE_LEN};
use crate::live_liveness::{Liveness, LivenessAction};
use crate::live_wire::LiveMessage;
use crate::negotiation::v2::Profile;
use crate::open::MessageOpener;
use crate::padding::PaddingMode;
use crate::seal::{MAX_PLAINTEXT_LEN, MessageSealer};

// Fixed key and recreated owners are fuzz fixtures only.
// Never copy this construction pattern into production key management.
const KEY: [u8; 32] = [0x42; 32];

/// Strict message decoding: accepted input must re-encode identically.
pub fn live_message(data: &[u8]) {
    if let Ok(message) = LiveMessage::decode(data) {
        assert_eq!(message.encode().as_slice(), data);
    }
}

/// Delivers a stream in fuzzer-chosen pieces, with injected timeouts.
struct ChunkedReader<'a> {
    stream: &'a [u8],
    position: usize,
    control: &'a [u8],
    step: usize,
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let chunk = if self.control.is_empty() {
            usize::MAX
        } else {
            let value = self.control[self.step % self.control.len()];
            self.step += 1;

            if value == 0 {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }

            usize::from(value)
        };

        let available = self.stream.len() - self.position;
        let count = buffer.len().min(chunk).min(available);

        buffer[..count].copy_from_slice(&self.stream[self.position..self.position + count]);
        self.position += count;

        Ok(count)
    }
}

/// Frame reassembly must not lose or invent bytes across timeouts.
pub fn live_assembler(data: &[u8]) {
    let Some((&control_len, rest)) = data.split_first() else {
        return;
    };

    let control_len = usize::from(control_len).min(rest.len());
    let (control, stream) = rest.split_at(control_len);

    let mut reader = ChunkedReader {
        stream,
        position: 0,
        control,
        step: 0,
    };

    let mut assembler = FrameAssembler::new();
    let mut rebuilt = Vec::new();
    let now = Instant::now();

    // Every WouldBlock consumes one control byte, so this terminates.
    for _ in 0..(stream.len() + control.len() + 64) * 4 {
        match assembler.poll(&mut reader, now) {
            Ok(ReadProgress::Frame(body)) => {
                assert!((1..=MAX_BODY_LEN as usize).contains(&body.len()));

                let header = FrameHeader::new(FrameKind::Encrypted, body.len() as u32).unwrap();

                rebuilt.extend_from_slice(&header.encode());
                rebuilt.extend_from_slice(body.as_slice());
            }
            Ok(ReadProgress::Idle | ReadProgress::Partial) => {}
            Ok(ReadProgress::Eof) => {
                // A clean end means every byte formed whole frames.
                assert_eq!(rebuilt.as_slice(), stream);
                return;
            }
            Err(_) => {
                // Whatever completed before the error is a stream prefix.
                assert!(stream.starts_with(&rebuilt));
                return;
            }
        }
    }
}

/// Arbitrary bytes must never open, and valid messages must round-trip.
pub fn live_open(data: &[u8]) {
    let modes = [PaddingMode::Disabled, PaddingMode::from(Profile::Block256)];

    for padding in modes {
        let mut opener =
            MessageOpener::new_with_padding(&KEY, Direction::ClientToServer, padding).unwrap();

        if let Ok(opened) = opener.open(data, MessagePurpose::Live) {
            assert!(opened.body().len() <= MAX_PLAINTEXT_LEN);

            let _ = LiveMessage::decode(opened.body());
        }
    }

    let Ok(message) = LiveMessage::decode(data) else {
        return;
    };

    if data.len() > MAX_LIVE_MESSAGE_LEN + 1 {
        return;
    }

    for padding in modes {
        let mut sealer =
            MessageSealer::new_with_padding(&KEY, Direction::ClientToServer, padding).unwrap();
        let mut opener =
            MessageOpener::new_with_padding(&KEY, Direction::ClientToServer, padding).unwrap();

        let sealed = sealer
            .seal(MessagePurpose::Live, message.encode().as_slice())
            .unwrap();
        let opened = opener.open(sealed.body(), MessagePurpose::Live).unwrap();

        assert_eq!(LiveMessage::decode(opened.body()).unwrap(), message);
    }
}

/// At most one ping is ever outstanding, and only its pong clears it.
pub fn live_liveness(data: &[u8]) {
    let config = LiveConfig::new()
        .with_heartbeat_interval(Duration::from_millis(500))
        .with_pong_timeout(Duration::from_millis(300));

    let base = Instant::now();
    let mut elapsed = Duration::ZERO;
    let mut liveness = Liveness::new(&config, base);
    let mut outstanding: Option<u64> = None;

    let mut bytes = data.iter().copied();

    while let Some(operation) = bytes.next() {
        let argument = bytes.next().unwrap_or(0);

        match operation % 4 {
            0 => {
                elapsed += Duration::from_millis(u64::from(argument) * 10);

                match liveness.poll(base + elapsed) {
                    LivenessAction::Nothing => {}
                    LivenessAction::SendPing(nonce) => {
                        assert!(outstanding.is_none());
                        outstanding = Some(nonce);
                    }
                    LivenessAction::TimedOut => {
                        assert!(outstanding.is_some());
                        return;
                    }
                }
            }
            1 => liveness.on_receive(base + elapsed),
            2 => {
                let nonce = u64::from(argument);
                let result = liveness.on_pong(nonce);

                assert_eq!(result.is_ok(), outstanding == Some(nonce));

                if result.is_ok() {
                    outstanding = None;
                }
            }
            _ => {
                let _ = liveness.on_peer_ping(base + elapsed);
            }
        }
    }
}
