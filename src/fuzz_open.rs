//! Authenticated-envelope fuzz harnesses, absent from ordinary builds.
use crate::envelope::{
    AUTH_TAG_LEN, Direction, ENVELOPE_HEADER_LEN, EnvelopeHeader, MessagePurpose,
};
use crate::open::MessageOpener;
use crate::padding::PaddingMode;
use crate::seal::{MAX_PLAINTEXT_LEN, MessageSealer};
use std::io;

// Fixed keys, recreated owners, and repeated nonces are fuzz fixtures only.
// Never copy this construction pattern into production key management.
const KEY: [u8; 32] = [0x42; 32];
const WRONG_KEY: [u8; 32] = [0x99; 32];

fn sender() -> MessageSealer {
    MessageSealer::new_with_padding(&KEY, Direction::ClientToServer, PaddingMode::Disabled).unwrap()
}

fn receiver() -> MessageOpener {
    MessageOpener::new_with_padding(&KEY, Direction::ClientToServer, PaddingMode::Disabled).unwrap()
}

fn assert_disabled(receiver: &mut MessageOpener, valid_zero: &[u8]) {
    let error = receiver
        .open(valid_zero, MessagePurpose::Request)
        .unwrap_err();
    assert_eq!(error.to_string(), "application receiving key is disabled");
}

pub fn open_arbitrary(data: &[u8]) {
    let mut sender = sender();
    let zero = sender
        .seal(MessagePurpose::Request, b"known valid zero")
        .unwrap();
    let one = sender
        .seal(MessagePurpose::Request, b"known valid one")
        .unwrap();
    let mut receiver = receiver();
    match receiver.open(data, MessagePurpose::Request) {
        Ok(opened) => {
            let header = EnvelopeHeader::decode(&data[..ENVELOPE_HEADER_LEN]).unwrap();
            assert_eq!(header.direction(), Direction::ClientToServer);
            assert_eq!(header.purpose(), MessagePurpose::Request);
            assert_eq!(header.sequence(), 0);
            assert_eq!(
                opened.body().len() + ENVELOPE_HEADER_LEN + AUTH_TAG_LEN,
                data.len()
            );
            assert!(opened.body().len() <= MAX_PLAINTEXT_LEN);
            let next = receiver.open(one.body(), MessagePurpose::Request).unwrap();
            assert_eq!(next.body(), b"known valid one");
            assert!(receiver.open(data, MessagePurpose::Request).is_err());
            assert_disabled(&mut receiver, zero.body());
        }
        Err(_) => assert_disabled(&mut receiver, zero.body()),
    }
}

pub fn open_mutated(data: &[u8]) {
    let mode = data.first().copied().unwrap_or(0) % 8;
    let control = usize::from(u16::from_be_bytes([
        data.get(1).copied().unwrap_or(0),
        data.get(2).copied().unwrap_or(0),
    ]));
    let payload = data.get(3..).unwrap_or_default();
    let payload = &payload[..payload.len().min(MAX_PLAINTEXT_LEN)];
    let mut sender = sender();
    let valid = sender.seal(MessagePurpose::Request, payload).unwrap();
    let mut baseline = receiver();
    let opened = baseline
        .open(valid.body(), MessagePurpose::Request)
        .unwrap();
    assert_eq!(opened.body(), payload);

    let mut receiver = if mode == 5 {
        MessageOpener::new_with_padding(
            &WRONG_KEY,
            Direction::ClientToServer,
            PaddingMode::Disabled,
        )
        .unwrap()
    } else {
        receiver()
    };
    let mut modified = valid.body().to_vec();
    let mut expected = MessagePurpose::Request;
    match mode {
        0 => {
            let length = modified.len() - ENVELOPE_HEADER_LEN;
            let index = ENVELOPE_HEADER_LEN + control % length;
            modified[index] ^= 1_u8 << ((control / length) % 8);
        }
        1 => {
            let index = control % ENVELOPE_HEADER_LEN;
            modified[index] ^= 1_u8 << ((control / ENVELOPE_HEADER_LEN) % 8);
        }
        2 => {
            let length = control % modified.len();
            modified.truncate(length);
        }
        3 => modified.push(control as u8),
        4 => expected = MessagePurpose::KeyConfirmation,
        5 => {} // Unmodified envelope with the wrong receiving key.
        6 => {
            let first = receiver
                .open(valid.body(), MessagePurpose::Request)
                .unwrap();
            assert_eq!(first.body(), payload);
        }
        7 => {
            let next = sender.seal(MessagePurpose::Request, payload).unwrap();
            let header = EnvelopeHeader::decode(&next.body()[..ENVELOPE_HEADER_LEN]).unwrap();
            assert_eq!(header.sequence(), 1);
            modified = next.body().to_vec();
        }
        _ => unreachable!(),
    }
    assert!(receiver.open(&modified, expected).is_err());
    assert_disabled(&mut receiver, valid.body());
}

fn sealer_with(mode: PaddingMode) -> MessageSealer {
    MessageSealer::new_with_padding(&KEY, Direction::ClientToServer, mode).unwrap()
}

fn opener_with(mode: PaddingMode) -> MessageOpener {
    MessageOpener::new_with_padding(&KEY, Direction::ClientToServer, mode).unwrap()
}

pub fn open_padded(data: &[u8]) {
    let payload = &data[..data.len().min(MAX_PLAINTEXT_LEN)];
    let block = PaddingMode::Block { block_size: 256 };
    let maximum = block.max_payload_len().unwrap();

    // Padded round trip, size accounting and replay.
    let mut sealer = sealer_with(block);
    match sealer.seal(MessagePurpose::Request, payload) {
        Ok(sealed) => {
            assert!(payload.len() <= maximum);

            let encoded_len = block.encoded_len(payload.len()).unwrap();
            assert_eq!(encoded_len % 256, 0);
            assert_eq!(
                sealed.body().len(),
                ENVELOPE_HEADER_LEN + encoded_len + AUTH_TAG_LEN
            );

            let mut opener = opener_with(block);
            let opened = opener.open(sealed.body(), MessagePurpose::Request).unwrap();
            assert_eq!(opened.body(), payload);
            assert!(opener.open(sealed.body(), MessagePurpose::Request).is_err());

            // An unpadded opener authenticates the same body but must
            // return the padded plaintext, never the original payload.
            let mut raw_opener = opener_with(PaddingMode::Disabled);
            let raw = raw_opener
                .open(sealed.body(), MessagePurpose::Request)
                .unwrap();
            assert_eq!(raw.body().len(), encoded_len);
            assert_ne!(raw.body(), payload);
        }
        Err(error) => {
            assert!(payload.len() > maximum);
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

            // Current behaviour: oversize fails before a sequence is reserved.
            assert!(
                sealer
                    .seal(MessagePurpose::Request, b"still usable")
                    .is_ok()
            );
        }
    }

    // Authentic but non-canonical padding from an unpadded sender.
    let mut plain_sealer = sealer_with(PaddingMode::Disabled);
    let sealed = plain_sealer.seal(MessagePurpose::Request, payload).unwrap();
    let mut padded_opener = opener_with(block);

    match padded_opener.open(sealed.body(), MessagePurpose::Request) {
        Ok(opened) => {
            assert_eq!(block.encode(opened.body()).unwrap().as_slice(), payload);
            assert!(
                padded_opener
                    .open(sealed.body(), MessagePurpose::Request)
                    .is_err()
            );
        }
        Err(_) => assert_disabled(&mut padded_opener, sealed.body()),
    }

    // Key confirmation keeps its unpadded representation.
    let mut confirm_sealer = sealer_with(block);
    let confirm = confirm_sealer
        .seal(MessagePurpose::KeyConfirmation, payload)
        .unwrap();
    assert_eq!(
        confirm.body().len(),
        ENVELOPE_HEADER_LEN + payload.len() + AUTH_TAG_LEN
    );
    let mut confirm_opener = opener_with(block);
    let opened = confirm_opener
        .open(confirm.body(), MessagePurpose::KeyConfirmation)
        .unwrap();
    assert_eq!(opened.body(), payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_harness_checks_valid_and_malformed_inputs() {
        open_arbitrary(&[]);
        open_arbitrary(&[0; 128]);
        let mut sender = sender();
        let valid = sender
            .seal(MessagePurpose::Request, b"valid fuzz seed")
            .unwrap();
        open_arbitrary(valid.body());
        let mut tampered = valid.body().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        open_arbitrary(&tampered);
    }

    #[test]
    fn mutation_harness_exercises_all_modes_and_payload_boundaries() {
        for mode in 0..8 {
            for length in [0, 1, 256, MAX_PLAINTEXT_LEN] {
                let mut input = vec![mode, 0xff, 0xff];
                input.extend(vec![0xa5; length]);
                open_mutated(&input);
            }
        }
    }

    #[test]
    fn padded_harness_exercises_boundaries() {
        for length in [
            0, 1, 3, 4, 251, 252, 253, 255, 256, 257, 61_436, 61_437, 61_440,
        ] {
            for fill in [0, 0xa5, 0xff] {
                open_padded(&vec![fill; length]);
            }
        }

        let block = PaddingMode::Block { block_size: 256 };
        for length in [0, 1, 252, 253, 61_436] {
            let encoded = block.encode(&vec![0xa5; length]).unwrap();
            open_padded(encoded.as_slice());
        }
    }
}
