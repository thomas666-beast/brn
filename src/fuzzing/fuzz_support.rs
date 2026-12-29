//! Internal parser fuzz entry points. Not included in ordinary builds.

use crate::auth_wire::{AuthenticationReply, AuthenticationRequest, MAX_CREDENTIAL_BYTES};
use crate::envelope::{AUTH_TAG_LEN, ENVELOPE_HEADER_LEN, EnvelopeHeader};
use crate::frame::{FrameHeader, FrameKind, HEADER_LEN, MAX_BODY_LEN};
use crate::key_wire::KeyOffer;

pub fn frame_header(data: &[u8]) {
    if let Ok(header) = FrameHeader::decode(data) {
        assert_eq!(data.len(), HEADER_LEN);
        assert!((1..=MAX_BODY_LEN).contains(&header.body_len()));
        assert_eq!(header.encode().as_slice(), data);
        assert_eq!(
            FrameHeader::new(header.kind(), header.body_len()).unwrap(),
            header
        );
    }
}

pub fn authentication(data: &[u8]) {
    if let Ok(request) = AuthenticationRequest::decode(data) {
        assert!((1..=MAX_CREDENTIAL_BYTES).contains(&request.credentials().len()));
        let encoded = request.encode();
        assert_eq!(encoded.as_slice(), data);
        let rebuilt = AuthenticationRequest::new(request.credentials()).unwrap();
        assert_eq!(rebuilt.credentials(), request.credentials());
    }
    if let Ok(reply) = AuthenticationReply::decode(data) {
        assert_eq!(reply.encode().as_slice(), data);
    }
}

pub fn key_offer(data: &[u8]) {
    if let Ok(keys) = KeyOffer::decode(data) {
        let canonical = KeyOffer::from_keys(&keys);
        assert_eq!(canonical.body(), data);
    }
}

pub fn envelope_header(data: &[u8]) {
    if let Ok(header) = EnvelopeHeader::decode(data) {
        assert_eq!(data.len(), ENVELOPE_HEADER_LEN);
        assert_eq!(header.encode().as_slice(), data);
        assert_eq!(
            EnvelopeHeader::new(header.direction(), header.purpose(), header.sequence()).unwrap(),
            header
        );
        let domain = b"BRN-AEAD-V1\0";
        let aad = header.authenticated_data(AUTH_TAG_LEN).unwrap();
        let outer = FrameHeader::new(
            FrameKind::Encrypted,
            (ENVELOPE_HEADER_LEN + AUTH_TAG_LEN) as u32,
        )
        .unwrap();
        assert_eq!(&aad[..domain.len()], domain);
        assert_eq!(
            &aad[domain.len()..domain.len() + HEADER_LEN],
            &outer.encode()
        );
        assert_eq!(&aad[domain.len() + HEADER_LEN..], data);
    }
}

pub fn padding(data: &[u8]) {
    use crate::padding::PaddingMode;
    use crate::seal::MAX_PLAINTEXT_LEN;
    use zeroize::Zeroizing;

    // Include oversized plaintexts without making allocations unbounded.
    if data.len() > MAX_PLAINTEXT_LEN + 256 {
        return;
    }

    for mode in [
        PaddingMode::Disabled,
        PaddingMode::Block { block_size: 256 },
    ] {
        let maximum = mode.max_payload_len().unwrap();

        // Treat arbitrary input as a candidate encoded envelope.
        if let Ok(decoded) = mode.decode(Zeroizing::new(data.to_vec())) {
            assert!(decoded.len() <= maximum);

            // Accepted envelopes must have the canonical representation.
            let encoded = mode.encode(decoded.as_slice()).unwrap();
            assert_eq!(encoded.as_slice(), data);
        }

        // Independently treat the same input as an original payload.
        match mode.encode(data) {
            Ok(encoded) => {
                assert!(data.len() <= maximum);
                assert_eq!(encoded.len(), mode.encoded_len(data.len()).unwrap());
                assert!(encoded.len() <= MAX_PLAINTEXT_LEN);

                if let PaddingMode::Block { block_size } = mode {
                    assert_eq!(encoded.len() % block_size, 0);
                }

                let decoded = mode.decode(encoded).unwrap();
                assert_eq!(decoded.as_slice(), data);
            }
            Err(error) => {
                assert!(data.len() > maximum);
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            }
        }
    }
}

pub fn v2_hello(data: &[u8]) {
    use crate::negotiation::NegotiationMessage;
    use crate::negotiation::v2::{Hello, Profile, Profiles};

    let offers = [
        Profiles::UNPADDED_ONLY,
        Profiles::PADDED_ONLY,
        Profiles::BOTH,
    ];

    if let Ok(hello) = Hello::decode(data) {
        assert_eq!(data.len(), 5);
        assert_eq!(hello.encode().as_slice(), data);
        assert!(NegotiationMessage::decode(data).is_err());

        match hello {
            Hello::Client { supported } => {
                assert!(
                    supported.contains(Profile::Unpadded) || supported.contains(Profile::Block256)
                );

                for server in offers {
                    match server.select(supported) {
                        Ok(selected) => {
                            assert!(server.contains(selected));
                            assert!(supported.contains(selected));
                            assert_eq!(supported.accept(selected).unwrap(), selected);

                            if server.contains(Profile::Block256)
                                && supported.contains(Profile::Block256)
                            {
                                assert_eq!(selected, Profile::Block256);
                            }
                        }
                        Err(_) => {
                            assert!(
                                !(server.contains(Profile::Unpadded)
                                    && supported.contains(Profile::Unpadded))
                            );
                            assert!(
                                !(server.contains(Profile::Block256)
                                    && supported.contains(Profile::Block256))
                            );
                        }
                    }
                }
            }
            Hello::Server { selected } => {
                for offer in offers {
                    match offer.accept(selected) {
                        Ok(accepted) => {
                            assert_eq!(accepted, selected);
                            assert!(offer.contains(selected));
                        }
                        Err(_) => assert!(!offer.contains(selected)),
                    }
                }
            }
        }
    }

    if let Ok(message) = NegotiationMessage::decode(data) {
        assert_eq!(data.len(), 3);
        assert_eq!(message.encode().as_slice(), data);
        assert!(Hello::decode(data).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Direction, MessagePurpose};
    use crate::keys::TemporaryKeys;

    #[test]
    fn valid_seed_inputs_exercise_each_parser_harness() {
        frame_header(&FrameHeader::new(FrameKind::Control, 1).unwrap().encode());
        frame_header(
            &FrameHeader::new(FrameKind::Encrypted, MAX_BODY_LEN)
                .unwrap()
                .encode(),
        );
        let request = AuthenticationRequest::new(b"disposable-fuzz-fixture")
            .unwrap()
            .encode();
        authentication(request.as_slice());
        authentication(&AuthenticationReply::Accepted.encode());
        authentication(&AuthenticationReply::Rejected.encode());
        let mut bytes = [0x11; 64];
        bytes[32..].fill(0x22);
        let keys = TemporaryKeys::from_bytes(&bytes).unwrap();
        key_offer(KeyOffer::from_keys(&keys).body());
        for (direction, purpose) in [
            (Direction::ClientToServer, MessagePurpose::KeyConfirmation),
            (Direction::ServerToClient, MessagePurpose::KeyConfirmation),
            (Direction::ClientToServer, MessagePurpose::Request),
            (Direction::ServerToClient, MessagePurpose::Response),
        ] {
            envelope_header(&EnvelopeHeader::new(direction, purpose, 0).unwrap().encode());
        }
    }

    #[test]
    fn malformed_smoke_inputs_return_without_panicking() {
        for length in 0..=128 {
            for fill in [0, 0xff] {
                let data = vec![fill; length];
                frame_header(&data);
                authentication(&data);
                key_offer(&data);
                envelope_header(&data);
            }
        }
    }

    #[test]
    fn padding_harness_exercises_boundaries() {
        for length in [
            0, 1, 3, 4, 251, 252, 253, 255, 256, 257, 61_436, 61_437, 61_440, 61_441,
        ] {
            for fill in [0, 0xa5, 0xff] {
                padding(&vec![fill; length]);
            }
        }

        let mode = crate::padding::PaddingMode::Block { block_size: 256 };

        for length in [0, 1, 252, 253, 61_436] {
            let encoded = mode.encode(&vec![0xa5; length]).unwrap();
            padding(encoded.as_slice());
        }
    }

    #[test]
    fn v2_hello_harness_exercises_valid_and_malformed_inputs() {
        use crate::negotiation::NegotiationMessage;
        use crate::negotiation::v2::{Hello, Profile, Profiles};

        for hello in [
            Hello::Client {
                supported: Profiles::UNPADDED_ONLY,
            },
            Hello::Client {
                supported: Profiles::PADDED_ONLY,
            },
            Hello::Client {
                supported: Profiles::BOTH,
            },
            Hello::Server {
                selected: Profile::Unpadded,
            },
            Hello::Server {
                selected: Profile::Block256,
            },
        ] {
            v2_hello(&hello.encode());
        }

        v2_hello(&NegotiationMessage::ClientHello.encode());
        v2_hello(&NegotiationMessage::ServerHello.encode());

        for tag in 0..=3_u8 {
            for version in [0_u16, 1, 2, 3] {
                for bits in 0..=4_u16 {
                    let v = version.to_be_bytes();
                    let b = bits.to_be_bytes();
                    v2_hello(&[tag, v[0], v[1], b[0], b[1]]);
                }
            }
        }

        for length in 0..=8 {
            v2_hello(&vec![0; length]);
            v2_hello(&vec![0xff; length]);
        }
    }
}
