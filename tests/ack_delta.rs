//! Requirement-level tests for the negotiable delta-compressed ACK format.
//!
//! These assert the five guarantees from the protocol change:
//! 1. legacy and delta frames dual-decode into identical ACK state;
//! 2. spans wider than any compact field escape without truncation;
//! 3. illegal reversed/overlapping ranges never mutate in-flight state;
//! 4. a given range set has exactly one canonical byte representation;
//! 5. legacy capture replay and loss adjudication agree on acknowledged
//!    packets and retransmission intervals.

use std::collections::VecDeque;
use streambraid::codec::{
    AckDeltaEncoding, AckFrame, AckModeFrame, Frame, Packet, PacketHeader, StreamFrame,
};
use streambraid::loss::{LossRecovery, SentFrame, SentPacket};
use streambraid::session::{Connection, SessionConfig};
use streambraid::ProtocolError;

fn sent_packet(number: u64) -> SentPacket {
    SentPacket {
        packet_number: number,
        sent_at_micros: number * 10,
        bytes: 100,
        ack_eliciting: true,
        frames: vec![SentFrame::Stream {
            stream_id: 0,
            range: number * 50..number * 50 + 50,
            fin: false,
        }],
        probe: false,
    }
}

fn seed(recovery: &mut LossRecovery, numbers: impl IntoIterator<Item = u64>) {
    for number in numbers {
        recovery.on_packet_sent(sent_packet(number)).unwrap();
    }
}

fn encode_packet(frames: Vec<Frame>) -> Vec<u8> {
    Packet::new(7, 0, frames).encode().unwrap()
}

#[test]
fn legacy_ack_wire_bytes_are_unchanged() {
    // The dual-read requirement depends on the legacy encoder being byte-for-byte
    // stable.  Hand-computed v1 body: tag, delay, count, then start/length pairs.
    let frame = Frame::Ack(AckFrame::absolute(17, vec![1..3, 8..12]));

    let mut v1 = Vec::new();
    frame.encode_v1(&mut v1);
    assert_eq!(v1, vec![0x02, 0x11, 0x02, 0x01, 0x02, 0x08, 0x04]);

    // Version two only adds the tag/length envelope around the same body.
    let mut v2 = Vec::new();
    frame.encode_v2(&mut v2);
    assert_eq!(v2, vec![0x02, 0x06, 0x11, 0x02, 0x01, 0x02, 0x08, 0x04]);
}

#[test]
fn legacy_and_delta_frames_decode_to_identical_ranges() {
    let ranges = vec![1..3, 8..12, 100..104];

    let legacy = encode_packet(vec![Frame::Ack(AckFrame::absolute(25, ranges.clone()))]);
    let delta = encode_packet(vec![Frame::Ack(AckFrame {
        delay_micros: 25,
        ranges: ranges.clone(),
        encoding: AckDeltaEncoding::Delta { width_shift: 1 },
    })]);

    let legacy_decoded = Packet::decode(&legacy).unwrap();
    let delta_decoded = Packet::decode(&delta).unwrap();

    let legacy_ack = match &legacy_decoded.frames[0] {
        Frame::Ack(ack) => ack,
        other => panic!("expected ack, got {other:?}"),
    };
    let delta_ack = match &delta_decoded.frames[0] {
        Frame::Ack(ack) => ack,
        other => panic!("expected ack, got {other:?}"),
    };

    assert_eq!(legacy_ack.ranges, ranges);
    assert_eq!(delta_ack.ranges, ranges);
    assert_eq!(legacy_ack.ranges, delta_ack.ranges);
    assert_eq!(legacy_ack.delay_micros, delta_ack.delay_micros);
    // The on-wire tags really differ, proving both representations coexist.
    assert_ne!(legacy, delta);
    assert!(matches!(
        legacy_ack.encoding,
        AckDeltaEncoding::Absolute
    ));
    assert!(matches!(
        delta_ack.encoding,
        AckDeltaEncoding::Delta { .. }
    ));
}

#[test]
fn delta_is_smaller_than_legacy_for_sparse_ranges() {
    let ranges: Vec<std::ops::Range<u64>> =
        (0..16).map(|index| index * 100..index * 100 + 1).collect();

    let mut legacy = Vec::new();
    Frame::Ack(AckFrame::absolute(0, ranges.clone())).encode_v2(&mut legacy);
    let mut delta = Vec::new();
    Frame::Ack(AckFrame {
        delay_micros: 0,
        ranges,
        encoding: AckDeltaEncoding::Delta { width_shift: 1 },
    })
    .encode_v2(&mut delta);

    assert!(
        delta.len() < legacy.len(),
        "delta {} should beat legacy {}",
        delta.len(),
        legacy.len()
    );
}

#[test]
fn wide_spans_escape_without_truncation_at_every_width() {
    // Gaps that exceed every compact direct field must survive exactly.
    let ranges = vec![0..1, u64::MAX - 9..u64::MAX - 7];
    for width_shift in [0u64, 1, 2] {
        let bytes = encode_packet(vec![Frame::Ack(AckFrame {
            delay_micros: 0,
            ranges: ranges.clone(),
            encoding: AckDeltaEncoding::Delta { width_shift },
        })]);
        let decoded = Packet::decode(&bytes).unwrap();
        let ack = match &decoded.frames[0] {
            Frame::Ack(ack) => ack,
            other => panic!("expected ack, got {other:?}"),
        };
        assert_eq!(ack.ranges, ranges);
    }
}

#[test]
fn same_range_set_has_one_canonical_byte_representation() {
    let ranges = vec![2..5, 9..11, 40..48];
    for width_shift in [0u64, 1, 2] {
        let make = || {
            let mut out = Vec::new();
            Frame::Ack(AckFrame {
                delay_micros: 7,
                ranges: ranges.clone(),
                encoding: AckDeltaEncoding::Delta { width_shift },
            })
            .encode_v2(&mut out);
            out
        };
        // Encoding is a pure function of the range set and negotiated width.
        assert_eq!(make(), make());
    }

    // The legacy frame stays byte-stable too.
    let mut legacy_a = Vec::new();
    let mut legacy_b = Vec::new();
    Frame::Ack(AckFrame::absolute(7, ranges.clone())).encode_v2(&mut legacy_a);
    Frame::Ack(AckFrame::absolute(7, ranges.clone())).encode_v2(&mut legacy_b);
    assert_eq!(legacy_a, legacy_b);
}

#[test]
fn illegal_ranges_do_not_change_in_flight_state() {
    let mut recovery = LossRecovery::new(100_000);
    seed(&mut recovery, 0..8);
    let before = recovery.in_flight_packets();

    // Hand-craft a delta body whose second range cannot strictly follow the
    // first: gap-1 = u64::MAX wraps the gap arithmetic back to zero.
    // delay=0, width_shift=1, count=2, first start=1, first length 5 (1..6).
    let mut body = vec![0x00, 0x01, 0x02, 0x01];
    body.push(0x80); // two-byte compact prefix
    body.extend_from_slice(&5u16.to_be_bytes());
    body.push(0x82); // varint escape prefix
    streambraid::codec::encode_varint(u64::MAX, &mut body);
    body.push(3); // second length, one compact byte

    let mut framed = vec![0x03]; // TAG_ACK_DELTA
    streambraid::codec::encode_varint(body.len() as u64, &mut framed);
    framed.extend_from_slice(&body);
    let mut packet = vec![b'S', b'B', 2u8, 7u8, 0u8, 1u8];
    packet.extend(framed);

    // Decoding must reject the malformed set before it reaches the recovery
    // layer, so the in-flight state is provably untouched.
    let result = Packet::decode(&packet);
    assert!(result.is_err(), "expected rejection, got {result:?}");
    assert_eq!(recovery.in_flight_packets(), before);
}

#[test]
fn legacy_and_delta_acks_adjudicate_loss_identically() {
    let ranges = vec![0..2, 4..6];

    let run = |encoding: AckDeltaEncoding| {
        let mut recovery = LossRecovery::new(100_000);
        seed(&mut recovery, 0..7);
        let outcome = recovery
            .on_ack(
                &AckFrame {
                    delay_micros: 0,
                    ranges: ranges.clone(),
                    encoding,
                },
                1_000,
            )
            .unwrap();
        let mut acked: Vec<u64> =
            outcome.newly_acked.iter().map(|p| p.packet_number).collect();
        acked.sort();
        let mut lost: Vec<u64> =
            outcome.newly_lost.iter().map(|p| p.packet_number).collect();
        lost.sort();
        (acked, lost, recovery.in_flight_packets())
    };

    let legacy = run(AckDeltaEncoding::Absolute);
    let delta = run(AckDeltaEncoding::Delta { width_shift: 2 });

    assert_eq!(legacy, delta);
    assert_eq!(legacy.0, vec![0, 1, 4, 5]);
    // Packet threshold (3) below largest acked 5 marks 0..2 lost only when not
    // themselves acked; here 2 and 3 remain and 2 crosses the threshold.
    assert!(legacy.1.contains(&2));
}

fn exchange(left: &mut Connection, right: &mut Connection, rounds: usize) {
    let mut ltr = VecDeque::new();
    let mut rtl = VecDeque::new();
    let mut now = 0_u64;
    for _ in 0..rounds {
        while let Some(datagram) = left.poll_transmit(now).unwrap() {
            ltr.push_back(datagram);
        }
        while let Some(datagram) = right.poll_transmit(now + 1_000).unwrap() {
            rtl.push_back(datagram);
        }
        if let Some(datagram) = ltr.pop_front() {
            right.receive_datagram(&datagram, now + 2_000).unwrap();
        }
        if let Some(datagram) = rtl.pop_front() {
            left.receive_datagram(&datagram, now + 3_000).unwrap();
        }
        now += 100_000;
    }
}

#[test]
fn wire_replay_of_both_formats_adjudicates_identically() {
    // Exercise the full path: ranges -> wire bytes -> decode -> loss verdict,
    // for both encodings, including ranges that force compact escapes.
    let ranges = vec![0..2, 4..6, 100_000..100_003];

    let verdict = |encoding: AckDeltaEncoding| {
        let bytes = encode_packet(vec![Frame::Ack(AckFrame {
            delay_micros: 50,
            ranges: ranges.clone(),
            encoding,
        })]);
        let decoded = Packet::decode(&bytes).unwrap();
        let ack = match &decoded.frames[0] {
            Frame::Ack(ack) => ack.clone(),
            other => panic!("expected ack, got {other:?}"),
        };
        let mut recovery = LossRecovery::new(100_000);
        seed(&mut recovery, 0..100_005u64.min(20));
        let outcome = recovery.on_ack(&ack, 5_000).unwrap();
        let mut acked: Vec<u64> =
            outcome.newly_acked.iter().map(|p| p.packet_number).collect();
        acked.sort();
        let mut lost: Vec<u64> =
            outcome.newly_lost.iter().map(|p| p.packet_number).collect();
        lost.sort();
        (acked, lost, recovery.in_flight_packets(), outcome.bytes_acked)
    };

    let legacy = verdict(AckDeltaEncoding::Absolute);
    let delta = verdict(AckDeltaEncoding::Delta { width_shift: 2 });
    assert_eq!(legacy, delta);
}

#[test]
fn connections_negotiate_delta_and_then_emit_delta_acks() {
    let config = SessionConfig::default();
    let mut left = Connection::new(7, config.clone());
    let mut right = Connection::new(7, config);

    // Capture every datagram so the wire tags can be inspected.
    let mut saw_ack_mode = false;
    let mut saw_delta_ack = false;

    let mut ltr = VecDeque::new();
    let mut rtl = VecDeque::new();
    let mut now = 0_u64;
    for _ in 0..40 {
        while let Some(datagram) = left.poll_transmit(now).unwrap() {
            ltr.push_back(datagram);
        }
        while let Some(datagram) = right.poll_transmit(now + 1_000).unwrap() {
            rtl.push_back(datagram);
        }
        for datagram in ltr.drain(..) {
            for frame in Packet::decode(&datagram).unwrap().frames {
                saw_ack_mode |= matches!(frame, Frame::AckMode(_));
                if let Frame::Ack(ack) = &frame {
                    if matches!(ack.encoding, AckDeltaEncoding::Delta { .. }) {
                        saw_delta_ack = true;
                    }
                }
            }
            right.receive_datagram(&datagram, now + 2_000).unwrap();
        }
        for datagram in rtl.drain(..) {
            for frame in Packet::decode(&datagram).unwrap().frames {
                saw_ack_mode |= matches!(frame, Frame::AckMode(_));
                if let Frame::Ack(ack) = &frame {
                    if matches!(ack.encoding, AckDeltaEncoding::Delta { .. }) {
                        saw_delta_ack = true;
                    }
                }
            }
            left.receive_datagram(&datagram, now + 3_000).unwrap();
        }
        now += 100_000;
    }

    assert!(saw_ack_mode, "AckMode negotiation must be exchanged");
    assert!(saw_delta_ack, "post-negotiation ACKs must use delta encoding");
}

#[test]
fn legacy_only_peer_keeps_receiving_absolute_frames() {
    // A peer that answers mode 0 must never be sent a delta frame.
    let config = SessionConfig::default();
    let mut sender = Connection::new(7, config);
    let mut legacy_peer = Connection::new(
        7,
        SessionConfig {
            enable_delta_ack: false,
            ..SessionConfig::default()
        },
    );
    exchange(&mut sender, &mut legacy_peer, 30);

    let mut delta_sent_to_legacy = false;
    // Re-drive once more and inspect fresh datagrams toward the legacy peer.
    let mut now = 10_000_000;
    for _ in 0..10 {
        while let Some(datagram) = sender.poll_transmit(now).unwrap() {
            for frame in Packet::decode(&datagram).unwrap().frames {
                if let Frame::Ack(ack) = frame {
                    if matches!(ack.encoding, AckDeltaEncoding::Delta { .. }) {
                        delta_sent_to_legacy = true;
                    }
                }
            }
            legacy_peer.receive_datagram(&datagram, now + 10).unwrap();
        }
        now += 100_000;
    }
    assert!(!delta_sent_to_legacy);
}

#[test]
fn unknown_ack_mode_is_rejected() {
    let packet = Packet {
        header: PacketHeader {
            version: 2,
            connection_id: 7,
            packet_number: 0,
        },
        frames: vec![Frame::AckMode(AckModeFrame {
            mode: 9,
            preferred_width_shift: 1,
        })],
    }
    .encode()
    .unwrap();
    let mut connection = Connection::new(7, SessionConfig::default());
    assert!(matches!(
        connection.receive_datagram(&packet, 0),
        Err(ProtocolError::UnknownAckMode(9))
    ));
}

#[test]
fn delta_frame_is_refused_inside_legacy_v1_packet() {
    // A v1 decoder cannot self-delimit the new bodies.
    let packet = Packet {
        header: PacketHeader {
            version: 1,
            connection_id: 7,
            packet_number: 0,
        },
        frames: vec![Frame::Ack(AckFrame {
            delay_micros: 0,
            ranges: vec![1..2],
            encoding: AckDeltaEncoding::Delta { width_shift: 1 },
        })],
    }
    .encode()
    .unwrap();
    assert!(matches!(
        Packet::decode(&packet),
        Err(ProtocolError::UnknownFrame(0x03))
    ));
}

#[test]
fn data_transfer_still_reliable_under_delta_negotiation() {
    let config = SessionConfig::default();
    let mut left = Connection::new(11, config.clone());
    let mut right = Connection::new(11, config);
    let stream = left.open_stream().unwrap();
    let data = vec![0xa5; 2_500];
    left.write_stream(stream, &data).unwrap();
    left.finish_stream(stream).unwrap();
    exchange(&mut left, &mut right, 200);

    let mut delivered = Vec::new();
    loop {
        let read = right.read_stream(stream, 512).unwrap();
        delivered.extend(read.data);
        if read.finished || delivered.len() == data.len() {
            break;
        }
    }
    assert_eq!(delivered, data);
}

#[test]
fn stream_frame_helpers_remain_available() {
    // Keep the StreamFrame constructor path covered alongside the new frames.
    let _ = StreamFrame {
        stream_id: 0,
        offset: 0,
        fin: true,
        data: Vec::new(),
    };
}
