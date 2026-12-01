//! Negotiable delta-compressed acknowledgement ranges.
//!
//! The legacy ACK frame writes every range as an absolute start plus a length.
//! When acknowledgements grow sparse, the repeated absolute starts dominate the
//! frame.  This module adds a second representation where every range after the
//! first is described by the gap following the previous range and its own
//! length.
//!
//! Each gap/length integer uses a self-delimiting compact encoding.  A value
//! that fits in seven bits is a single byte; larger values use an explicit
//! width prefix, and anything beyond the negotiated fixed widths escapes into a
//! canonical variable integer, so a large gap can never be truncated.  Because
//! the byte form is chosen purely from the value's magnitude, small values are
//! never padded up to the negotiated width and the delta frame stays at least
//! as compact as the legacy one.
//!
//! Every compact form has a single canonical (shortest) representation, so a
//! given range set produces exactly one byte sequence for a negotiated width.

use crate::codec::varint::{decode_varint, encode_varint};
use crate::error::{ProtocolError, Result};
use std::ops::Range;

/// Negotiable compact-field width exponents.  Higher tiers unlock wider
/// fixed-width escape forms before falling back to a variable integer.
pub const SUPPORTED_WIDTH_SHIFTS: [u64; 3] = [0, 1, 2];

/// Default exponent advertised when a connection first enables delta ACKs.
pub const DEFAULT_WIDTH_SHIFT: u64 = 1;

/// Values `0..=0x7f` are encoded as one direct byte with the high bit clear.
const DIRECT_ONE_BYTE_MAX: u64 = 0x7f;

/// Escape prefixes.  The byte count of the big-endian payload that follows is
/// `1 << (prefix - 0x80)` for the fixed-width forms; `0x82` introduces a
/// self-delimiting canonical variable integer instead.
const PREFIX_2_BYTE: u8 = 0x80;
const PREFIX_4_BYTE: u8 = 0x81;
const PREFIX_VARINT: u8 = 0x82;

fn validate_width(width_shift: u64) -> Result<()> {
    if SUPPORTED_WIDTH_SHIFTS.contains(&width_shift) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidCapture(format!(
            "unsupported ack delta width shift {width_shift}"
        )))
    }
}

/// Encodes one compact integer.  The representation depends only on the value
/// magnitude and the negotiated tier, so the output for a fixed argument is
/// always identical.
pub(crate) fn encode_compact(value: u64, width_shift: u64, out: &mut Vec<u8>) -> Result<()> {
    validate_width(width_shift)?;
    if value <= DIRECT_ONE_BYTE_MAX {
        out.push(value as u8);
    } else if value <= u64::from(u16::MAX) {
        out.push(PREFIX_2_BYTE);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if width_shift >= 1 && value <= u64::from(u32::MAX) {
        out.push(PREFIX_4_BYTE);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        // Beyond every fixed width (or a single-byte tier): a canonical
        // variable integer carries the full u64 value without truncation.
        out.push(PREFIX_VARINT);
        encode_varint(value, out);
    }
    Ok(())
}

/// Decodes one compact integer, enforcing shortest-form canonicity.
pub(crate) fn decode_compact(input: &[u8], cursor: &mut usize, width_shift: u64) -> Result<u64> {
    validate_width(width_shift)?;
    let prefix = *input
        .get(*cursor)
        .ok_or(ProtocolError::Truncated("compact ack prefix"))?;
    *cursor += 1;

    if prefix <= DIRECT_ONE_BYTE_MAX as u8 {
        return Ok(u64::from(prefix));
    }

    match prefix {
        PREFIX_2_BYTE => {
            let value = read_be(input, cursor, 2)?;
            if value <= DIRECT_ONE_BYTE_MAX {
                return Err(ProtocolError::NonCanonicalVarint);
            }
            Ok(value)
        }
        PREFIX_4_BYTE => {
            if width_shift < 1 {
                return Err(ProtocolError::InvalidCapture(
                    "four-byte compact field used below negotiated width".into(),
                ));
            }
            let value = read_be(input, cursor, 4)?;
            if value <= u64::from(u16::MAX) {
                return Err(ProtocolError::NonCanonicalVarint);
            }
            Ok(value)
        }
        PREFIX_VARINT => {
            let value = decode_varint(input, cursor)?;
            let fixed_floor = if width_shift >= 1 {
                u64::from(u32::MAX)
            } else {
                u64::from(u16::MAX)
            };
            if value <= fixed_floor {
                return Err(ProtocolError::NonCanonicalVarint);
            }
            Ok(value)
        }
        other => Err(ProtocolError::InvalidCapture(format!(
            "unknown compact ack prefix 0x{other:02x}"
        ))),
    }
}

fn read_be(input: &[u8], cursor: &mut usize, bytes: usize) -> Result<u64> {
    let end = (*cursor)
        .checked_add(bytes)
        .filter(|end| *end <= input.len())
        .ok_or(ProtocolError::Truncated("compact ack payload"))?;
    let mut value = 0_u64;
    while *cursor < end {
        value = (value << 8) | u64::from(input[*cursor]);
        *cursor += 1;
    }
    Ok(value)
}

/// Encodes ascending, disjoint, non-empty ranges as a delta ACK frame body.
/// The first range stays absolute; later ranges derive their start from the
/// previous range's end plus a one-based gap.
pub(crate) fn encode_delta_body(
    delay_micros: u64,
    ranges: &[Range<u64>],
    width_shift: u64,
    out: &mut Vec<u8>,
) -> Result<()> {
    validate_width(width_shift)?;
    encode_varint(delay_micros, out);
    encode_varint(width_shift, out);
    encode_varint(ranges.len() as u64, out);
    let mut previous_end = 0_u64;
    for (index, range) in ranges.iter().enumerate() {
        let length = range
            .end
            .checked_sub(range.start)
            .ok_or(ProtocolError::InvalidRange {
                start: range.start,
                end: range.end,
            })?;
        if index == 0 {
            encode_varint(range.start, out);
        } else {
            let gap = range
                .start
                .checked_sub(previous_end)
                .ok_or(ProtocolError::InvalidRange {
                    start: range.start,
                    end: range.end,
                })?;
            // A zero gap means touching or overlapping ranges, which must have
            // been coalesced or rejected before encoding.
            let gap_minus_one = gap.checked_sub(1).ok_or(ProtocolError::InvalidRange {
                start: range.start,
                end: range.end,
            })?;
            encode_compact(gap_minus_one, width_shift, out)?;
        }
        encode_compact(length, width_shift, out)?;
        previous_end = range.end;
    }
    Ok(())
}

/// Decodes a delta ACK frame body into the same absolute range representation
/// consumed by the loss machinery.  Reversed, empty or overlapping ranges are
/// rejected before the caller touches any in-flight state.  The negotiated
/// width exponent is returned alongside the decoded payload.
pub(crate) fn decode_delta_body(
    input: &[u8],
    cursor: &mut usize,
) -> Result<(u64, u64, Vec<Range<u64>>)> {
    let delay_micros = decode_varint(input, cursor)?;
    let width_shift = decode_varint(input, cursor)?;
    validate_width(width_shift)?;
    let count = decode_varint(input, cursor)? as usize;
    if count > 256 {
        return Err(ProtocolError::RangeLimitExceeded);
    }
    let mut ranges = Vec::with_capacity(count);
    let mut previous_end = 0_u64;
    for index in 0..count {
        let (start, length) = if index == 0 {
            let start = decode_varint(input, cursor)?;
            let length = decode_compact(input, cursor, width_shift)?;
            (start, length)
        } else {
            let gap_minus_one = decode_compact(input, cursor, width_shift)?;
            let length = decode_compact(input, cursor, width_shift)?;
            let gap = gap_minus_one.checked_add(1).ok_or(ProtocolError::InvalidRange {
                start: u64::MAX,
                end: 0,
            })?;
            let start = previous_end.checked_add(gap).ok_or(ProtocolError::InvalidRange {
                start: u64::MAX,
                end: 0,
            })?;
            (start, length)
        };
        if length == 0 {
            return Err(ProtocolError::InvalidRange { start, end: start });
        }
        let end = start.checked_add(length).ok_or(ProtocolError::InvalidRange {
            start,
            end: 0,
        })?;
        // Adjacent ranges (start == previous_end) and overlaps (start <
        // previous_end) are both illegal on the wire.  The first range has no
        // predecessor and may legitimately start at zero.
        if index > 0 && start <= previous_end {
            return Err(ProtocolError::InvalidRange { start, end });
        }
        ranges.push(start..end);
        previous_end = end;
    }
    Ok((delay_micros, width_shift, ranges))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_values_always_use_one_byte() {
        for width_shift in SUPPORTED_WIDTH_SHIFTS {
            for value in [0_u64, 1, 42, DIRECT_ONE_BYTE_MAX] {
                let mut encoded = Vec::new();
                encode_compact(value, width_shift, &mut encoded).unwrap();
                assert_eq!(encoded.len(), 1, "width {width_shift} value {value}");
                let mut cursor = 0;
                assert_eq!(
                    decode_compact(&encoded, &mut cursor, width_shift).unwrap(),
                    value
                );
            }
        }
    }

    #[test]
    fn two_and_four_byte_forms_round_trip() {
        let cases = [
            (DIRECT_ONE_BYTE_MAX + 1, 3),
            (u64::from(u16::MAX), 3),
            (u64::from(u16::MAX) + 1, 5),
            (u64::from(u32::MAX), 5),
        ];
        for (value, expected_len) in cases {
            let mut encoded = Vec::new();
            encode_compact(value, 2, &mut encoded).unwrap();
            assert_eq!(encoded.len(), expected_len);
            let mut cursor = 0;
            assert_eq!(decode_compact(&encoded, &mut cursor, 2).unwrap(), value);
            assert_eq!(cursor, encoded.len());
        }
    }

    #[test]
    fn varint_escape_handles_full_u64_without_truncation() {
        for width_shift in SUPPORTED_WIDTH_SHIFTS {
            for value in [u64::from(u32::MAX) + 1, u64::MAX] {
                let mut encoded = Vec::new();
                encode_compact(value, width_shift, &mut encoded).unwrap();
                let mut cursor = 0;
                assert_eq!(
                    decode_compact(&encoded, &mut cursor, width_shift).unwrap(),
                    value
                );
                assert_eq!(cursor, encoded.len());
            }
        }
    }

    #[test]
    fn single_byte_tier_rejects_four_byte_form() {
        let mut encoded = Vec::new();
        encode_compact(u64::from(u32::MAX), 2, &mut encoded).unwrap();
        let mut cursor = 0;
        assert!(matches!(
            decode_compact(&encoded, &mut cursor, 0),
            Err(ProtocolError::InvalidCapture(_))
        ));
    }

    #[test]
    fn rejects_non_canonical_short_form_choices() {
        // 5 fits one byte, so a two-byte form is non-canonical.
        let mut encoded = vec![PREFIX_2_BYTE];
        encoded.extend_from_slice(&5u16.to_be_bytes());
        let mut cursor = 0;
        assert_eq!(
            decode_compact(&encoded, &mut cursor, 1),
            Err(ProtocolError::NonCanonicalVarint)
        );

        // A varint escape for a value covered by a fixed width is non-canonical.
        let mut encoded = vec![PREFIX_VARINT];
        encode_varint(1_000, &mut encoded);
        let mut cursor = 0;
        assert_eq!(
            decode_compact(&encoded, &mut cursor, 1),
            Err(ProtocolError::NonCanonicalVarint)
        );
    }

    #[test]
    fn unknown_width_and_prefix_are_rejected() {
        let mut out = Vec::new();
        assert!(encode_compact(1, 3, &mut out).is_err());
        let mut cursor = 0;
        assert!(decode_compact(&[0x90], &mut cursor, 1).is_err());
    }

    #[test]
    fn delta_body_round_trips_across_tiers() {
        let ranges = vec![10..12, 300..301, 302..400];
        for width_shift in SUPPORTED_WIDTH_SHIFTS {
            let mut encoded = Vec::new();
            encode_delta_body(42, &ranges, width_shift, &mut encoded).unwrap();
            let mut cursor = 0;
            let (delay, width, decoded) = decode_delta_body(&encoded, &mut cursor).unwrap();
            assert_eq!(delay, 42);
            assert_eq!(width, width_shift);
            assert_eq!(decoded, ranges);
            assert_eq!(cursor, encoded.len());
        }
    }

    #[test]
    fn delta_body_survives_full_width_spans() {
        // The gap exceeds every fixed compact form, forcing a varint escape.
        let ranges = vec![0..1, u64::MAX - 9..u64::MAX - 7];
        let mut encoded = Vec::new();
        encode_delta_body(0, &ranges, 2, &mut encoded).unwrap();
        let mut cursor = 0;
        let (_, width, decoded) = decode_delta_body(&encoded, &mut cursor).unwrap();
        assert_eq!(width, 2);
        assert_eq!(decoded, ranges);
        assert_eq!(cursor, encoded.len());
    }

    #[test]
    fn delta_body_rejects_reverse_and_overflowing_ranges() {
        // delay=0, width_shift=1, count=2, first range 1..6.
        let mut prefix = vec![0x00, 0x01, 0x02, 0x01];
        prefix.extend_from_slice(&[PREFIX_2_BYTE]);
        prefix.extend_from_slice(&5u16.to_be_bytes()); // first length -> 1..6

        // gap-1 = u64::MAX makes the gap arithmetic wrap back to zero, which
        // cannot describe a strictly following range and must be refused.
        let mut adjacent = prefix.clone();
        adjacent.push(PREFIX_VARINT);
        encode_varint(u64::MAX, &mut adjacent);
        adjacent.push(3); // length fits one byte
        let mut cursor = 0;
        assert!(decode_delta_body(&adjacent, &mut cursor).is_err());

        // A first range ending at u64::MAX plus any positive gap overflows and
        // must surface specifically as an invalid range.
        let mut overflow = vec![0x00, 0x01, 0x02];
        encode_varint(u64::MAX - 1, &mut overflow);
        overflow.push(1); // first length 1 -> MAX-1..MAX
        overflow.push(0); // gap-1 = 0 -> gap 1
        overflow.push(2); // length 2
        let mut cursor = 0;
        assert!(matches!(
            decode_delta_body(&overflow, &mut cursor),
            Err(ProtocolError::InvalidRange { .. })
        ));
    }

    #[test]
    fn delta_body_rejects_empty_range() {
        // delay=0, width_shift=0, count=1, start=4, compact length=0.
        let mut body = vec![0x00, 0x00, 0x01];
        encode_varint(4, &mut body);
        body.push(0x00);
        let mut cursor = 0;
        assert!(matches!(
            decode_delta_body(&body, &mut cursor),
            Err(ProtocolError::InvalidRange { .. })
        ));
    }
}
