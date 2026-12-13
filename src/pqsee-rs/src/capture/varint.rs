//! QUIC variable-length integers (RFC 9000 §16).
//!
//! From the crate root, run `verus --crate-type lib src/capture/varint.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The two most significant bits of
//! the first byte give the encoded length (1, 2, 4, or 8 bytes) and are not
//! part of the value. The proofs cover decoding and the consumed length
//! only. Callers advance their own cursors and interpret the value (packet
//! lengths, frame fields, connection IDs), as in `udp.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn encoded_size(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 1
    {
        if bytes[0] >> 6 == 0 {
            1
        } else if bytes[0] >> 6 == 1 {
            2
        } else if bytes[0] >> 6 == 2 {
            4
        } else {
            8
        }
    }

    pub open spec fn value(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 1
    {
        if bytes[0] >> 6 == 0 {
            (bytes[0] & 0x3f) as int
        } else if bytes[0] >> 6 == 1 {
            (bytes[0] & 0x3f) as int * 256 + bytes[1] as int
        } else if bytes[0] >> 6 == 2 {
            (bytes[0] & 0x3f) as int * 16777216 + bytes[1] as int * 65536
                + bytes[2] as int * 256 + bytes[3] as int
        } else {
            (bytes[0] & 0x3f) as int * 72057594037927936
                + bytes[1] as int * 281474976710656
                + bytes[2] as int * 1099511627776
                + bytes[3] as int * 4294967296
                + bytes[4] as int * 16777216
                + bytes[5] as int * 65536
                + bytes[6] as int * 256
                + bytes[7] as int
        }
    }
}

/// Decode the integer at the front of `bytes`, returning it and the number
/// of bytes consumed. `None` when `bytes` ends before the encoded length
/// the first byte declares.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() == 0 || bytes.len() < encoded_size(bytes@),
            Some((v, consumed)) => bytes.len() >= 1
                && consumed == encoded_size(bytes@)
                && consumed <= bytes.len()
                && v as int == value(bytes@),
        },
))]
pub fn decode(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    match first >> 6 {
        0 => Some((u64::from(first & 0x3f), 1)),
        1 => {
            let b1 = *bytes.get(1)?;
            Some((u64::from(first & 0x3f) * 256 + u64::from(b1), 2))
        }
        2 => {
            let b1 = *bytes.get(1)?;
            let b2 = *bytes.get(2)?;
            let b3 = *bytes.get(3)?;
            Some((
                u64::from(first & 0x3f) * 16777216
                    + u64::from(b1) * 65536
                    + u64::from(b2) * 256
                    + u64::from(b3),
                4,
            ))
        }
        _ => {
            let b1 = *bytes.get(1)?;
            let b2 = *bytes.get(2)?;
            let b3 = *bytes.get(3)?;
            let b4 = *bytes.get(4)?;
            let b5 = *bytes.get(5)?;
            let b6 = *bytes.get(6)?;
            let b7 = *bytes.get(7)?;
            Some((
                u64::from(first & 0x3f) * 72057594037927936
                    + u64::from(b1) * 281474976710656
                    + u64::from(b2) * 1099511627776
                    + u64::from(b3) * 4294967296
                    + u64::from(b4) * 16777216
                    + u64::from(b5) * 65536
                    + u64::from(b6) * 256
                    + u64::from(b7),
                8,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn lengths_and_values() {
        // 1 byte: prefix 00, at most 2^6 - 1.
        assert_eq!(decode(&[0x25]), Some((37, 1)));
        assert_eq!(decode(&[0x3f]), Some((63, 1)));
        // 2 bytes: prefix 01, at most 2^14 - 1.
        assert_eq!(decode(&[0x40, 0x00]), Some((0, 2)));
        assert_eq!(decode(&[0x7f, 0xff]), Some((0x3fff, 2)));
        assert_eq!(decode(&[0x40, 0x25, 0x99]), Some((37, 2)));
        // 4 bytes: prefix 10, at most 2^30 - 1.
        assert_eq!(decode(&[0x80, 0, 0, 0]), Some((0, 4)));
        assert_eq!(decode(&[0xbf, 0xff, 0xff, 0xff]), Some((0x3fff_ffff, 4)));
        assert_eq!(decode(&[0x80, 0x00, 0x40, 0x25]), Some((0x4025, 4)));
        // 8 bytes: prefix 11, at most 2^62 - 1.
        assert_eq!(decode(&[0xc0, 0, 0, 0, 0, 0, 0, 0]), Some((0, 8)));
        assert_eq!(decode(&[0xff; 8]), Some(((1u64 << 62) - 1, 8)));
        assert_eq!(decode(&[0xc0, 0, 0, 0, 0, 0, 0, 0x25]), Some((37, 8)));
    }

    #[test]
    fn truncated_encodings_are_none() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0x40]), None);
        assert_eq!(decode(&[0x80]), None);
        assert_eq!(decode(&[0x80, 0, 0]), None);
        assert_eq!(decode(&[0xc0, 0, 0, 0, 0, 0, 0]), None);
    }
}
