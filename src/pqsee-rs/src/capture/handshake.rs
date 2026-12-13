//! Framing of one TLS Handshake message (RFC 8446 §4).
//!
//! From the crate root, run `verus --crate-type lib src/capture/handshake.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the four-byte
//! header and message boundary only. Callers handle buffering and body parsing.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn frame_size(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 4
    {
        4 + bytes[1] as int * 65536 + bytes[2] as int * 256 + bytes[3] as int
    }
}

/// Decode the declared size, including the header, before the body arrives.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 4,
            Some(size) => bytes.len() >= 4 && 4 <= size <= 0x1000003
                && size == frame_size(bytes@),
        },
))]
pub fn declared_size(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 4 {
        return None;
    }
    let length = (bytes[1] as usize * 256 + bytes[2] as usize) * 256 + bytes[3] as usize;
    Some(4 + length)
}

/// Return the type and exclusive end of the first complete message.
/// A partial header or body needs more data. Leave any trailing bytes for the next call.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 4 || frame_size(bytes@) > bytes.len(),
            Some((kind, end)) => 4 <= end <= bytes.len()
                && kind == bytes@[0]
                && end == frame_size(bytes@),
        },
))]
pub fn first_message(bytes: &[u8]) -> Option<(u8, usize)> {
    let Some(end) = declared_size(bytes) else {
        return None;
    };
    if end > bytes.len() {
        return None;
    }
    Some((bytes[0], end))
}

#[cfg(test)]
mod tests {
    use super::{declared_size, first_message};

    #[test]
    fn header_does_not_require_the_body() {
        assert_eq!(declared_size(&[1, 255, 255]), None);
        assert_eq!(declared_size(&[1, 255, 255, 255]), Some(4 + 0xffffff));
    }

    #[test]
    fn fragmented_and_coalesced_messages() {
        let bytes = [1, 0, 0, 2, 0xaa, 0xbb, 14, 0, 0, 0];
        for split in 0..6 {
            assert_eq!(first_message(&bytes[..split]), None);
        }
        for split in 6..=bytes.len() {
            assert_eq!(first_message(&bytes[..split]), Some((1, 6)));
        }
        assert_eq!(first_message(&bytes[6..]), Some((14, 4)));
    }

    #[test]
    fn big_endian_length_uses_all_three_bytes() {
        let mut bytes = vec![0; 4 + 0x010203];
        bytes[..4].copy_from_slice(&[2, 1, 2, 3]);
        assert_eq!(first_message(&bytes), Some((2, bytes.len())));
        bytes.pop();
        assert_eq!(first_message(&bytes), None);
        assert_eq!(first_message(&[1, 255, 255, 255]), None);
    }
}
