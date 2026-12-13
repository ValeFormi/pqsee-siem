//! The header of one DER element (ITU-T X.690 §8.1.3, as used by the
//! certificates of RFC 5280).
//!
//! From the crate root, run `verus --crate-type lib src/capture/der.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the tag byte and
//! the length encoding: the short form (one byte, below 0x80) and the long
//! form (one to four length bytes, big-endian). The indefinite form, more
//! than four length bytes, and the multi-byte tag form (tag number 0x1f)
//! are rejected, exactly as `x509.rs` rejected them before this module
//! existed. Callers parse the contents the header frames, recursively if
//! they wish; nothing here proves anything about X.509 semantics, only
//! that the element boundary is where DER says it is.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn body_length(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 2
    {
        if bytes[1] < 0x80 {
            bytes[1] as int
        } else if bytes[1] & 0x7f == 1 {
            bytes[2] as int
        } else if bytes[1] & 0x7f == 2 {
            bytes[2] as int * 256 + bytes[3] as int
        } else if bytes[1] & 0x7f == 3 {
            bytes[2] as int * 65536 + bytes[3] as int * 256 + bytes[4] as int
        } else if bytes[1] & 0x7f == 4 {
            bytes[2] as int * 16777216 + bytes[3] as int * 65536
                + bytes[4] as int * 256 + bytes[5] as int
        } else {
            0
        }
    }

    pub open spec fn header_size(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 2
    {
        if bytes[1] < 0x80 {
            2
        } else {
            2 + (bytes[1] & 0x7f) as int
        }
    }

    pub open spec fn valid_header(bytes: Seq<u8>) -> bool {
        if bytes.len() < 2 {
            false
        } else if bytes[1] < 0x80 {
            true
        } else {
            bytes[1] & 0x7f >= 1 && bytes[1] & 0x7f <= 4
                && bytes.len() >= 2 + (bytes[1] & 0x7f) as int
        }
    }

    /// A single-tag element is fully present: one-byte tag, a length
    /// encoding the input covers, and a body the input covers.
    pub open spec fn complete(bytes: Seq<u8>) -> bool {
        bytes.len() >= 2 && bytes[0] & 0x1f != 0x1f && valid_header(bytes)
            && bytes.len() >= header_size(bytes) + body_length(bytes)
    }
}

/// Decode the header of the element at the front of `bytes`. On success
/// returns the tag byte, the offset where the body starts, and the total
/// size including the header. `None` when the bytes at the front are not
/// one complete element under the rules above.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => !complete(bytes@),
            Some((tag, body_start, total)) => complete(bytes@)
                && tag == bytes@[0]
                && body_start == header_size(bytes@)
                && total as int == header_size(bytes@) + body_length(bytes@)
                && total as int <= bytes.len(),
        },
))]
pub fn header(bytes: &[u8]) -> Option<(u8, usize, u64)> {
    let tag = *bytes.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *bytes.get(1)?;
    if first < 0x80 {
        let total = 2 + u64::from(first);
        if total > bytes.len() as u64 {
            return None;
        }
        return Some((tag, 2, total));
    }
    match first & 0x7f {
        1 => {
            let total = 3 + u64::from(*bytes.get(2)?);
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 3, total))
        }
        2 => {
            let length = u64::from(*bytes.get(2)?) * 256 + u64::from(*bytes.get(3)?);
            let total = 4 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 4, total))
        }
        3 => {
            let length = u64::from(*bytes.get(2)?) * 65536
                + u64::from(*bytes.get(3)?) * 256
                + u64::from(*bytes.get(4)?);
            let total = 5 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 5, total))
        }
        4 => {
            let length = u64::from(*bytes.get(2)?) * 16777216
                + u64::from(*bytes.get(3)?) * 65536
                + u64::from(*bytes.get(4)?) * 256
                + u64::from(*bytes.get(5)?);
            let total = 6 + length;
            if total > bytes.len() as u64 {
                return None;
            }
            Some((tag, 6, total))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::header;

    #[test]
    fn short_form() {
        // SEQUENCE of length 3: an INTEGER inside, as in a certificate.
        assert_eq!(header(&[0x30, 0x03, 0x02, 0x01, 0x05]), Some((0x30, 2, 5)));
        assert_eq!(header(&[0x30, 0x03, 0x02, 0x01]), None);
        assert_eq!(header(&[0x02, 0x00]), Some((0x02, 2, 2)));
        assert_eq!(header(&[0x02]), None);
        assert_eq!(header(&[]), None);
    }

    #[test]
    fn long_form() {
        let mut bytes = vec![0x30, 0x81, 0x80];
        bytes.resize(3 + 0x80, 0);
        assert_eq!(header(&bytes), Some((0x30, 3, 3 + 0x80)));
        bytes.pop();
        assert_eq!(header(&bytes), None);

        let mut bytes = vec![0x30, 0x82, 0x01, 0x00];
        bytes.resize(4 + 0x100, 0);
        assert_eq!(header(&bytes), Some((0x30, 4, 4 + 0x100)));

        let mut bytes = vec![0x30, 0x83, 0x01, 0x00, 0x00];
        bytes.resize(5 + 0x10000, 0);
        assert_eq!(header(&bytes), Some((0x30, 5, 5 + 0x10000)));

        let mut bytes = vec![0x30, 0x84, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5];
        assert_eq!(header(&bytes), Some((0x30, 6, 11)));
        bytes.pop();
        assert_eq!(header(&bytes), None);
    }

    #[test]
    fn rejected_forms() {
        // Indefinite length (0x80) and five length bytes.
        assert_eq!(header(&[0x30, 0x80, 0x02, 0x01, 0x05, 0, 0]), None);
        assert_eq!(header(&[0x30, 0x85, 0, 0, 0, 0, 1]), None);
        // Multi-byte tag form.
        assert_eq!(header(&[0x1f, 0x01, 0x00]), None);
        assert_eq!(header(&[0xbf, 0x01, 0x00]), None);
        // Length bytes themselves truncated.
        assert_eq!(header(&[0x30, 0x82, 0x01]), None);
        assert_eq!(header(&[0x30, 0x84, 0, 0, 0]), None);
    }

    #[test]
    fn maximal_declared_length_is_none_not_a_wrapped_total() {
        assert_eq!(header(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }
}
