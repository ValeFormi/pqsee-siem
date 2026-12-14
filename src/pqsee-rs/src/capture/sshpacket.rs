//! Framing of one SSH binary packet (RFC 4253 §6).
//!
//! From the crate root, run `verus --crate-type lib src/capture/sshpacket.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the four-byte
//! `packet_length` field (§6.1) and the `padding_length` accounting at the
//! head of the packet (§6.1, §6.2) only. Callers handle buffering, the cap
//! Zeek 9 puts on `packet_length`, and message-body parsing.
//!
//! Two Zeek behaviors are preserved deliberately, quirks included. Zeek 9
//! clamps a declared length above 8 MiB instead of rejecting the packet,
//! so the cap is a parameter. And the minimum padding of four bytes that
//! §6.1 requires is not enforced: Zeek accepts any padding that leaves a
//! payload of zero or more bytes, and so does this decoder.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn packet_length(bytes: Seq<u8>) -> int
        recommends bytes.len() >= 4
    {
        bytes[0] as int * 16777216 + bytes[1] as int * 65536
            + bytes[2] as int * 256 + bytes[3] as int
    }

    pub open spec fn clamped_length(bytes: Seq<u8>, cap: Option<u32>) -> int
        recommends bytes.len() >= 4
    {
        match cap {
            None => packet_length(bytes),
            Some(c) => {
                if packet_length(bytes) < c as int {
                    packet_length(bytes)
                } else {
                    c as int
                }
            }
        }
    }
}

/// Decode the total size of the packet at the front of `bytes`, including
/// the four-byte length field, clamping the declared length at `cap` when
/// one is given. The body need not be present.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 4,
            Some(total) => bytes.len() >= 4
                && total == 4 + clamped_length(bytes@, cap),
        },
))]
pub fn declared_total(bytes: &[u8], cap: Option<u32>) -> Option<u64> {
    if bytes.len() < 4 {
        return None;
    }
    let length = bytes[0] as u32 * 16777216
        + bytes[1] as u32 * 65536
        + bytes[2] as u32 * 256
        + bytes[3] as u32;
    let length = match cap {
        Some(c) => length.min(c),
        None => length,
    };
    Some(4 + u64::from(length))
}

/// Split a complete packet (without its length field) into its padding
/// length, message number, and the length of the payload after the message
/// number. RFC 4253 §6 counts the message number as the first payload
/// byte, so that length is the RFC's payload length minus one. `None` when the packet is
/// too short or the padding overruns it, which the caller reports as a
/// malformed packet, as `ssh.rs` did with its wrapping subtraction.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < 2 || bytes@[0] as int + 2 > bytes.len(),
            Some((padding, msg, payload)) => bytes.len() >= 2
                && padding == bytes@[0]
                && msg == bytes@[1]
                && payload as int + padding as int + 2 == bytes.len(),
        },
))]
pub fn layout(bytes: &[u8]) -> Option<(u8, u8, usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let padding = bytes[0];
    if padding as usize + 2 > bytes.len() {
        return None;
    }
    Some((padding, bytes[1], bytes.len() - padding as usize - 2))
}

#[cfg(test)]
mod tests {
    use super::{declared_total, layout};

    #[test]
    fn length_field_is_big_endian() {
        assert_eq!(declared_total(&[0, 0], None), None);
        assert_eq!(declared_total(&[0, 0, 0, 5], None), Some(9));
        assert_eq!(
            declared_total(&[0x01, 0, 0, 0], None),
            Some(4 + 0x0100_0000)
        );
        assert_eq!(
            declared_total(&[0xff, 0xff, 0xff, 0xff], None),
            Some(4 + 0xffff_ffffu64)
        );
    }

    #[test]
    fn cap_clamps_only_above() {
        let big = [0x00, 0x80, 0x00, 0x00]; // 8 MiB
        assert_eq!(
            declared_total(&big, Some(8 * 1024 * 1024)),
            Some(4 + 8 * 1024 * 1024)
        );
        assert_eq!(declared_total(&big, Some(100)), Some(104));
        assert_eq!(declared_total(&[0, 0, 0, 5], Some(100)), Some(9));
    }

    #[test]
    fn padding_accounts_for_every_byte() {
        // padding_length, message 20 (SSH_MSG_NEWKEYS), no payload, 4 pad bytes.
        assert_eq!(layout(&[4, 20, 1, 2, 3, 4]), Some((4, 20, 0)));
        // A payload of three bytes between message number and padding.
        assert_eq!(layout(&[2, 5, 9, 9, 9, 7, 7]), Some((2, 5, 3)));
        // Zero padding is accepted, as Zeek accepts it.
        assert_eq!(layout(&[0, 21]), Some((0, 21, 0)));
    }

    #[test]
    fn overrun_and_short_packets_are_none() {
        assert_eq!(layout(&[]), None);
        assert_eq!(layout(&[3]), None);
        // Padding claims more bytes than the packet holds.
        assert_eq!(layout(&[9, 20, 1, 2]), None);
        // Exactly fitting padding is not an overrun.
        assert_eq!(layout(&[2, 20, 1, 2]), Some((2, 20, 0)));
    }
}
