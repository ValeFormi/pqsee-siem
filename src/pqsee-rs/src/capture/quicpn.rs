//! QUIC packet-number decoding and nonce construction (RFC 9000 §17.3,
//! RFC 9001 §5.3).
//!
//! From the crate root, run `verus --crate-type lib src/capture/quicpn.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the length
//! nibble, the header-protection unmasking of the 1-to-4-byte packet
//! number, and the XOR of the packet number into the IV. AES header
//! protection and AES-GCM themselves stay in the `aes` and `aes-gcm`
//! crates; the RFC 9001 Appendix A vectors in `quic.rs` check the whole
//! path end to end.
//!
//! `unmask_pn` returns the packet number as sent, truncated to its 1 to 4
//! bytes. It does not reconstruct the full number from the largest
//! acknowledged one (RFC 9000 §17.1, Appendix A.3), because a passive
//! observer of Initial packets keeps no such state. Like Zeek, `quic.rs`
//! uses the truncated value in the nonce, which is exact while the packet
//! number fits its encoding, as it does for the small numbers of Initial
//! packets.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The packet-number length (RFC 9001 §5.4.1): the low two bits of the
/// first byte after header-protection removal, plus one.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures result as int == (((first ^ mask_first) & 0x03) as int) + 1,
))]
pub fn pn_length(first: u8, mask_first: u8) -> usize {
    usize::from((first ^ mask_first) & 0x03) + 1
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn pn_value(enc: Seq<u8>, mask: Seq<u8>) -> int
        recommends enc.len() >= 1 && enc.len() <= 4 && mask.len() >= enc.len()
    {
        if enc.len() == 1 {
            (enc[0] ^ mask[0]) as int
        } else if enc.len() == 2 {
            (enc[0] ^ mask[0]) as int * 256 + (enc[1] ^ mask[1]) as int
        } else if enc.len() == 3 {
            (enc[0] ^ mask[0]) as int * 65536 + (enc[1] ^ mask[1]) as int * 256
                + (enc[2] ^ mask[2]) as int
        } else {
            (enc[0] ^ mask[0]) as int * 16777216 + (enc[1] ^ mask[1]) as int * 65536
                + (enc[2] ^ mask[2]) as int * 256 + (enc[3] ^ mask[3]) as int
        }
    }
}

/// Unmask an encrypted packet number (RFC 9001 §5.4.3): XOR each byte
/// with the header-protection mask and read the result big-endian.
/// `None` outside the 1-to-4-byte range the length nibble can declare,
/// or when the mask is shorter than the packet number.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => enc.len() == 0 || enc.len() > 4 || mask.len() < enc.len(),
            Some(pn) => enc.len() >= 1 && enc.len() <= 4 && mask.len() >= enc.len()
                && pn as int == pn_value(enc@, mask@),
        },
))]
pub fn unmask_pn(enc: &[u8], mask: &[u8]) -> Option<u64> {
    match enc.len() {
        1 if mask.len() >= 1 => Some(u64::from(enc[0] ^ mask[0])),
        2 if mask.len() >= 2 => {
            Some(u64::from(enc[0] ^ mask[0]) * 256 + u64::from(enc[1] ^ mask[1]))
        }
        3 if mask.len() >= 3 => Some(
            u64::from(enc[0] ^ mask[0]) * 65536
                + u64::from(enc[1] ^ mask[1]) * 256
                + u64::from(enc[2] ^ mask[2]),
        ),
        4 if mask.len() >= 4 => Some(
            u64::from(enc[0] ^ mask[0]) * 16777216
                + u64::from(enc[1] ^ mask[1]) * 65536
                + u64::from(enc[2] ^ mask[2]) * 256
                + u64::from(enc[3] ^ mask[3]),
        ),
        _ => None,
    }
}

/// The AEAD nonce (RFC 9001 §5.3): the IV with its last eight bytes XORed
/// with the packet number encoded as a 64-bit big-endian integer.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result@[0] == iv@[0] && result@[1] == iv@[1]
        && result@[2] == iv@[2] && result@[3] == iv@[3]
        && result@[4] as int == (iv@[4] ^ (pn / 72057594037927936u64 % 256u64) as u8) as int
        && result@[5] as int == (iv@[5] ^ (pn / 281474976710656u64 % 256u64) as u8) as int
        && result@[6] as int == (iv@[6] ^ (pn / 1099511627776u64 % 256u64) as u8) as int
        && result@[7] as int == (iv@[7] ^ (pn / 4294967296u64 % 256u64) as u8) as int
        && result@[8] as int == (iv@[8] ^ (pn / 16777216u64 % 256u64) as u8) as int
        && result@[9] as int == (iv@[9] ^ (pn / 65536u64 % 256u64) as u8) as int
        && result@[10] as int == (iv@[10] ^ (pn / 256u64 % 256u64) as u8) as int
        && result@[11] as int == (iv@[11] ^ (pn % 256u64) as u8) as int,
))]
pub fn nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    nonce[4] ^= (pn / 72057594037927936 % 256) as u8;
    nonce[5] ^= (pn / 281474976710656 % 256) as u8;
    nonce[6] ^= (pn / 1099511627776 % 256) as u8;
    nonce[7] ^= (pn / 4294967296 % 256) as u8;
    nonce[8] ^= (pn / 16777216 % 256) as u8;
    nonce[9] ^= (pn / 65536 % 256) as u8;
    nonce[10] ^= (pn / 256 % 256) as u8;
    nonce[11] ^= (pn % 256) as u8;
    nonce
}

#[cfg(test)]
mod tests {
    use super::{nonce, pn_length, unmask_pn};

    #[test]
    fn length_nibble() {
        assert_eq!(pn_length(0xc0, 0), 1);
        assert_eq!(pn_length(0xc1, 0), 2);
        assert_eq!(pn_length(0xff, 0), 4);
        // Mask bits above the low two do not count.
        assert_eq!(pn_length(0xc0, 0xfd), 2);
    }

    #[test]
    fn unmasking() {
        assert_eq!(unmask_pn(&[0x05], &[0x07]), Some(2));
        assert_eq!(unmask_pn(&[0x01, 0x02], &[0x10, 0x20]), Some(0x1122));
        assert_eq!(unmask_pn(&[1, 2, 3], &[0, 0, 0]), Some(0x010203));
        assert_eq!(unmask_pn(&[1, 2, 3, 4], &[1, 1, 1, 1]), Some(0x00030205));
        assert_eq!(unmask_pn(&[], &[0]), None);
        assert_eq!(unmask_pn(&[1, 2, 3, 4, 5], &[0; 8]), None);
        assert_eq!(unmask_pn(&[1, 2], &[0]), None);
    }

    #[test]
    fn nonce_xor() {
        let iv = [0u8; 12];
        assert_eq!(nonce(&iv, 0), iv);
        assert_eq!(nonce(&iv, 1)[11], 1);
        assert_eq!(
            nonce(&iv, 0x0102_0304_0506_0708)[4..],
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        let iv = [9u8; 12];
        assert_eq!(nonce(&iv, 0xff00)[10], 9 ^ 0xff);
        assert_eq!(nonce(&iv, 0xff00)[..4], [9, 9, 9, 9]);
    }
}
