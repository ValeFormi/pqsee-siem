#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! QUIC Initial salt selection by version (RFC 9001 §5.2, RFC 9369 §3.3,
//! and the draft salts Zeek's analyzer accepts).
//!
//! From the crate root, run `verus --crate-type lib src/capture/quicsalt.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proof covers the selection:
//! each version maps to exactly the salt and label generation the
//! specification for that version assigns, and unlisted versions map to
//! none. The specification repeats each salt as printed in RFC 9001 §5.2,
//! RFC 9369 §3.3.1, and the drafts, transcribed separately from the
//! constants that Cargo builds, so the proof checks the version ranges and
//! that the two transcriptions agree byte for byte. It cannot show that
//! the printed salts derive the right keys: HKDF extraction stays in the
//! `hkdf` crate, and the RFC 9001, RFC 9369, and draft-29 Appendix A
//! vectors in `quic.rs` check the derived keys end to end.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    /// The salts as printed in RFC 9001 §5.2, RFC 9369 §3.3.1 and the
    /// drafts, transcribed separately from the constants below so the proof
    /// cross-checks the two transcriptions.
    pub open spec fn expected(version: u32) -> Option<([u8; 20], bool)> {
        if version == 0x6b33_43cf {
            Some((
                [
                    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                    0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
                ],
                true,
            ))
        } else if version == 0xff00_0016 || version == 0xface_b001 {
            Some((
                [
                    0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a, 0x96, 0xcd, 0x21, 0x51,
                    0x9e, 0xbd, 0x7a, 0x02, 0x64, 0x4a,
                ],
                false,
            ))
        } else if (version >= 0xff00_0017 && version <= 0xff00_001c)
            || (version >= 0xface_b002 && version <= 0xface_b013)
        {
            Some((
                [
                    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4,
                    0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02,
                ],
                false,
            ))
        } else if version >= 0xff00_001d && version <= 0xff00_0020 {
            Some((
                [
                    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
                    0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
                ],
                false,
            ))
        } else if version == 0x0000_0001 || (version >= 0xff00_0021 && version <= 0xff00_0022) {
            Some((
                [
                    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                    0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
                ],
                false,
            ))
        } else {
            None
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SALT_DRAFT22: [u8; 20] = [
    0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a, 0x96, 0xcd, 0x21, 0x51, 0x9e, 0xbd,
    0x7a, 0x02, 0x64, 0x4a,
];

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SALT_DRAFT23: [u8; 20] = [
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65,
    0xbe, 0xf9, 0xf5, 0x02,
];

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SALT_DRAFT29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

/// The Initial salt and whether the version uses v2's HKDF labels
/// (RFC 9369 §3.3.2) for `version`, over QUIC v1, v2, drafts 22-34, and
/// the mvfst versions Zeek decrypts.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures ret == expected(version),
))]
pub fn salt_for(version: u32) -> Option<([u8; 20], bool)> {
    match version {
        0x6b33_43cf => Some((SALT_V2, true)),
        0xff00_0016 | 0xface_b001 => Some((SALT_DRAFT22, false)),
        0xff00_0017..=0xff00_001c | 0xface_b002..=0xface_b013 => Some((SALT_DRAFT23, false)),
        0xff00_001d..=0xff00_0020 => Some((SALT_DRAFT29, false)),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Some((SALT_V1, false)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{SALT_DRAFT23, SALT_V1, SALT_V2, salt_for};

    #[test]
    fn version_selection_boundaries() {
        assert_eq!(salt_for(0x0000_0001), Some((SALT_V1, false)));
        assert_eq!(salt_for(0x6b33_43cf), Some((SALT_V2, true)));
        assert_eq!(salt_for(0xff00_0021).map(|s| s.0), Some(SALT_V1));
        assert_eq!(salt_for(0xff00_0017).map(|s| s.0), Some(SALT_DRAFT23));
        assert_eq!(salt_for(0xface_b013).map(|s| s.0), Some(SALT_DRAFT23));
        assert_eq!(salt_for(0xff00_0020).map(|s| s.1), Some(false));
        assert_eq!(salt_for(0xff00_0015), None);
        assert_eq!(salt_for(0xff00_0023), None);
        assert_eq!(salt_for(0x0000_0002), None);
        assert_eq!(salt_for(0), None);
    }
}
