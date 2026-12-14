#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
//! Walking DNS names and resource-record headers (RFC 1035 §3.1, §4.1.3,
//! §4.1.4).
//!
//! From the crate root, run `verus --crate-type lib src/capture/dnsname.rs`
//! with Verus 0.2026.12.06.d8ac11a and Rust 1.100.1. Cargo builds the same
//! functions without the specifications. The proofs cover the offset
//! arithmetic of name compression: labels stay inside the message,
//! pointers go strictly backwards (which ends loops), at most 64 pointers
//! are followed, and the returned offset is where the name ends as
//! written. Rendering the name to text, with its escaping and its
//! 1024-byte cap, stays with `dns.rs`: it calls this walker for offsets
//! and its own `name()` for text, and the two agree on every input the
//! differential tests probe. The record-header step covers the fixed
//! type/class/TTL/rdlength fields after a name (§4.1.3).
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
    /// Walk labels from `at` until the root byte or a compression
    /// pointer: `(kind, x, y)` with kind 0 = root at `x` (offset just
    /// past the zero byte), kind 1 = pointer at `x` to target `y`.
    pub open spec fn labels_from(bytes: Seq<u8>, at: int) -> Option<(int, int, int)>
        recommends at >= 0 && at <= bytes.len()
        decreases bytes.len() - at,
    {
        if at >= bytes.len() {
            None
        } else {
            let b: u8 = bytes[at];
            if b >> 6 == 0 {
                if b == 0 {
                    Some((0, at + 1, 0))
                } else if at + 1 + b as int > bytes.len() {
                    None
                } else {
                    labels_from(bytes, at + 1 + b as int)
                }
            } else if b >> 6 == 3 {
                if at + 2 > bytes.len() {
                    None
                } else {
                    Some((1, at, (b % 64) as int * 256 + bytes[at + 1] as int))
                }
            } else {
                None
            }
        }
    }

    /// Follow a name from `at` to its end as written: `budget` pointers
    /// remain allowed, `saved` is -1 until the first pointer, then the
    /// offset just past it, which is where the name as written ends.
    pub open spec fn skip_from(bytes: Seq<u8>, at: int, budget: nat, saved: int) -> Option<int>
        recommends at >= 0 && at <= bytes.len() && budget <= 64
            && (saved == -1 || (saved >= 0 && saved <= bytes.len()))
        decreases budget,
    {
        match labels_from(bytes, at) {
            None => None,
            Some((kind, x, y)) => {
                if kind == 0 {
                    Some(if saved >= 0 { saved } else { x })
                } else if kind == 1 {
                    if budget == 0 || y >= x || y >= bytes.len() {
                        None
                    } else {
                        skip_from(bytes, y, (budget - 1) as nat,
                            if saved >= 0 { saved } else { x + 2 })
                    }
                } else {
                    None
                }
            }
        }
    }
}

/// Walk labels from `at` to the root byte or a compression pointer, by
/// the rules of `labels_from`: `(0, end, 0)` for the root, `(1, at, target)`
/// for a pointer at `at`.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    requires at <= bytes.len(),
    ensures
        match ret {
            None => labels_from(bytes@, at as int) == None,
            Some((k, x, y)) => labels_from(bytes@, at as int) == Some((k as int, x as int, y as int))
                && (k == 0 || k == 1)
                && x <= bytes.len()
                && (k == 1 ==> x as int + 2 <= bytes.len() as int),
        },
))]
fn scan_labels(bytes: &[u8], at: usize) -> Option<(usize, usize, usize)> {
    let mut pos = at;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant pos <= bytes.len()
            && labels_from(bytes@, pos as int) == labels_from(bytes@, at as int),
        decreases bytes.len() - pos,
    ))]
    loop {
        if pos >= bytes.len() {
            return None;
        }
        let b = bytes[pos] as usize;
        match b >> 6 {
            0 => {
                if b == 0 {
                    return Some((0, pos + 1, 0));
                }
                if b > bytes.len() - pos - 1 {
                    return None;
                }
                pos += 1 + b;
            }
            3 => {
                if bytes.len() - pos < 2 {
                    return None;
                }
                return Some((1, pos, (b % 64) * 256 + bytes[pos + 1] as usize));
            }
            _ => return None,
        }
    }
}

/// The offset just past the name written at `at` (§4.1.4): labels up to
/// the root, or up to the first pointer, which must point strictly
/// backwards. At most 64 pointers are followed.
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            None => skip_from(bytes@, at as int, 64, -1) == None,
            Some(n) => skip_from(bytes@, at as int, 64, -1) == Some(n as int),
        },
))]
pub fn name_after(bytes: &[u8], at: usize) -> Option<usize> {
    if at > bytes.len() {
        return None;
    }
    let mut pos = at;
    let mut budget = 64usize;
    let mut saved: Option<usize> = None;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant pos <= bytes.len() && budget <= 64
            && (saved.is_none() || saved.unwrap() <= bytes.len())
            && skip_from(bytes@, pos as int, budget as nat,
                match saved { None => -1, Some(s) => s as int })
                == skip_from(bytes@, at as int, 64, -1),
        decreases budget,
    ))]
    loop {
        let Some((kind, x, y)) = scan_labels(bytes, pos) else {
            return None;
        };
        if kind == 0 {
            return Some(match saved {
                Some(s) => s,
                None => x,
            });
        }
        if budget == 0 || y >= x || y >= bytes.len() {
            return None;
        }
        if saved.is_none() {
            saved = Some(x + 2);
        }
        pos = y;
        budget -= 1;
    }
}

/// The fixed fields of a resource record after its owner name (RFC 1035
/// §4.1.3): returns the record type, the length of the RDATA, and the
/// (start, end) range of the RDATA.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            None => bytes.len() < at as int + 10
                || bytes@[at as int + 8] as int * 256 + bytes@[at as int + 9] as int > bytes.len() as int - at as int - 10,
            Some((rrtype, rdlen, start, end)) => bytes.len() >= at as int + 10
                && rrtype as int == bytes@[at as int] as int * 256 + bytes@[at as int + 1] as int
                && rdlen as int == bytes@[at as int + 8] as int * 256 + bytes@[at as int + 9] as int
                && start as int == at as int + 10
                && end as int == start as int + rdlen as int
                && end <= bytes.len(),
        },
))]
pub fn rr_at(bytes: &[u8], at: usize) -> Option<(u16, u16, usize, usize)> {
    if bytes.len().saturating_sub(at) < 10 {
        return None;
    }
    let rrtype = bytes[at] as u16 * 256 + bytes[at + 1] as u16;
    let rdlen = bytes[at + 8] as u16 * 256 + bytes[at + 9] as u16;
    if usize::from(rdlen) > bytes.len() - at - 10 {
        return None;
    }
    Some((rrtype, rdlen, at + 10, at + 10 + usize::from(rdlen)))
}

#[cfg(test)]
mod tests {
    use super::{name_after, rr_at};

    fn wire(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in text.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn names_without_pointers() {
        let message = wire("www.example.edu");
        assert_eq!(name_after(&message, 0), Some(message.len()));
        assert_eq!(name_after(&[0], 0), Some(1));
        assert_eq!(name_after(&[], 0), None);
        assert_eq!(name_after(&[3, b'a'], 0), None);
        // Reserved label types (top bits 01 and 10) are rejected.
        assert_eq!(name_after(&[0x40, 0], 0), None);
        assert_eq!(name_after(&[0x80, 0], 0), None);
    }

    #[test]
    fn names_with_pointers() {
        let mut message = wire("example.edu");
        let name_at = message.len();
        message.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 0]);
        assert_eq!(name_after(&message, name_at), Some(name_at + 6));
        // A pointer to itself and a forward pointer are rejected.
        assert_eq!(name_after(&[0xc0, 0], 0), None);
        assert_eq!(name_after(&[0, 0xc0, 3], 1), None);
        // A pointer chain backwards resolves to the first name's end.
        let mut chain = wire("a.b");
        let first_ptr = chain.len();
        chain.extend_from_slice(&[0xc0, 0]);
        let second_ptr = chain.len();
        chain.extend_from_slice(&[0xc0, first_ptr as u8]);
        assert_eq!(name_after(&chain, second_ptr), Some(second_ptr + 2));
        // A truncated pointer is none.
        assert_eq!(name_after(&[0xc0], 0), None);
    }

    #[test]
    fn record_header_step() {
        // owner name is one root byte at 0; fields follow at 1.
        let mut record = vec![0u8];
        record.extend_from_slice(&48u16.to_be_bytes()); // TYPE DNSKEY
        record.extend_from_slice(&[0, 1]); // CLASS IN
        record.extend_from_slice(&[0, 0, 14, 16]); // TTL
        record.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        record.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(rr_at(&record, 1), Some((48, 4, 11, 15)));
        assert_eq!(rr_at(&record[..14], 1), None);
        assert_eq!(rr_at(&record, 10), None);
    }
}
