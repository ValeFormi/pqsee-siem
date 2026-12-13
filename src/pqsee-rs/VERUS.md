# Verus-verified framing parsers

Six modules in `src/capture/` carry Verus specifications. Each is a pure
function over a byte slice, extracted from the production parser it now
serves, so the code Cargo compiles and the code Verus checks are the same
functions. Specifications live behind `#[cfg(verus_keep_ghost)]`; a plain
`cargo build` ignores them.

| Module | Public specification | Decoders | Production caller |
|---|---|---|---|
| `handshake.rs` | TLS Handshake framing, RFC 8446 §4 | message type and 24-bit length | `tls.rs`, `udp.rs` (QUIC crypto stream) |
| `record.rs` | TLS record layer, RFC 8446 §5.1 | content type, legacy version, 16-bit length | `tls.rs` |
| `varint.rs` | QUIC variable-length integers, RFC 9000 §16 | value and encoded size (1, 2, 4, or 8 bytes) | `udp.rs` |
| `sshpacket.rs` | SSH binary packet protocol, RFC 4253 §6 | `packet_length` framing and `padding_length` accounting | `ssh.rs` |
| `dnsheader.rs` | DNS header and TCP framing, RFC 1035 §4.1.1, §4.2.2 | flags and four section counts; TCP length prefix; RCODE | `dns.rs` |
| `der.rs` | DER length encoding, ITU-T X.690 §8.1.3, as profiled by RFC 5280 | tag byte, header size, total element size | `x509.rs` |

NIST publications enter through the protocols they adopt. NIST SP 800-52r2
prescribes TLS 1.3 as specified by RFC 8446. The certificates parsed through
`der.rs` are RFC 5280 X.509 certificates, and the PQSee catalogs identify
the NIST-standardized algorithms they carry (FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA) by OID and key or signature size. The primitive
implementations themselves are not reimplemented here: QUIC Initial
protection uses the `hkdf`, `sha2`, `aes`, and `aes-gcm` crates, checked
against the RFC 9001 and RFC 9369 Appendix A test vectors in `quic.rs`.

## What is proved

For each decoder, the specification states the exact relationship between
the input bytes and the result: every returned length is the big-endian
value the specification assigns to those bytes, `None` is returned exactly
when the input is too short or carries a form the production parser has
always rejected (indefinite DER lengths, multi-byte DER tags, four-byte
lengths in SSH that overrun the packet), and no indexing can panic.
Truncating a valid encoding at any point yields `None`, never a wrong
value. The per-module unit tests exercise those boundaries, and the full
test suite (`cargo test`, 114 tests) still passes with the production
callers routed through the verified decoders.

## What is not proved

The proofs stop at framing and header boundaries, by design. Callers still
handle buffering and reassembly, record-layer version selection (including
the SSLv2 header, which `record.rs` does not cover), decryption, and all
body parsing: TLS ClientHello fields, QUIC frames, SSH name-lists, DNS
name compression, and X.509 certificate semantics. Zeek-compatibility
quirks are preserved rather than corrected: the SSH decoder does not
enforce the four-byte minimum padding of RFC 4253 §6.1, and Zeek 9's
clamping of an oversized SSH `packet_length` remains a caller-supplied cap.

## Running the verification

Download the Verus release for your platform (the results below used
Verus 0.2026.12.06.d8ac11a with Rust 1.100.1), then from this directory:

```
./verify-verus.sh /path/to/verus
```

or run one module by hand:

```
verus --crate-type lib src/capture/record.rs
```

The script checks all six modules. At the time of writing the total is
11 verified functions with 0 errors: `handshake` 2, `record` 2,
`varint` 1, `sshpacket` 2, `dnsheader` 3, `der` 1.
