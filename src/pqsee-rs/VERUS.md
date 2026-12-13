# Verus-verified parsers

Twelve modules in `src/capture/` carry Verus specifications. Each is a pure
function over a byte slice, extracted from the production parser it now
serves, so the code Cargo compiles and the code Verus checks are the same
functions or, where a loop invariant needs a proof-only form, two copies
kept identical in behavior and differentially tested (see below).
Specifications live behind `#[cfg(verus_keep_ghost)]`; a plain `cargo
build` ignores them.

| Module | Public specification | Decoders | Production caller |
|---|---|---|---|
| `handshake.rs` | TLS Handshake framing, RFC 8446 §4 | message type and 24-bit length; whole-message drain scan | `tls.rs`, `udp.rs` (QUIC crypto stream) |
| `record.rs` | TLS record layer, RFC 8446 §5.1 | content type, legacy version, 16-bit length | `tls.rs` |
| `tlsbody.rs` | Hello and certificate bodies, RFC 8446 §4.1.2, §4.1.3, §4.2, §4.4.2 | ClientHello/ServerHello field layout, one extension step, one certificate entry | `tls.rs` |
| `varint.rs` | QUIC variable-length integers, RFC 9000 §16 | value and encoded size (1, 2, 4, or 8 bytes) | `udp.rs` |
| `sshpacket.rs` | SSH binary packet protocol, RFC 4253 §6 | `packet_length` framing and `padding_length` accounting | `ssh.rs` |
| `kexinit.rs` | SSH KEXINIT and name-lists, RFC 4253 §7.1, §4.2 | string ranges of the ten lists; one comma-split step | `ssh.rs` |
| `dnsheader.rs` | DNS header and TCP framing, RFC 1035 §4.1.1, §4.2.2 | flags and four section counts; TCP length prefix; RCODE; whole-message drain scan | `dns.rs` |
| `dnsname.rs` | DNS names and records, RFC 1035 §3.1, §4.1.3, §4.1.4 | name end offset under compression; record header fields | `dns.rs` |
| `der.rs` | DER lengths and element sequences, ITU-T X.690 §8.1.3, as profiled by RFC 5280 | tag byte, header size, total element size; consecutive-element walk | `x509.rs` |
| `expandlabel.rs` | HKDF-Expand-Label info, RFC 8446 §7.1 | the `uint16 ‖ uint8 ‖ prefix ‖ label ‖ 0x00` encoding | `quic.rs` |
| `quicpn.rs` | QUIC packet numbers, RFC 9000 §17.3, RFC 9001 §5.3, §5.4 | length nibble, header-protection unmasking, nonce XOR | `quic.rs` |
| `quicsalt.rs` | QUIC Initial salts, RFC 9001 §5.2, RFC 9369 §3.3 | version to salt and label generation | `quic.rs` |

NIST publications enter through the protocols they adopt. NIST SP 800-52r2
prescribes TLS 1.3 as specified by RFC 8446. The certificates parsed through
`der.rs` are RFC 5280 X.509 certificates, and the PQSee catalogs identify
the NIST-standardized algorithms they carry (FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA) by OID and key or signature size.

## What is proved

For each decoder, the specification states the exact relationship between
the input bytes and the result: every returned length or range is the
value the specification assigns to those bytes, `None` (or the drain
stopping point) is returned exactly when the input is truncated or carries
a form the production parser has always rejected (indefinite DER lengths,
multi-byte DER tags, four-byte SSH lengths that overrun the packet,
forward DNS compression pointers), and no indexing can panic. The two
buffering scans prove the drain points the stream parsers use: `consumed`
in `handshake.rs` counts exactly the whole handshake messages at the front
of the buffer, and `scan_tcp` in `dnsheader.rs` counts exactly the whole
length-prefixed DNS messages, reporting the too-short-message stop. The
crypto glue proves the encodings around the primitives: the
HKDF-Expand-Label `info` bytes, the packet-number length and unmasking,
the nonce XOR, and the version-to-salt selection table.

Behavior preservation was checked beyond the unit tests: production
callers route through the new decoders with semantics intact (including
Zeek 9's SSH length clamp, the odd cipher-length byte reuse in
ClientHello, and the DNS renderer's 1024-byte name cap, which stays
unverified in `dns.rs`), and differential probes compared each new
decoder against the pre-change inline logic it replaced on randomized and
structured inputs — 300,000 inputs for the framing wave and 200,000
iterations for the body, buffering, and crypto waves, all equal. The full
test suite (`cargo test`, 134 tests, including the RFC 9001, RFC 9369, and
draft-29 Appendix A QUIC vectors) passes.

## What is not proved

The cryptographic operations themselves — HKDF over SHA-256, AES-128
header protection, AES-GCM decryption, MD5 and SHA-256 digests — run in
the `hkdf`, `sha2`, `aes`, `aes-gcm`, and `md5` crates. Only the encodings
that feed them are verified here; the Appendix A vectors check the
composition end to end. Body semantics above the layout also stay with
callers: per-extension dispatch and logging, certificate storage and the
Zeek 9 cap of 100 certificates, SSH algorithm negotiation and name-list
policy (empty-name dropping, the 100-name cap), DNS name rendering and
record grouping, and X.509 field extraction over the verified element
steps. Two buffering loops remain caller glue: the SSH delivery loop,
whose per-packet steps (`declared_total`, `layout`) are verified but whose
version-exchange state machine is not, and the QUIC crypto-stream
reassembler in `udp.rs`, whose out-of-order segment map is beyond what
Verus can state today; its header accumulation uses the verified
`declared_size`. The SSLv2 record header that `tls.rs` accepts is likewise
caller-side, as before.

## Running the verification

Download the Verus release for your platform (the results below used
Verus 0.2026.12.06.d8ac11a with Rust 1.100.1), then from this directory:

```
./verify-verus.sh /path/to/verus
```

or run one module by hand:

```
verus --crate-type lib src/capture/tlsbody.rs
```

The script checks all twelve modules. At the time of writing the total is
45 verified functions with 0 errors: `handshake` 5, `record` 2, `varint` 1,
`sshpacket` 2, `dnsheader` 6, `der` 4, `tlsbody` 4, `kexinit` 4,
`expandlabel` 2, `quicpn` 3, `quicsalt` 6, `dnsname` 6.
