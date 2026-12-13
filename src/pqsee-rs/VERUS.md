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

## Comparison with Zeek's PQC handling

PQSee's capture parser is a port of Zeek's analyzers — same log fields,
same tables, same quirks, selectable as `--zeek 8` or `--zeek 9` — inside
a standalone Rust binary that also reads Zeek logs directly. Zeek itself
is infrastructure PQSee builds on, not a competitor parser, and the one
PQC-specific Zeek package, `zeek-pqc-migration-observatory`, sits on top
of Zeek's TLS events rather than parsing packets itself. The three differ
in scope as follows.

| Aspect | Zeek core | zeek-pqc-migration package | PQSee |
|---|---|---|---|
| TLS groups | `ec_curves` table in `consts.zeek` names MLKEM512/768/1024 (512–514) and the hybrids SecP256r1MLKEM768 (4587), X25519MLKEM768 (4588), SecP384r1MLKEM1024 (4589), curveSM2MLKEM768 (4590); logged as `ssl.curve` | classifies groups from Zeek's `ssl.log` events into classical / hybrid / PQC | same table ported to `zeek_names.rs` so `--zeek` output matches; catalog also names draft and vendor groups Zeek logs as `unknown-N` |
| TLS signature algorithms and certificates | `x509.log` fields come from OpenSSL: Zeek 9 on OpenSSL 3.5+ names ML-DSA/SLH-DSA keys and reports `EVP_PKEY_get_bits` (8 bits per public-key byte); Zeek 8 names and measures only rsa/dsa/ecdsa | not covered | same OpenSSL-compatible naming ported (`oid_names.rs`, `x509.rs`), plus size-based identification of unknown and composite signature OIDs in extended mode |
| SSH key exchange and host keys | `ssh.log` `kex_alg`/`host_key_alg` from the analyzer's capability negotiation; Zeek 9's analyzer knows `mlkem*` exchanges, Zeek 8 does not and logs no host key or authentication outcome for them | not covered | both behaviors reproduced by `--zeek`; extended mode additionally parses the offers and host keys of exchanges Zeek 8 cannot, including ML-KEM |
| QUIC | the QUIC analyzer decrypts Initial packets (v1, v2, and drafts, each draft's salt) and feeds the TLS analyzer | not covered (TLS over TCP events only) | same Initial decryption from pcap or live capture without running Zeek, through the verified `quicpn`/`quicsalt`/`expandlabel` glue |
| DNSSEC | `dns.log` carries RRSIG/DNSKEY/DS text inside answers; the signature algorithm is not logged | not covered | parses DNS wire format directly (UDP and TCP) and logs algorithm, private-algorithm names (RFC 4034 appendix A.1.1), and key/signature sizes |
| Unknown or private identifiers | logged as `unknown-N` or an OpenSSL name; older Zeek writes e.g. `X25519Kyber768Draft00` only where its table knows it | registry-driven classification of known TLS groups only | extended mode judges unlisted code points by protocol, code arc, and measured size — a 1,184-byte key share is ML-KEM-768 whether or not its code point is assigned yet |
| Offered vs negotiated | `ssl.log` curve is the server's choice; offered groups need the optional `ssl-log-ext` policy script | its purpose: client capability vs negotiated group vs fallback, in `pqc.log`, `pqc-migration.log`, `pqc-tls.log` | live view reports offered and observed algorithms per connection; the packet path logs negotiated fields as Zeek does |
| Verification | C++/Spicy analyzers, unverified | Zeek script, unverified | framing, body layout, drain scans, and crypto glue proved in Verus (this document); naming tables and log rendering remain unverified ports |

Two consequences follow. First, PQSee deliberately reproduces Zeek's PQC
blind spots when `--zeek 8` is selected — an ML-KEM SSH session logging no
host key is Zeek-compatible output, not a PQSee bug — and removes them
only in extended mode. Second, the observatory package and PQSee answer
different questions: the package classifies migration state from Zeek's
TLS events (hybrid-capable client, negotiated group, classical fallback),
while PQSee measures algorithm prevalence itself, across TLS, SSH, QUIC,
certificates, and DNSSEC, including identifiers no table names yet. They
compose: Zeek plus the package for migration telemetry, PQSee for
measurement with a verified parser core.

## Roadmap: extending the proof

Ordered by value per unit of proof effort. Every item follows the current
pattern: extract a pure `[u8]` step from the production parser, state the
RFC property, wire the caller through it, and differential-test against
the logic it replaces. Effort is S (days), M (one to two weeks of
iterations), or L (research-grade).

### Wave A — remaining input-facing steps

1. **Link and IP headers** (`decode.rs`, currently unverified and first
   in the pipeline): Ethernet/VLAN ethertype walk, IPv4 header fields
   (IHL, total length, fragmentation — RFC 791 §3.1), IPv6 fixed header
   (RFC 8200 §3), UDP/TCP header lengths. Pure offset steps; S–M.
2. **QUIC Initial header walker** (`udp.rs` long-header path): version,
   connection-ID lengths, token length skip, and the Length varint to the
   packet-number offset, composed from `varint` steps (RFC 9000 §17.2),
   plus a CRYPTO-frame header step for `frames_of` (RFC 9000 §19.6). M.
3. **pcap/pcapng framing** (`pcap.rs`): magic classification already sits
   behind `u32_at`; add record-header steps (timestamps, captured-length
   bound) and a block-length walk scan like `scan_tcp`. M.
4. **TLS extension bodies** (`tls.rs` `extension()` arms): SNI server-name
   list walk, supported-groups and signature-algorithms u16 lists, and
   the ServerKeyExchange field steps, each as tlsbody-style steps. M.
5. **Certificate-list scan**: the `certificate()` loop as a verified scan
   returning (count under the Zeek 9 cap of 100, bytes consumed), so the
   cap-and-break behavior is proved rather than transcribed. S–M.
6. **`record_layer()` decision**: the version-selection predicate as a
   pure function of the 5-byte head, prior layer, and direction,
   including the SSLv2 branches (legacy compatibility, not an IETF
   format — to be documented as such). S–M.

### Wave B — state machines and reassembly

7. **SSH delivery steps**: the version-exchange line scan (CR/LF search
   plus the LF-after-CR skip) as a pure step, and the KEXDH/GEX message
   body steps per RFC 4253 §7. The `deliver_inner` loop itself stays
   caller glue because it interleaves logging events. M.
8. **TCP segment acceptance** (`tcp.rs` `Endpoint::accept`): a single
   segment's overlap trim against the delivered watermark as a pure step
   over sequence intervals. The endpoint state (outstanding segments,
   timers) stays unverified. L.
9. **QUIC crypto-stream reassembly** (`udp.rs` `CryptoSink`): the header
   accumulation and length gate can be extracted as a step, but the
   pending-segment map over `BTreeMap` cannot be stated in Verus today.
   A research spike would model pending data as a sorted spec sequence of
   non-overlapping ranges and check the merge logic against it. L, high
   risk — attempt only after Waves A and C.

### Wave C — X.509 and DNS semantics

10. **OID arc decoding** (`oid_text`): base-128 arcs with u128 overflow
    rejection, as a dual-definition loop; the spec states arc values by
    fold over the body, and text formatting stays with the caller. M.
11. **Certificate times** (`asn1_time`): UTCTime/GeneralizedTime digit
    parsing to epoch seconds (RFC 5280 §4.1.2.5), with the
    days-from-civil arithmetic in spec form. M.
12. **Hostname verification** (`check_hostname`): the wildcard byte
    matcher (RFC 6125 §6.4) as a dual-definition loop. S–M.
13. **DNS name rendering**: the escaping rules of `name()` as a per-byte
    spec, which would also let the 1024-byte rendered cap be proved
    against `dnsname` offsets instead of trusted. M–L.

### Wave D — the cryptographic primitives, honestly bounded

14. **HKDF/AES-GCM remain crate code.** Writing `assume_specification`
    axioms for the `hkdf`/`aes-gcm` crates would move their correctness
    into the trusted base, not prove it; that trade should only be taken
    explicitly, labeled as assumption, never reported as verification.
    The realistic ceiling is the current one: every encoding and length
    rule around the calls proved (RFC 5869 §2.3 output-length bound,
    RFC 9001 §5.1 label tree), primitives in the TCB, Appendix A vectors
    as regression tests. Optional small win: prove the HMAC ipad/opad
    padding construction (RFC 2104 §2) around the `sha2` Digest calls. S.

### Wave E — process

15. **CI gate**: a workflow that downloads the pinned Verus release and
    runs `verify-verus.sh` on `dev/verus-tls` pull requests, so proofs
    cannot rot silently.
16. **In-tree equivalence tests**: move the differential-probe
    transcriptions into `#[cfg(test)]` legacy copies beside each module,
    so the dual-definition copies (proof loop vs production loop) cannot
    drift apart without `cargo test` noticing.
17. **JSON string escaping** (`capture/json.rs`): the byte-classification
    table behind `push_string` as a spec step. S. (Float formatting in
    `dtoa.rs` is deliberately last: high cost, low parser risk.)

Items 1–6 close the remaining unaudited *input* surface; 10–13 close the
semantic gaps in the two richest body parsers; 7–9 are the stateful core
and should be attempted only with the step-wise pattern already
established, never by modeling whole connection state at once.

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
