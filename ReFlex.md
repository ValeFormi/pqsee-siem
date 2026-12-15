# Why Formal Verification in PQSee?

PQSee processes untrusted network traffic; therefore, it is critical to make it
resilient, e.g., DoS-resistant, to malicious packets.

[Verus](https://github.com/verus-lang/verus) checks the Rust functions PQSee
uses to decode bytes. [ReFlex](https://github.com/reflex-prover/reflex) uses
Verus to check how a separate port of PQSee handles a sequence of fragments.
For example, when a TLS handshake message arrives in two pieces, the parser
determines the message length. The buffering logic waits for the second
piece before dispatching the message.

## What the proofs cover

| Area | What the proof guarantees | Code checked |
|---|---|---|
| TCP reassembly | Delivers bytes in order, at most once per offset, without crossing gaps. Stops permanently after buffer loss. | ReFlex port of `Endpoint::accept` and `advance` |
| TLS handshake buffering | Dispatches complete messages in order on each side. A normal return keeps only the incomplete suffix. | ReFlex port of `Tls::handshake_data` |
| TLS errors and stops | A stop clears the active side. Reporting a malformed message successfully clears both sides. An I/O failure leaves both buffers undrained and ends processing. | ReFlex port of `Tls::handshake_data` |
| QUIC CRYPTO reassembly | Earlier bytes win overlaps. Forwards only the first handshake message, in order. Rejects oversized messages across writes. | ReFlex port of `CryptoSink::write` and `deliver` |
| TLS records and handshakes | Decodes types and lengths, finds complete messages, and locates fields in Hello messages, extensions and certificate entries. | Verus on `record`, `handshake`, `tlsbody` |
| QUIC encodings | Decodes variable-length integers and checks packet-number unmasking, nonce construction, version-specific salts and HKDF label encoding. | Verus on `varint`, `quicpn`, `quicsalt`, `expandlabel` |
| SSH packets | Checks packet and padding lengths and locates the ten KEXINIT name lists and individual names. | Verus on `sshpacket`, `kexinit` |
| DNS messages | Decodes header fields, finds complete TCP-framed messages and checks compressed name boundaries and record headers. | Verus on `dnsheader`, `dnsname` |
| X.509 encoding | Finds element boundaries for supported tags and definite lengths, including non-minimal lengths accepted by PQSee. | Verus on `der` |

## How the checks work

**Production parsers.** Verus checks the same function bodies that Cargo
compiles. It proves that returned ranges match the input bytes, that the
decoders handle truncated inputs as specified, and that indexing stays in
bounds. The [parser guide](src/pqsee-rs/VERUS.md) lists the protocol
references and production callers for all 12 modules.

**Stream processing.** ReFlex records inputs, state changes and outputs in
a proof-only history. Its [top theorem][theorem] shows that the history
follows the stream specification. The [ReFlex case][report] uses PQSee
0.3.5 with a [QUIC correction][fix]. The corresponding TCP, TLS, QUIC and
handshake source files in PQSee 0.3.6 match those corrected sources.
The [port review][port] and comparison tests document how the port relates
to the application.

The correction addressed a [two-fragment failure][finding]. After rejecting
a handshake of 16,641 bytes, one byte over the limit, the original QUIC
sink could forward a later body fragment without a TLS record header.
The corrected sink checks the stored length on every delivery.

## Results and limits

| Check | Result |
|---|---|
| Verus on PQSee's 12 parser modules | 46 functions verified, 0 errors |
| ReFlex on the PQSee case | 81 proof obligations verified, 0 errors |
| Port compared with corrected Rust code | All 3,059 input sequences matched |
| Deliberately broken variants | Verus rejected all 13 |

The stream proofs assume [bounded, serialized calls][host] for one TCP
direction, both sides of one TLS interpreter, or one QUIC direction between
Retries. Each component is checked separately. The proofs leave packet
capture, cryptographic primitives, certificate validity, algorithm
classification and the accuracy of adoption reports outside their scope.

## Reproduce the checks

With Verus `0.2026.12.13.c2ee748` and Rust `1.100.1`, run the parser checks
from the PQSee repository root.

```sh
./src/pqsee-rs/verify-verus.sh "$(command -v verus)"
```

See [ReFlex PR #38](https://github.com/reflex-prover/reflex/pull/38) and
the [reproduction instructions][reproduce] for the separate stream proofs,
comparison tests and negative controls.

[theorem]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/src/ports/pqsee/exec_bridge.rs#L244
[report]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/verification-summary.md
[fix]: https://github.com/ncsa/pqsee/commit/ec14612609627f61c620c52703b5f79db0a1e700
[port]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/port-audit.md
[finding]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/findings.md
[host]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/host-contract.md
[reproduce]: https://github.com/pmcao/reflex/blob/b267c67369aeff839265c0c16518e7829fbd745c/docs/ghost-log/pqsee/verification-summary.md#reproduction
