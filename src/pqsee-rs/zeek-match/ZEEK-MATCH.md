# 1:1 matching test against Zeek 9

Design for a field-for-field equivalence test: for the same capture file,
PQSee in capture mode with `--zeek 9` must emit the same `ssl`, `ssh`, and
`x509` records as Zeek 9.0.x, modulo an explicit, minimal register of
known differences. The test pins PQSee's Zeek-compatibility port — the
behavior the verified parsers now underpin — the same way
`data/zeek-logs/zeek-9.0.2/` pins two captures by hand today. It is the
acceptance test for the parser side of the Verus work in `../VERUS.md`:
the verified decoders feed naming and logging code that only this test
checks against the reference implementation.

Status: implemented as `run.sh` + `compare.py` + `known-differences.json`
in this directory. Smoke tier passes 12/12 in both profiles against
Zeek 9.0.2 (OpenSSL 4.1.1) as of 2026-12-13, with exactly the register
entries above used.

## Scope

In scope, compared exactly:

- `ssl.log` — version, cipher, curve, server name, history, established,
  resumed, certificate fingerprint lists, ALPN, SNI/issuer/subject fields
  Zeek 9 emits without policy scripts.
- `ssh.log` — version, client/server banners, cipher/MAC/compression/
  kex/host-key algorithms, host-key fingerprint, auth outcome and count.
- `x509.log` — subject, issuer, serial, version, key/sig algorithms and
  lengths, validity window, SANs, fingerprint.

Out of scope:

- `conn.log` and Zeek's other logs (`dns.log`, `files.log`, …): PQSee's
  capture mode does not claim them. Matching is over its three log kinds.
- Extended mode is a separate profile (`--profile extended`): Zeek runs
  with its `ssl-log-ext` policy script loaded so the legacy extension
  fields both sides emit are compared by value, and only `pqsee.*`
  fields are suppressed by register rule. Base fields must still match
  1:1 there too.
- Generating the corpus: inputs are the existing synthetic captures plus
  the real captures, whose cryptographic material is random per the
  dataset README. Both parsers are passive, so validity of the key
  exchanges does not matter; handshake fields, lengths, and certificates
  are what get compared.

## Reference environment

| Component | Pin | Why |
|---|---|---|
| Zeek | 9.0.x (`zeek --version` recorded; harness warns off the 9.x line) | the `--zeek 9` personality PQSee ports; 9.0.2 is the locally installed reference |
| OpenSSL (Zeek's) | ≥ 3.5 | X.509 algorithm naming and key sizes come from OpenSSL; ML-DSA/SLH-DSA names appear only from 3.5 (`EVP_PKEY_get_bits`), so an older Zeek build produces different `x509.log` strings legitimately |
| PQSee | built from this branch (`pqsee --version` recorded) | the parser under test |
| Python | 3, standard library only | `compare.py` portability |

The harness snapshots all three versions into every report directory.
A Zeek or OpenSSL upgrade that changes a string is a register/triage
event (below), never a silent test edit.

## Corpus tiers

Inputs live in `data/pqc-pcaps/` (391 captures, `index.csv` /
`expected.csv` describe each). Tiers reuse them unchanged:

- **smoke** (`smoke.txt`, 12 files): one representative per category —
  real mixed traffic, TLS 1.3 hybrid and pure ML-KEM groups over TCP and
  QUIC, a draft Kyber group, TLS 1.2 ML-DSA signature, ML-DSA-65 and
  unknown-OID certificates, ML-KEM SSH exchange and ML-DSA host key,
  a GRE-encapsulated exchange, and the standards profile. Runs in about
  a minute; the pre-push gate.
- **full**: every `.pcap`/`.pcapng` under `data/pqc-pcaps/`, including
  encapsulation variants (GRE, ERSPAN, Geneve, VXLAN, VLAN) and the
  cipher-suite sweep. Tens of minutes; the release gate.
- **custom**: explicit file list for triage (`run.sh <pcap>...`).

A stress tier of truncated captures is a documented extension, not part
of v1: generating head-truncated copies and expecting both parsers to
drop the same partial records exercises the buffering proofs at their
boundary. Add it when the basic tiers are green.

## Runner protocol

For each capture, in a fresh scratch directory:

```
zeek -C -r <pcap> LogAscii::use_json=T            # -> ssl/ssh/x509.log (JSON lines)
pqsee capture --zeek 9 -o <outdir> <pcap>         # default profile

# extended profile adds both sides:
zeek -C -r <pcap> LogAscii::use_json=T <path>/ssl-log-ext.zeek
pqsee capture --zeek 9 --extended -o <outdir> <pcap>
```

`run.sh` performs both runs, snapshots versions, and invokes
`compare.py` per capture, keeping one JSON report per capture under
`zeek-match/results/<profile>-<tier>-<timestamp>/`. Zeek writes JSON with
the same field names and flattening (`id.orig_h` etc.) PQSee emits, so no
schema translation layer is needed; both sides omit unset fields.

## Matching and normalization

Records are matched within each log kind by connection 5-tuple
(`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`), in `ts` order when a
tuple repeats; `x509.log` records match by `fingerprint`. Normalization
is deliberately near zero — that is the point of 1:1:

- `uid` is excluded (each side generates its own; observed different on
  every capture while all other fields matched).
- File-analyzer IDs (`*_fuids`) would be excluded by pattern if either
  side emitted them; Zeek 9.0.2's JSON `ssl`/`x509` logs emit none
  (checked on the smoke corpus), so today they are compared like any
  other field and would fail loudly until registered with evidence.
- `ts` is compared exactly as parsed floats. On the captures checked so
  far both sides emit the identical value (connection-start time); if a
  future capture shows sub-microsecond disagreement it enters the
  register as a tolerance rule with evidence, not as a silent rounding.
- Unset fields are absent on both sides and compare equal; a field
  present on one side only is a diff like any other.

## Field policy and the register

Every non-excluded field must be deep-equal. Deviations are allowed only
through `known-differences.json`, whose entries are typed:

- `field` / `field_pattern` / `field_prefix` — suppress named fields
  (uid, `*_fuids`, `pqsee.*` in the extended profile only).
- `missing_record` — a whole record may be absent on one side under a
  stated condition (currently: STARTTLS `ssl` records in the default
  profile, keyed by the destination-port table `tcp.rs` uses for
  upgrades, since PQSee parses STARTTLS only under `--extended` while
  Zeek logs it by default).

Seeded register (each entry carries its evidence; see the JSON):

| ID | Scope | Evidence |
|---|---|---|
| KD-uid | all logs | uid differs on every capture checked; everything else equal |
| KD-starttls-default | ssl, dst port in STARTTLS table, default profile | `real-handshakes.pcap`: Zeek logs 2 STARTTLS records (2525, 1110) PQSee default omits, `--extended` logs identically |
| KD-starttls-extended-greeting | ssl records only PQSee logs, `pqsee.starttls` set, extended profile | greeting-detected upgrades on nonstandard ports (IMAP 1143, FTP 2121 in `real-handshakes.pcap`) fire in PQSee extended mode but not in Zeek's STARTTLS analyzers |
| KD-pqsee-fields | `pqsee.*`, extended profile | by design; appearance in default profile fails |

Register hygiene is part of the tier verdict: an entry applicable to
the profile that suppressed nothing anywhere in the tier is **stale**
and fails the tier (per-capture verdicts ignore staleness, since most
entries legitimately apply to only a few captures), so the register
cannot silently accumulate dead excuses, and every suppression is
printed with its ID.

## Pass criteria and report

A capture passes iff the comparator reports zero unregistered diffs and
zero stale entries. The tier passes iff every capture passes. The
per-capture report (`results/.../<capture>.json`) records counts per log
kind, every diff with its register ID or `UNREGISTERED`, stale entries,
and the verdict; `versions.txt` pins Zeek, OpenSSL, and PQSee. Exit code
is non-zero on any failure. The run summary prints one line per capture
so CI logs stay readable.

## Triage workflow for a new diff

1. Reproduce on the single capture (`run.sh <pcap>`), read the JSON diff.
2. Tie-break with `tshark` field extraction on the same bytes: it decides
   whether Zeek or PQSee read the packet correctly.
3. Classify: PQSee bug (fix parser, keep test), Zeek-version drift
   (record versions, update register with evidence), or intended
   divergence (add register entry with the code reference that causes it,
   e.g. a `--zeek 9` table quirk). Never edit expected output to match.
4. Re-run smoke, then full before merging the fix.

## Limitations

- Synthetic captures use random keys and signatures; equivalence is about
  parsing and naming, not cryptographic validity — both sides are
  passive and neither verifies these handshakes.
- Zeek's analyzer selection is DPD plus ports; PQSee mirrors the port and
  greeting logic. A capture on an unusual port could legitimately arm
  different analyzers on the two sides; such a case is triaged as a
  register entry with the port evidence, which is why the STARTTLS entry
  is port-keyed.
- QUIC in the default profile matches on the captures checked (Initial
  decryption, `established:false`); the extended profile additionally
  logs PQSee's QUIC records where Zeek's analyzer stays silent on
  incomplete handshakes — watch for that in full-tier QUIC categories.
- The harness compares PQSee's *capture* personality. `analyze` reports
  and the community export are PQSee-only surfaces with their own tests.
