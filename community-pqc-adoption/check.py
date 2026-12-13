"""Validate a single added report and summarize accepted aggregate counts."""

import hashlib
import re
import subprocess
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path

DIRECTORY = Path("community-pqc-adoption/submissions")
HEADER = ("pqsee_version,os,duration_seconds,city,state,country,protocol,measure,log_records_in_scope,"
          "records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm")
KINDS = ("kem", "hybrid_kem", "signature", "hybrid_signature", "composite_signature",
         "stateful_signature", "other_pqc", "classical", "unclassified")
DETAIL_HEADER = HEADER + "," + ",".join(KINDS)
MEASURES = {
    "TLS": {"hybrid_key_exchange", "hybrid_key_exchange_established_only"},
    "SSH": {"hybrid_key_exchange", "host_key"},
    "X.509": {"certificate_public_key", "certificate_signature"},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(path, raw):
    require(len(raw) <= 8192, "Report is too large")
    text = raw.decode("utf-8").replace("\r\n", "\n")
    digest = hashlib.sha256(text.encode()).hexdigest()[:16]
    require(path == DIRECTORY / f"community-pqc-adoption-{digest}.csv",
            "Use the original generated filename and contents")
    lines = text.removesuffix("\n").split("\n")
    require(text.endswith("\n") and lines[0] in (HEADER, DETAIL_HEADER) and 2 <= len(lines) <= 7,
            "Expected a header and one to six rows")
    detailed = lines[0] == DETAIL_HEADER
    rows = {}
    metadata = None
    for line in lines[1:]:
        fields = line.split(",")
        require(len(fields) == (12 + len(KINDS) if detailed else 12), "Unexpected column count")
        version, os, seconds, city, state, country, protocol, measure, total, known, pqc, pct, *counts = fields
        require(re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", version), "Invalid version")
        require(os in ("windows", "linux", "macos"), "Invalid OS family")
        require(metadata is None or metadata == fields[:6], "Inconsistent capture metadata")
        metadata = fields[:6]
        require(re.fullmatch(r"[A-Z]{2}", country) or not (city or state or country), "Invalid country")
        for name in (city, state):
            if name:
                require(len(name) <= 80 and name[0].isalpha() and all(
                    unicodedata.category(c)[0] in "LM" or c in "0123456789 .'’()-" for c in name
                ), "Invalid city or region")
        key = protocol, measure
        require(measure in MEASURES.get(protocol, ()) and key not in rows, "Invalid or repeated measure")
        for field in (seconds, total, known, pqc, *counts):
            require(re.fullmatch(r"0|[1-9][0-9]{0,19}", field) and int(field) < 2**64, "Invalid count")
        n, k, p = map(int, (total, known, pqc))
        require(n > 0 and p <= k <= n, "Inconsistent counts")
        require(pct == (f"{100.0 * p / k:.6f}" if k else ""), "Inconsistent percentage")
        kinds = tuple(map(int, counts))
        if detailed:
            require(sum(kinds[:-2]) == p and sum(kinds) == k, "Inconsistent algorithm type counts")
            if measure.startswith("hybrid_key_exchange"):
                require(not any(kinds[2:6]), "Signature in key exchange")
            if measure in ("host_key", "certificate_signature"):
                require(not any(kinds[:2]), "KEM in signature measure")
        rows[key] = (n, k, p, *kinds)
    return rows


def git(*args):
    return subprocess.check_output(["git", *args])


def check_change(base, merge, expected_head):
    # Shallow fetches retain the parent IDs in the commit object.
    headers = git("cat-file", "commit", merge).split(b"\n\n", 1)[0].splitlines()
    parents = [line[7:] for line in headers if line.startswith(b"parent ")]
    require(parents == [git("rev-parse", base).strip(), expected_head.encode("ascii")],
            "The base or PR changed. Revalidate the latest revision.")
    # Inspect Git objects without checking out or executing contributor files.
    diff = git("diff", "--raw", "--no-abbrev", "--no-renames", "-z", base, merge).split(b"\0")
    require(len(diff) == 3, "Submit exactly one new CSV per pull request")
    info, name, _ = diff
    _, mode, _, blob, status = info.split()
    require(status == b"A" and mode == b"100644", "Only new regular files are allowed")
    require(int(git("cat-file", "-s", blob)) <= 8192, "Report is too large")
    validate(Path(name.decode("ascii")), git("cat-file", "blob", blob))


def summary():
    totals = defaultdict(lambda: [0, 0])
    breakdown = defaultdict(lambda: [0] * len(KINDS))
    files = sorted(DIRECTORY.glob("*.csv"))
    for path in files:
        for key, (_, known, pqc, *counts) in validate(path, path.read_bytes()).items():
            totals[key][0] += known
            totals[key][1] += pqc
            for index, count in enumerate(counts):
                breakdown[key][index] += count
    print("# Community PQC adoption\n")
    print(f"{len(files)} voluntary report{'s' if len(files) != 1 else ''}. These observations do not estimate global adoption.\n")
    if totals:
        print("| Protocol | Measure | PQC records | Records with an algorithm | PQC share |")
        print("|---|---|---:|---:|---:|")
        for (protocol, measure), (known, pqc) in sorted(totals.items()):
            share = f"{100 * pqc / known:.2f}%" if known else "—"
            print(f"| {protocol} | {measure} | {pqc} | {known} | {share} |")

    if breakdown:
        print("\n## PQC and classical by protocol\n")
        print("Only reports with type counts contribute here. Shares exclude unclassified values.\n")
        print("| Protocol | Measure | PQC | Classical | Unclassified | PQC share | Classical share | PQC / classical |")
        print("|---|---|" + "---:|" * 6)
        for (protocol, measure), counts in sorted(breakdown.items()):
            pqc = sum(counts[:-2])
            classical, unknown = counts[-2:]
            classified = pqc + classical
            shares = [f"{100 * n / classified:.2f}%" if classified else "—" for n in (pqc, classical)]
            ratio = f"{pqc / classical:.2f}" if classical else "—"
            cells = [protocol, measure, pqc, classical, unknown, *shares, ratio]
            print("| " + " | ".join(map(str, cells)) + " |")

        print("\n### PQC types by protocol\n")
        print("| Protocol | Measure | KEM | Hybrid KEM | Signature | Hybrid signature | Composite | Stateful | Other PQC |")
        print("|---|---|" + "---:|" * 7)
        for (protocol, measure), counts in sorted(breakdown.items()):
            print("| " + " | ".join(map(str, [protocol, measure, *counts[:-2]])) + " |")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        summary()
    elif len(sys.argv) == 4:
        check_change(*sys.argv[1:])
    else:
        sys.exit("Expected BASE MERGE HEAD for submission validation")
