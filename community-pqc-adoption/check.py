"""Validate a single added report and summarize accepted aggregate counts."""

import csv
import hashlib
from functools import lru_cache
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
ALGORITHM_HEADER = (DETAIL_HEADER + ",algorithm_name,algorithm_family,algorithm_type,"
                    "algorithm_origin,standardization_status,algorithm_records,algorithm_percentage")
MAX_BYTES = 256 * 1024
MEASURES = {
    "TLS": {"hybrid_key_exchange", "hybrid_key_exchange_established_only"},
    "SSH": {"hybrid_key_exchange", "host_key"},
    "X.509": {"certificate_public_key", "certificate_signature"},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


@lru_cache(maxsize=1)
def approved_algorithms():
    data = Path(__file__).resolve().parents[1] / "src/pqsee-rs/data"
    approved = defaultdict(set)
    with (data / "pqc-identifiers.csv").open(encoding="utf-8") as source:
        for row in csv.DictReader(line for line in source if not line.startswith("#")):
            approved[row["protocol"]].add((row["name"] or row["value"], row["family"],
                                            row["kind"], row["origin"], row["status"]))
    with (data / "community-classical.csv").open(encoding="utf-8") as source:
        for row in csv.DictReader(source):
            approved[row["field"]].add((row["name"], row["family"], "classical", "", ""))
    return approved


def validate_algorithm(key, info):
    protocol, measure = key
    if info in (("", "", "unclassified", "", ""), ("", "", "other-pqc", "", "")):
        return
    if protocol == "TLS":
        catalog, field = "tls-group", "curve"
    elif protocol == "SSH":
        catalog, field = ("ssh-hostkey", "host_key_alg") if measure == "host_key" else ("ssh-kex", "kex_alg")
    else:
        catalog = "x509-oid"
        field = "certificate.key_alg" if measure == "certificate_public_key" else "certificate.sig_alg"
    approved = approved_algorithms()
    require(info in approved[catalog] or info in approved[field], "Unapproved algorithm or metadata")


def validate(path, raw, algorithms=None):
    require(len(raw) <= MAX_BYTES, "Report is too large")
    text = raw.decode("utf-8").replace("\r\n", "\n")
    digest = hashlib.sha256(text.encode()).hexdigest()[:16]
    require(path == DIRECTORY / f"community-pqc-adoption-{digest}.csv",
            "Use the original generated filename and contents")
    lines = text.removesuffix("\n").split("\n")
    require(text.endswith("\n") and lines[0] in (HEADER, DETAIL_HEADER, ALGORITHM_HEADER)
            and len(lines) >= 2, "Invalid header or empty report")
    detailed = lines[0] != HEADER
    named = lines[0] == ALGORITHM_HEADER
    width = len(lines[0].split(","))
    rows = {}
    details = {}
    metadata = None
    for line in lines[1:]:
        fields = line.split(",")
        require(len(fields) == width, "Unexpected column count")
        version, os, seconds, city, state, country, protocol, measure, total, known, pqc, pct = fields[:12]
        counts = fields[12:21]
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
        require(measure in MEASURES.get(protocol, ()), "Invalid measure")
        if named and fields[23]:
            require(key in rows and not any(fields[8:21]), "Unexpected totals on algorithm row")
            info = tuple(fields[21:26])
            validate_algorithm(key, info)
            require((key, info) not in details, "Duplicate algorithm")
            denominator = rows[key][1]
            records, percentage = fields[26:]
            require(re.fullmatch(r"[1-9][0-9]{0,19}", records) and int(records) <= denominator,
                    "Invalid algorithm count")
            require(percentage == f"{100.0 * int(records) / denominator:.6f}", "Invalid algorithm percentage")
            details[key, info] = int(records)
            continue
        require(key not in rows and not any(fields[21:]), "Repeated or invalid summary row")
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
    if named:
        by_kind = defaultdict(lambda: [0] * len(KINDS))
        for (key, info), records in details.items():
            index = KINDS.index(info[2].replace("-", "_"))
            by_kind[key][index] += records
        for key, values in rows.items():
            require(tuple(by_kind[key]) == values[3:], "Algorithm rows do not match type counts")
        if algorithms is not None:
            algorithms.update(details)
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
    require(int(git("cat-file", "-s", blob)) <= MAX_BYTES, "Report is too large")
    validate(Path(name.decode("ascii")), git("cat-file", "blob", blob))


def summary():
    totals = defaultdict(lambda: [0, 0])
    breakdown = defaultdict(lambda: [0] * len(KINDS))
    named_totals = defaultdict(int)
    denominators = defaultdict(int)
    files = sorted(DIRECTORY.glob("*.csv"))
    for path in files:
        details = {}
        rows = validate(path, path.read_bytes(), details)
        for (key, info), records in details.items():
            named_totals[key, info] += records
            denominators[key] += records
        for key, (_, known, pqc, *counts) in rows.items():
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

    if named_totals:
        print("\n## Algorithms by protocol and measure\n")
        print("Shares use observed algorithms in reports with individual algorithm counts.\n")
        print("| Protocol | Measure | Name | Family | Type | Origin | Status | Records | Share |")
        print("|---|---|---|---|---|---|---|---:|---:|")
        for (key, info), records in sorted(named_totals.items()):
            share = 100 * records / denominators[key]
            cells = [*key, *(value or "—" for value in info), str(records), f"{share:.2f}%"]
            print("| " + " | ".join(cells) + " |")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        summary()
    elif len(sys.argv) == 4:
        check_change(*sys.argv[1:])
    else:
        sys.exit("Expected BASE MERGE HEAD for submission validation")
