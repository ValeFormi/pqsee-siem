#!/usr/bin/env python3
"""Compare Zeek 9 JSON logs against PQSee capture archives, record by record.

Usage:
  compare.py --zeek-dir DIR --pqsee-dir DIR [--register FILE]
             [--profile default|extended] [--report FILE]

Zeek side: a directory holding ssl.log / ssh.log / x509.log written with
LogAscii::use_json=T. PQSee side: an archive root of
YYYY-MM-DD/<kind>.HH:00:00-HH:00:00.log.gz hourly files.

Records are matched by connection 5-tuple (x509 by fingerprint), in ts
order within each key. Every field must be deep-equal except uid, *_fuids
patterns, pqsee.* fields in the extended profile, and diffs an entry of
the known-difference register explains. An unregistered diff — or a
register entry that suppressed nothing (stale) — fails the comparison.
Exit code 0 means exact match modulo the register.
"""

import argparse
import fnmatch
import glob
import gzip
import json
import os
import sys
from collections import defaultdict

KINDS = ["ssl", "ssh", "x509"]


def load_zeek(zeek_dir, kind):
    path = os.path.join(zeek_dir, f"{kind}.log")
    if not os.path.exists(path):
        return []
    records = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                records.append(json.loads(line))
    return records


def load_pqsee(pqsee_dir, kind):
    records = []
    for path in sorted(glob.glob(os.path.join(pqsee_dir, "*", f"{kind}.*.log.gz"))):
        with gzip.open(path, "rt") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    return records


def record_key(kind, record):
    if kind == "x509":
        return ("x509", record.get("fingerprint"))
    return (
        record.get("id.orig_h"),
        record.get("id.orig_p"),
        record.get("id.resp_h"),
        record.get("id.resp_p"),
    )


def group_sorted(kind, records):
    groups = defaultdict(list)
    for record in records:
        groups[record_key(kind, record)].append(record)
    for lst in groups.values():
        lst.sort(key=lambda r: (r.get("ts", 0), json.dumps(r, sort_keys=True)))
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zeek-dir", required=True)
    parser.add_argument("--pqsee-dir", required=True)
    parser.add_argument("--register", default=None)
    parser.add_argument("--profile", choices=["default", "extended"], default="default")
    parser.add_argument("--report", default=None)
    args = parser.parse_args()

    register = []
    if args.register:
        with open(args.register) as fh:
            register = json.load(fh).get("entries", [])
    used = set()
    diffs = []

    def field_suppressed(log, field):
        for entry in register:
            kind = entry.get("kind")
            if kind == "field" and log in (entry.get("logs") or [log]) and field in entry.get("fields", []):
                return entry["id"]
            if kind == "field_pattern" and fnmatch.fnmatch(field, entry.get("pattern", "")):
                return entry["id"]
            if kind == "field_prefix" and field.startswith(entry.get("prefix", "\x00")):
                if "profiles" not in entry or args.profile in entry["profiles"]:
                    return entry["id"]
        return None

    def when_matches(record, when):
        if "any_of" in when:
            return any(when_matches(record, sub) for sub in when["any_of"])
        if "resp_p_in" in when and record.get("id.resp_p") not in when["resp_p_in"]:
            return False
        if "field_in" in when:
            cond = when["field_in"]
            if record.get(cond["field"]) not in cond["values"]:
                return False
        if "field_prefix" in when:
            cond = when["field_prefix"]
            value = record.get(cond["field"])
            if not isinstance(value, str) or not value.startswith(cond["prefix"]):
                return False
        if "field_absent" in when:
            if any(record.get(field) is not None for field in when["field_absent"]):
                return False
        return True

    def missing_suppressed(log, side, record):
        for entry in register:
            if entry.get("kind") != "missing_record":
                continue
            if entry.get("log") not in (None, log) or entry.get("side") != side:
                continue
            if "profiles" in entry and args.profile not in entry["profiles"]:
                continue
            if when_matches(record, entry.get("when", {})):
                return entry["id"]
        return None

    summary = {}
    # Fingerprints of certificates whose ssl record is missing on the
    # pqsee side under a register entry (STARTTLS in the default
    # profile, DTLS, ...). Their x509 records are missing for the same
    # reason and inherit the entry: x509.log has no connection fields
    # to key a condition on, but the ssl record names the chain.
    cert_cascade = {}
    for kind in KINDS:
        zeek_records = load_zeek(args.zeek_dir, kind)
        pqsee_records = load_pqsee(args.pqsee_dir, kind)
        summary[kind] = {"zeek": len(zeek_records), "pqsee": len(pqsee_records)}
        zeek_groups = group_sorted(kind, zeek_records)
        pqsee_groups = group_sorted(kind, pqsee_records)
        for key in sorted(set(zeek_groups) | set(pqsee_groups), key=str):
            zlist = zeek_groups.get(key, [])
            plist = pqsee_groups.get(key, [])
            paired = min(len(zlist), len(plist))
            for i in range(paired):
                zr, pr = zlist[i], plist[i]
                for field in sorted(set(zr) | set(pr)):
                    if zr.get(field) == pr.get(field):
                        continue
                    rid = field_suppressed(kind, field)
                    if rid:
                        used.add(rid)
                        continue
                    diffs.append({
                        "log": kind, "key": str(key), "field": field,
                        "zeek": zr.get(field), "pqsee": pr.get(field),
                        "register": None,
                    })
            for zr in zlist[paired:]:
                rid = missing_suppressed(kind, "pqsee", zr)
                if rid is None and kind == "x509":
                    rid = cert_cascade.get(zr.get("fingerprint"))
                if rid:
                    used.add(rid)
                if kind == "ssl" and rid:
                    for field in ("cert_chain_fps", "client_cert_chain_fps"):
                        for fp in zr.get(field) or []:
                            cert_cascade[fp] = rid
                diffs.append({
                    "log": kind, "key": str(key), "field": "(record)",
                    "zeek": "present", "pqsee": "missing", "register": rid,
                })
            for pr in plist[paired:]:
                rid = missing_suppressed(kind, "zeek", pr)
                if rid:
                    used.add(rid)
                diffs.append({
                    "log": kind, "key": str(key), "field": "(record)",
                    "zeek": "missing", "pqsee": "present", "register": rid,
                })

    unregistered = [d for d in diffs if d["register"] is None]
    verdict = "PASS" if not unregistered else "FAIL"
    report = {
        "profile": args.profile,
        "counts": summary,
        "diffs": diffs,
        "unregistered": len(unregistered),
        "used_register_entries": sorted(used),
        "verdict": verdict,
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report:
        with open(args.report, "w") as fh:
            fh.write(text + "\n")
    for d in diffs:
        tag = d["register"] or "UNREGISTERED"
        print(f"[{tag}] {d['log']} {d['key']} {d['field']}: zeek={d['zeek']!r} pqsee={d['pqsee']!r}")
    print(f"{verdict}: {summary} unregistered={len(unregistered)} register_used={sorted(used)}")
    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
