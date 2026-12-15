import base64
import io
import check
import hashlib
import issue
from urllib.error import HTTPError
from pathlib import Path
import unittest
from unittest.mock import patch

from check import DIRECTORY, DETAIL_HEADER, HEADER, check_change, validate


class Reports(unittest.TestCase):
    row = "0.2.4,linux,30,Montréal,Quebec,CA,TLS,hybrid_key_exchange,4,3,2,66.666667"

    def check(self, rows):
        raw = f"{HEADER}\n{rows}\n".encode()
        digest = hashlib.sha256(raw).hexdigest()[:16]
        return validate(DIRECTORY / f"community-pqc-adoption-{digest}.csv", raw)

    def test_accepts_locations_and_missing_data(self):
        self.assertEqual(self.check(self.row)["TLS", "hybrid_key_exchange"], (4, 3, 2))
        self.check(self.row.replace("Montréal,Quebec,CA", ",,").replace("3,2,66.666667", "0,0,"))

    def test_algorithm_types_and_classical_counts(self):
        def detailed(counts):
            body = f"```csv\n{DETAIL_HEADER}\n{self.row},{counts}\n```"
            path, raw = issue.parse(body)
            return validate(path, raw)["TLS", "hybrid_key_exchange"]
        self.assertEqual(detailed("1,1,0,0,0,0,0,0,1"), (4, 3, 2, 1, 1, 0, 0, 0, 0, 0, 0, 1))
        for counts in ("0,2,0,0,0,0,0,2,0", "0,1,0,0,0,0,0,2,0", "0,0,2,0,0,0,0,1,0",
                       "0,2,0,0,0,0,0,-1,2", "0,2"):
            with self.subTest(counts=counts), self.assertRaises(ValueError):
                detailed(counts)

    def test_named_algorithms_are_allowlisted_and_reconciled(self):
        prefix = ",".join(self.row.split(",")[:8]) + "," * 14
        total = self.row + ",0,2,0,0,0,0,0,1,0" + "," * 7
        hybrid = prefix + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667"
        classical = prefix + "x25519,ECDH,classical,,,1,33.333333"
        def parse(*lines):
            text = "\n".join([check.ALGORITHM_HEADER, total, *lines])
            return issue.parse(f"```csv\n{text}\n```")
        path, raw = parse(hybrid, classical)
        details = {}
        rows = validate(path, raw, details)
        self.assertEqual(len(rows), 1)
        self.assertEqual(sum(details.values()), 3)
        for bad in (hybrid.replace("X25519MLKEM768", "private-label"),
                    hybrid.replace("NIST", "private"), hybrid.replace("standard", "draft"),
                    hybrid.replace("66.666667", "50.000000"),
                    hybrid.replace("2,66.666667", "1,33.333333"),
                    hybrid.replace("ML-KEM", "RSA")):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                parse(bad, classical)
        with self.assertRaises(ValueError):
            parse(hybrid, classical, classical)
        with self.assertRaises(ValueError):
            parse(hybrid)

    def test_network_fields_are_checked_and_kept_consistent(self):
        def network(row, os_version="macOS 26.7.3", asn="AS38", speed="1000"):
            fields = row.split(",")
            return ",".join(fields[:2] + [os_version] + fields[2:6] + [asn, speed] + fields[6:])
        total = network(self.row + ",0,2,0,0,0,0,0,1,0" + "," * 7)
        hybrid = network(",".join(self.row.split(",")[:8]) + "," * 14
                         + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667")
        classical = network(",".join(self.row.split(",")[:8]) + "," * 14 + "x25519,ECDH,classical,,,1,33.333333")
        def parse(*lines):
            text = "\n".join([check.NETWORK_HEADER, *lines])
            return issue.parse(f"```csv\n{text}\n```")
        self.assertEqual(len(check.NETWORK_HEADER.split(",")), 31)
        details = {}
        self.assertEqual(len(validate(*parse(total, hybrid, classical), details)), 1)
        self.assertEqual(sum(details.values()), 3)
        prefix = ",".join(self.row.split(",")[:8]) + "," * 14
        plain = [self.row + ",0,2,0,0,0,0,0,1,0" + "," * 7,
                 prefix + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667",
                 prefix + "x25519,ECDH,classical,,,1,33.333333"]
        # Unavailable fields stay blank.
        self.assertEqual(len(validate(*parse(*(network(line, "", "", "") for line in plain)))), 1)
        for bad in (dict(os_version="=cmd"), dict(asn="38"), dict(asn="AS0"), dict(asn="AS4294967296"),
                    dict(speed="0"), dict(speed="fast"), dict(speed="123456789")):
            with self.subTest(**bad), self.assertRaises(ValueError):
                parse(*(network(line, **bad) for line in plain))
        with self.assertRaises(ValueError):
            parse(total, network(",".join(self.row.split(",")[:8]) + "," * 14
                                 + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667", asn="AS39"),
                  classical)

    def metadata_pair(self, **changes):
        fields = self.row.split(",")
        def network(row):
            f = row.split(",")
            return ",".join(f[:2] + ["macOS 26.7.3"] + f[2:6] + ["AS38", "1000"] + f[6:])
        prefix = ",".join(fields[:8]) + "," * 14
        report = "\n".join([check.NETWORK_HEADER, network(self.row + ",0,2,0,0,0,0,0,1,0" + "," * 7),
                             network(prefix + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667"),
                             network(prefix + "x25519,ECDH,classical,,,1,33.333333")]) + "\n"
        rows = {
            ("capture", "pqsee_version"): fields[0], ("capture", "os"): fields[1],
            ("capture", "os_version"): "macOS 26.7.3", ("capture", "kernel"): "Darwin 25.6.0",
            ("capture", "cpu"): "aarch64; 12 logical CPUs; Apple M4 Pro", ("capture", "link_speed_mbps"): "1000",
            ("capture", "asn"): "AS38", ("capture", "duration_seconds"): fields[2],
            ("capture", "capture_date"): "2026-12-15",
            **{("traffic", name): "5" for name in check.TRAFFIC_FIELDS},
            ("extended", "TLS.key_exchange.in_use"): "43/52", ("extended", "TLS.client_groups.offered"): "49/52",
            ("origin", "NIST.TLS.key_exchange.in_use"): "43", ("endorsed_by", "CRYPTREC-draft.TLS.client_groups.offered"): "49",
            ("note", "note"): "campus Wi-Fi; building 2",
        }
        for key, value in changes.items():
            section, field = key.split("__")
            if value is None:
                rows.pop((section, field))
            else:
                rows[section, field] = value
        metadata = "section,field,value\n" + "".join(f"{a},{b},{c}\n" for (a, b), c in rows.items())
        digest = hashlib.sha256(report.encode()).hexdigest()[:16]
        path = DIRECTORY / f"community-pqc-adoption-{digest}.csv"
        return (path, report.encode()), (check.metadata_path(path), metadata.encode())

    def test_metadata_is_allowlisted_and_matches_its_report(self):
        report, (path, raw) = self.metadata_pair()
        validate(*report)
        seen = check.validate_metadata(path, raw, report)
        self.assertEqual(seen["capture", "asn"], "AS38")
        cases = [dict(capture__asn="AS39"), dict(capture__os_version="Linux"), dict(capture__link_speed_mbps="10"),
                 dict(capture__kernel="=cmd"), dict(capture__capture_date="yesterday"), dict(capture__cpu=None),
                 dict(traffic__packets=None), dict(traffic__packets="-1"),
                 {"extended__TLS.key_exchange.in_use": "53/52"}, {"extended__HTTP.get.in_use": "1/2"},
                 {"origin__NIST.TLS.key_exchange.in_use": "0"}, {"secret__ip": "192.0.2.1"},
                 dict(note__note="=HYPERLINK(x)"), dict(note__note=None)]
        for bad in cases:
            report, (path, raw) = self.metadata_pair(**bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check.validate_metadata(path, raw, report)
        with self.assertRaises(ValueError):
            check.validate_metadata(DIRECTORY / "community-pqc-adoption-0123456789abcdef-metadata.csv", raw, report)
        # An empty note and absent traffic counts are fine.
        report, (path, raw) = self.metadata_pair(note__note="", **{f"traffic__{f}": None for f in check.TRAFFIC_FIELDS})
        check.validate_metadata(path, raw, report)

    def test_issue_and_pull_request_accept_a_report_with_its_metadata(self):
        (path, report), (meta_path, metadata) = self.metadata_pair()
        body = f"```csv\n{report.decode()}```\n\n```csv\n{metadata.decode()}```"
        self.assertEqual(issue.parse_all(body), [(path, report), (meta_path, metadata)])
        self.assertEqual(issue.parse(body), (path, report))
        with self.assertRaises(ValueError):
            issue.parse_all(body.replace("AS38\n", "AS39\n"))
        diff = b"".join(b":000000 100644 000 %s A\0%s\0" % (blob, str(p).encode())
                        for blob, p in ((b"m", meta_path), (b"r", path)))
        parents = b"tree xyz\nparent base\nparent head\n\nmessage"
        with patch("check.git", side_effect=[parents, b"base", diff, b"9", metadata, b"9", report]):
            check_change("HEAD", "FETCH_HEAD", "head")
        other = diff.replace(str(meta_path).encode(), str(meta_path).replace("-metadata", "-other").encode())
        with patch("check.git", side_effect=[parents, b"base", other]), self.assertRaises(ValueError):
            check_change("HEAD", "FETCH_HEAD", "head")

    def test_unnamed_bucket_preserves_counts_only(self):
        prefix = ",".join(self.row.split(",")[:8]) + "," * 14
        total = self.row + ",0,2,0,0,0,0,0,0,1" + "," * 7
        hybrid = prefix + "X25519MLKEM768,ML-KEM,hybrid-kem,NIST,standard,2,66.666667"
        unknown = prefix + ",,unclassified,,,1,33.333333"
        body = f"```csv\n{check.ALGORITHM_HEADER}\n{total}\n{hybrid}\n{unknown}\n```"
        issue.parse(body)
        with self.assertRaises(ValueError):
            issue.parse(body.replace(",,unclassified", ",secret,unclassified"))

    def test_ratio_excludes_unknown_and_legacy_reports(self):
        key = ("TLS", "hybrid_key_exchange")
        records = [{key: (100, 100, 50)}, {key: (6, 6, 4, 0, 4, 0, 0, 0, 0, 0, 1, 1)}]
        with patch("check.DIRECTORY") as directory, patch("check.validate", side_effect=records), \
                patch("sys.stdout", new_callable=io.StringIO) as output:
            directory.glob.return_value = [Path(__file__), Path(__file__)]
            check.summary()
        self.assertIn("| 4 | 1 | 1 | 80.00% | 20.00% | 4.00 |", output.getvalue())
        self.assertIn("| 54 | 106 |", output.getvalue())

    def test_rejects_invalid_data(self):
        for row in (self.row + ",extra", self.row + "\n" + self.row,
                    self.row.replace("4,3,2", "4,3,5"), self.row.replace("66.666667", "66.7"),
                    self.row.replace("Montréal", "192.0.2.1"), self.row.replace("Quebec", "=formula"),
                    self.row.replace("TLS", "Unknown")):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.check(row)

    def test_only_single_new_regular_file_at_exact_revision(self):
        raw = f"{HEADER}\n{self.row}\n".encode()
        digest = hashlib.sha256(raw).hexdigest()[:16]
        name = f"{DIRECTORY}/community-pqc-adoption-{digest}.csv".encode()
        diff = b":000000 100644 000 abc A\0" + name + b"\0"
        parents = b"tree xyz\nparent base\nparent head\n\nmessage"
        def check(change=diff, head="head", base=b"base"):
            with patch("check.git", side_effect=[parents, base, change, b"512", raw]):
                check_change("HEAD", "FETCH_HEAD", head)

        check()
        for change in (diff + diff, diff.replace(b"100644", b"120000"),
                       diff.replace(b" A", b" M"), diff.replace(name, b"README.md")):
            with self.assertRaises(ValueError):
                check(change)
        with self.assertRaises(ValueError):
            check(head="changed")
        with self.assertRaises(ValueError):
            check(base=b"changed")

    def test_issue_import_is_create_only_and_closes_after_commit(self):
        raw = f"{HEADER}\n{self.row}\n".encode()
        event = dict(title=issue.TITLE, number=42, state="open",
                     body=f"```csv\n{raw.decode()}```".replace("\n", "\r\n"))
        missing = HTTPError("", 404, "Missing", {}, None)
        self.addCleanup(missing.close)
        with patch("issue.api", side_effect=[event, missing, {}, {}]) as api:
            self.assertEqual(issue.process(event), "accepted")
            create = api.call_args_list[2]
            self.assertEqual(create.args[0], "PUT")
            self.assertTrue(create.args[1].startswith("/contents/community-pqc-adoption/submissions/"))
            self.assertEqual(base64.b64decode(create.kwargs["content"]), raw)
            self.assertEqual(create.kwargs["branch"], "main")
            self.assertNotIn("sha", create.kwargs)
            api.assert_called_with("PATCH", "/issues/42", state="closed", state_reason="completed")
        with patch("issue.api", side_effect=[event, {"content": base64.b64encode(raw)}, {}]) as api:
            self.assertEqual(issue.process(event), "duplicate")
            self.assertEqual([c.args[0] for c in api.call_args_list], ["GET", "GET", "PATCH"])
        with patch("issue.api", side_effect=[event, missing, RuntimeError("failed write")]) as api:
            with self.assertRaises(RuntimeError):
                issue.process(event)
            self.assertEqual(api.call_count, 3)

    def test_ignores_unrelated_and_rejects_malformed_issues(self):
        with patch("issue.api") as api:
            self.assertEqual(issue.process(dict(title="Bug report")), "ignored")
            for body in ("", "```csv\nprivate\n```", f"```csv\n{HEADER}\n{self.row}\n```\nextra"):
                with self.assertRaises(ValueError):
                    issue.process(dict(title=issue.TITLE, body=body))
            api.assert_not_called()

    def test_rejects_renamed_file(self):
        with self.assertRaises(ValueError):
            validate(DIRECTORY / "renamed.csv", f"{HEADER}\n{self.row}\n".encode())


if __name__ == "__main__":
    unittest.main()
