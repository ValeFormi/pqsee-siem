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
