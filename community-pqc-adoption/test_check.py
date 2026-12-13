import hashlib
import unittest
from unittest.mock import patch

from check import DIRECTORY, HEADER, check_change, validate


class Reports(unittest.TestCase):
    row = "0.2.4,linux,30,Montréal,Quebec,CA,TLS,hybrid_key_exchange,4,3,2,66.666667"

    def check(self, rows):
        raw = f"{HEADER}\n{rows}\n".encode()
        digest = hashlib.sha256(raw).hexdigest()[:16]
        return validate(DIRECTORY / f"community-pqc-adoption-{digest}.csv", raw)

    def test_accepts_locations_and_missing_data(self):
        self.assertEqual(self.check(self.row)["TLS", "hybrid_key_exchange"], (4, 3, 2))
        self.check(self.row.replace("Montréal,Quebec,CA", ",,").replace("3,2,66.666667", "0,0,"))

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

    def test_rejects_renamed_file(self):
        with self.assertRaises(ValueError):
            validate(DIRECTORY / "renamed.csv", f"{HEADER}\n{self.row}\n".encode())


if __name__ == "__main__":
    unittest.main()
