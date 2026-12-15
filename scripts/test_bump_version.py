"""Exercise the real release instructions without changing the checkout."""

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

COMMUNITY_GUIDE = "community-pqc-adoption/README.md"


class ReleaseDocsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        repo = Path(__file__).resolve().parents[1]
        for name in (
            "scripts/bump-version.py", "install.sh", "install.cmd", "README.md", COMMUNITY_GUIDE,
            "src/getting-started/README.md", "src/getting-started/DETAILS.md",
            "src/pqsee-rs/README.md", "src/pqsee-rs/Cargo.toml", "src/pqsee-rs/Cargo.lock",
        ):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / name, self.root / name)

    def bump(self, *args, success=True):
        run = subprocess.run(
            [sys.executable, "scripts/bump-version.py", *args], cwd=self.root,
            capture_output=True, text=True,
        )
        self.assertEqual(run.returncode == 0, success, run.stdout + run.stderr)

    def test_commands_match_by_mode_and_platform(self):
        block = re.compile(r"<!-- pqsee:(\w+) -->\n```(sh|cmd)\n([^\n]+)")
        live = "analyze -i auto --live --tui --extended --system-info --duration 300"
        community = "analyze -i auto --live --extended --system-info --duration 300 --community-pqc-adoption"
        for version in (None, "9.87.65"):
            if version:
                self.bump(version)
            examples = {}
            for doc in self.root.rglob("*.md"):
                for mode, shell, line in block.findall(doc.read_text(encoding="utf-8")):
                    key = (mode, shell)
                    self.assertEqual(examples.setdefault(key, line), line, f"{doc}: {key}")
            for shell in ("sh", "cmd"):
                for mode in ("install", "sample", "analyze", "replay", "live", "community"):
                    self.assertIn((mode, shell), examples)
                for mode, args in (("live", live), ("community", community)):
                    line = examples[mode, shell].removesuffix('"')
                    if "/install." in line:
                        self.assertTrue(line.endswith(f" {mode} --duration 300"), line)
                    else:
                        exe = "sudo ./pqsee" if shell == "sh" else r".\pqsee.exe"
                        self.assertTrue(line.endswith(f" && {exe} {args}"), line)
            crate = (self.root / "src/pqsee-rs/README.md").read_text(encoding="utf-8")
            self.assertIn(f"`pqsee {live}`", crate)
            self.assertIn(f"`pqsee {community}`", crate)

    def test_bump_and_repeat(self):
        guide = self.root / "src/getting-started/README.md"
        historical = "![PQSee 0.1.2 dashboard](old.svg)\nCertificate OID `2.16.840.1.101.3.4.3.17`"
        with guide.open("a", encoding="utf-8") as out:
            out.write("\n" + historical + "\n")
        self.bump("9.87.65")
        self.bump("--check")
        for doc in self.root.rglob("*.md"):
            text = doc.read_text(encoding="utf-8")
            if doc != self.root / COMMUNITY_GUIDE:
                self.assertIn("/releases/download/v9.87.65/", text)
            self.assertNotIn("/releases/latest/download", text)
            self.assertNotIn("certutil.exe -hashfile", text)
            for line in text.splitlines():
                if "cargo install " in line and "--path" not in line:
                    self.assertIn("--version 9.87.65", line)
        text = guide.read_text(encoding="utf-8")
        self.assertIn("bash install.sh sample", text)
        self.assertIn(r"call .\install.cmd sample", text)
        self.assertIn("/pqsee/v9.87.65/data/pqc-pcaps/", text)
        self.assertIn(historical, text)
        self.assertIn(b"\r\n", (self.root / "install.cmd").read_bytes())
        self.bump("9.87.66")
        self.bump("--check")
        for doc in self.root.rglob("*.md"):
            self.assertNotIn("9.87.65", doc.read_text(encoding="utf-8"))

    def test_community_report_versions(self):
        self.bump("9.87.65")
        link = "[PQSee 9.87.65](https://github.com/ncsa/pqsee/releases/tag/v9.87.65)"
        for name, heading in (
            (COMMUNITY_GUIDE, "## Algorithm details"),
            ("src/pqsee-rs/README.md", "## Optional community reports"),
        ):
            doc = self.root / name
            good = doc.read_text(encoding="utf-8")
            before, after = good.split(heading, 1)
            self.assertIn(link, after.split("\n## ", 1)[0])
            stale = after.replace(link, link.replace("9.87.65", "0.2.6"), 1)
            doc.write_text(before + heading + stale, encoding="utf-8")
            self.bump("--check", success=False)
            self.bump()
            self.assertEqual(good, doc.read_text(encoding="utf-8"))

    def test_rolling_download_is_rejected_and_repaired(self):
        self.bump("9.87.65")
        readme = self.root / "README.md"
        good = readme.read_bytes()
        readme.write_bytes(good.replace(b"releases/download/v9.87.65", b"releases/latest/download"))
        self.bump("--check", success=False)
        self.bump()
        self.assertEqual(good, readme.read_bytes())

    def test_manual_manifest_change_requires_sync(self):
        manifest = self.root / "src/pqsee-rs/Cargo.toml"
        old = manifest.read_text(encoding="utf-8")
        manifest.write_text(re.sub(r'(?m)^version = ".*"', 'version = "9.87.65"', old, count=1),
                            encoding="utf-8")
        before = (self.root / "README.md").read_bytes()
        self.bump("--check", success=False)
        self.assertEqual(before, (self.root / "README.md").read_bytes())
        self.bump()
        self.bump("--check")
        for name in ("install.sh", "install.cmd"):
            self.assertIn("/releases/download/v9.87.65", (self.root / name).read_text(encoding="utf-8"))
        self.assertIn('name = "pqsee"\nversion = "9.87.65"', manifest.with_suffix(".lock").read_text())


if __name__ == "__main__":
    unittest.main()
