#!/usr/bin/env python3
"""Bump PQSee, or sync the release instructions with the current Cargo version."""

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "src/pqsee-rs/Cargo.toml"
LOCKFILE = "src/pqsee-rs/Cargo.lock"
DOCS = (
    "README.md",
    "community-pqc-adoption/README.md",
    "src/getting-started/README.md",
    "src/getting-started/DETAILS.md",
    "src/pqsee-rs/README.md",
)
DOWNLOAD = "https://github.com/ncsa/pqsee/releases/download/v"
NUMBER = r"[0-9]+\.[0-9]+\.[0-9]+"
PACKAGE = re.compile(r'(^name = "pqsee"\r?\nversion = ")(' + NUMBER + r')"', re.M)
BLOCK = re.compile(r"(<!-- pqsee:(\w+) -->\r?\n```(sh|cmd)\r?\n)[^\r\n]+(?=\r?\n```)", re.M)

# Only change current release references. Recorded output, screenshots and
# historical release notes have their own versions.
PIN = re.compile(
    r"(github\.com/ncsa/pqsee/releases/(?:download|tag)/v|"
    r"raw\.githubusercontent\.com/ncsa/pqsee/v|crates\.io/crates/pqsee/|"
    r"git clone --branch v|cargo install --locked --version |pqsee-|`pqsee )" + NUMBER
)
LABEL = re.compile(
    r"(PQSee )" + NUMBER + r"(?= source | from crates\.io\]|\]\(https://github\.com/ncsa/pqsee/releases/tag/)"
)


def command(mode, shell, version):
    windows = shell == "cmd"
    base = DOWNLOAD + version
    if windows:
        start = rf'cmd /c "curl.exe -fsSLo install.cmd {base}/install.cmd && call .\install.cmd'
    else:
        start = f"curl -fsSLo install.sh {base}/install.sh && bash install.sh"
    args = {
        "install": "",
        "sample": " sample",
        "analyze": r" analyze C:\zeek-logs" if windows else " analyze /path/to/zeek-logs",
        "live": " live --duration 300",
        "community": " community --duration 300",
    }
    if mode == "replay":
        curl, exe = ("curl.exe", r".\pqsee.exe") if windows else ("curl", "./pqsee")
        url = f"https://raw.githubusercontent.com/ncsa/pqsee/v{version}/data/pqc-pcaps/real/real-handshakes.pcap"
        tail = f" && {curl} -fsSLO {url} && {exe} analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
    else:
        tail = args[mode]
    return start + tail + ('"' if windows else "")


def update(path, text, version):
    if path in (MANIFEST, LOCKFILE):
        result, count = PACKAGE.subn(lambda m: m[1] + version + '"', text)
        if count != 1:
            raise ValueError(f"{path} must have one pqsee package version")
        return result

    if path in ("install.sh", "install.cmd"):
        result, count = re.subn(
            r'base=https://github\.com/ncsa/pqsee/releases/[^"\s]+',
            "base=" + DOWNLOAD + version, text,
        )
        if count != 1:
            raise ValueError(f"Expected one release URL in {path}")
        return result

    def render(match):
        # The already published v0.3.5 installers follow the rolling release.
        # Keep its tested direct downloads until the first version bump.
        if version == "0.3.5":
            if "/install." in match[0]:
                raise ValueError("v0.3.5 requires direct downloads. Restore its original examples.")
            return match[0]
        return match[1] + command(match[2], match[3], version)

    result, count = BLOCK.subn(render, text)
    if count != text.count("<!-- pqsee:"):
        raise ValueError(f"Malformed release command in {path}")
    if version != "0.3.5" and ("certutil.exe -hashfile" in result or "bin=pqsee-" in result):
        raise ValueError(f"Unmarked direct download in {path}")
    result = result.replace("/releases/latest/download/", f"/releases/download/v{version}/")
    result = result.replace("raw.githubusercontent.com/ncsa/pqsee/main/data/",
                            f"raw.githubusercontent.com/ncsa/pqsee/v{version}/data/")
    for pattern in (PIN, LABEL):
        result = pattern.sub(lambda m: m[1] + version, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", help="new X.Y.Z version (defaults to Cargo.toml)")
    parser.add_argument("--check", action="store_true", help="fail on stale files without editing them")
    args = parser.parse_args()
    current = PACKAGE.search((ROOT / MANIFEST).read_text(encoding="utf-8"))
    if not current:
        parser.error(f"Cannot find the pqsee version in {MANIFEST}")
    version = args.version or current[2]
    if not re.fullmatch(NUMBER, version) or re.search(r"\b0[0-9]", version):
        parser.error("Expected a release version such as 0.3.6")
    if tuple(map(int, version.split("."))) < (0, 3, 5):
        parser.error("Earlier releases do not include pinned installers.")

    changes = {}
    for name in (MANIFEST, LOCKFILE, *DOCS, "install.sh", "install.cmd"):
        path = ROOT / name
        # Preserve install.cmd's CRLF endings on every platform.
        text = path.read_bytes().decode("utf-8")
        try:
            result = update(name, text, version)
        except (ValueError, KeyError) as error:
            parser.error(f"{name}: {error}")
        if text != result:
            changes[path] = result

    for path, result in changes.items():
        print("Stale" if args.check else "Updating", path.relative_to(ROOT))
        if not args.check:
            path.write_bytes(result.encode("utf-8"))
    if args.check and changes:
        sys.exit("Run python3 scripts/bump-version.py and commit the updated files.")
    print(f"PQSee {version} release instructions are in sync.")


if __name__ == "__main__":
    main()
