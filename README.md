# PQSee Overview: Find out how much of your network traffic uses post-quantum cryptography (PQC)

[![Latest GitHub release](https://img.shields.io/github/v/release/ncsa/pqsee?label=release&logo=github&cacheSeconds=300)](https://github.com/ncsa/pqsee/releases/latest)
[![PQSee version on crates.io](https://img.shields.io/crates/v/pqsee.svg?logo=rust&logoColor=white&label=crates.io&color=orange&cacheSeconds=300)](https://crates.io/crates/pqsee)
[![Release builds](https://github.com/ncsa/pqsee/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/ncsa/pqsee/actions/workflows/release.yml)

PQSee measures the amount of post-quantum cryptography (PQC) in TLS and SSH on your network. It reads Zeek logs, a raw packet capture, or a live network interface and tells you which PQC algorithms appear and how often. Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. PQSee comes from NSF-funded research at the National Center for Supercomputing Applications (NCSA) at the University of Illinois Urbana Champaign, and on the FABRIC testbed.

**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report.

## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

## What PQSee Looks For
PQSee checks the log fields below against its [catalog of 307 PQC identifiers across 36 algorithm families](CATALOG.md). With `--extended`, PQSee adds `dnssec.log` to the standard Zeek logs.

| Measurement | Log | Fields | Examples |
| --- | --- | --- | --- |
| TLS key exchange | `ssl.log` | `curve` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00` |
| TLS certificate | `x509.log` | `certificate.key_alg`, `certificate.sig_alg` | `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512` |
| SSH key exchange and server host key | `ssh.log` | `kex_alg`, `host_key_alg` | **Key exchange** `mlkem768x25519-sha256`, `sntrup761x25519-sha512`<br>**Host key** `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust` |
| DNSSEC signatures and keys | `dnssec.log` | `rrtype`, `algorithm`, `private_algorithm` | `RRSIG` or `DNSKEY` with algorithm `18` (ML-DSA-44) or `19` (MTL-ML-DSA-44) |

## Getting started

The [Getting Started guide](src/getting-started/README.md) walks you through:

<details>
<summary><strong>1. Installing PQSee and the tools it needs</strong></summary>

Start in an empty folder and run the command for your platform to download the [latest PQSee binary](https://github.com/ncsa/pqsee/releases/latest), verify its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/latest/download/SHA256SUMS), and print the version. Use the same folder for the remaining steps. No Rust, Python, or Zeek installation is required.

**Windows CMD or PowerShell (x64)**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/latest/download/pqsee-Windows-x86_64.exe?refresh=%RANDOM% -o pqsee.exe && curl.exe -fsSL https://github.com/ncsa/pqsee/releases/latest/download/SHA256SUMS?refresh=%RANDOM% -o SHA256SUMS && for /f %h in ('findstr /l pqsee-Windows-x86_64.exe SHA256SUMS') do (certutil -hashfile pqsee.exe SHA256 | findstr /ix %h >nul && .\pqsee.exe --version)"
```

**WSL 2, macOS and Linux**

```sh
base=https://github.com/ncsa/pqsee/releases/latest/download && t=$(date +%s) && file=pqsee-$(uname -s)-$(uname -m) && curl -fsSL "$base/$file?refresh=$t" -o pqsee && sum=$(sha256sum pqsee 2>/dev/null || shasum -a 256 pqsee) && curl -fsSL "$base/SHA256SUMS?refresh=$t" | grep -Fx "${sum%% *}  $file" && chmod +x ./pqsee && ./pqsee --version
```

Continue when PQSee prints its version. The sample in step 2 uses `tar` on Windows and `unzip` on the other platforms.

</details>

<details>
<summary><strong>2. Running it on a synthetic sample and reading the results</strong></summary>

Download and extract the [synthetic Zeek logs](data/sample), then run PQSee.

**Windows CMD or PowerShell**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/ncsa/pqsee/releases/latest/download/pqsee-sample.zip -o sample.zip && tar.exe -xf sample.zip && .\pqsee.exe analyze sample --summary"
```

**WSL 2, macOS and Linux**

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/pqsee-sample.zip -o sample.zip && unzip -qo sample.zip && ./pqsee analyze sample --summary
```

The sample shows PQC key exchange in **2 of 3 TLS connections (66.7%)** and **2 of 4 SSH sessions (50%)**. These percentages count records that name a key exchange. The [sample packet captures](data/pqc-pcaps/README.md) cover additional algorithms and protocols. You can also [run PQSee on your own Zeek logs](src/getting-started/DETAILS.md#8-your-own-captures-and-logs).

</details>

<details>
<summary><strong>3. Running it on a live packet capture</strong></summary>

PQSee 0.3.2 includes an [interactive four-layer dashboard](src/getting-started/README.md#interactive-dashboard) for 80×24 terminals. Use `--live --tui --extended` to see client offers, observed PQC use and a rolling event log.

**Windows CMD or PowerShell (as Administrator)**

```cmd
.\pqsee.exe analyze -i auto --live --extended --system-info --duration 30
```

**WSL 2, macOS and Linux**

```sh
sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30
```

</details>

<details>
<summary><strong>4. Creating an adoption report and comparing it with published rates</strong></summary>

PQSee 0.2.6 adds [algorithm names, counts and percentages](community-pqc-adoption/README.md#algorithm-details) to [optional community reports](src/getting-started/README.md#share-a-community-pqc-adoption-report-optional). The optional flag looks up your approximate location through IPinfo. You review the CSV before opening a public GitHub issue.

PQSee 0.3.0 makes the capture parser itself formally verified with Verus and native by default: it names ML-KEM certificate keys and reads key exchanges Zeek does not know. Pass `--zeek 9` to `pqsee capture` or `analyze` when you need Zeek 9 logs exactly; `--zeek 9` matches Zeek 9.0.2 field for field on the test corpus and on Zeek's own test traces.

Compare your traffic with the [published rates](src/getting-started/DETAILS.md#9-published-baselines-for-comparison) using the same protocol, time period, and denominator. For the NCSA OpenSSH comparison, use the SSH `hybrid_key_exchange` row in [daily-adoption.csv](src/getting-started/DETAILS.md#daily-adoptioncsv) and calculate `100 × pqc_records / log_records_in_scope`. The sample gives 50% (2 of 4). Use your own traffic to measure adoption at your site.

</details>

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.svg)

*30-second loopback demo with local TLS and QUIC connections and replayed SSH and DNSSEC samples.*

### Live capture in one command

Start in an empty folder. Each command downloads uv and the [latest PQSee binary](https://github.com/ncsa/pqsee/releases/latest), verifies the binary against the release checksum, and starts a 30-second capture.

**Windows x64 · Open CMD or PowerShell as Administrator**

```cmd
cmd.exe /d /c "curl.exe -fsSL https://github.com/astral-sh/uv/releases/latest/download/uv-x86_64-pc-windows-msvc.zip -o uv.zip && tar.exe -xf uv.zip uv.exe && curl.exe -fsSL https://github.com/ncsa/pqsee/releases/latest/download/pqsee-Windows-x86_64.exe?refresh=%RANDOM% -o pqsee.exe && curl.exe -fsSL https://github.com/ncsa/pqsee/releases/latest/download/SHA256SUMS?refresh=%RANDOM% -o SHA256SUMS && for /f %h in ('findstr /l pqsee-Windows-x86_64.exe SHA256SUMS') do (certutil -hashfile pqsee.exe SHA256 | findstr /ix %h >nul && .\uv.exe run --no-project -- .\pqsee.exe analyze -i auto --live --extended --system-info --duration 30)"
```

**macOS, Linux, and WSL 2 (x86-64 or ARM64)**

```sh
curl -fsSL https://astral.sh/uv/install.sh | UV_UNMANAGED_INSTALL="$PWD" sh -s -- --quiet && base=https://github.com/ncsa/pqsee/releases/latest/download && t=$(date +%s) && file=pqsee-$(uname -s)-$(uname -m) && curl -fsSL "$base/$file?refresh=$t" -o pqsee && sum=$(sha256sum pqsee 2>/dev/null || shasum -a 256 pqsee) && curl -fsSL "$base/SHA256SUMS?refresh=$t" | grep -Fqx "${sum%% *}  $file" && chmod +x ./pqsee && ./uv run --no-project -- sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30
```

Open a new HTTPS connection during the capture. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution. WSL 2 only sees traffic on its own interface.

## Publications, Citations, and Acknowledgements
Please cite the following paper when using PQSee’s statistics on PQC adoption.

Sowa, Jakub, Bach Hoang, Advaith Yeluru, Steven Qie, Anita Nikolich, Ravishankar
Iyer, and Phuong Cao. "*Post-quantum cryptography (pqc) network instrument:
Measuring pqc adoption rates and identifying migration pathways.*" In 2024 IEEE
International Conference on Quantum Computing and Engineering (QCE), vol. 1, pp. 1835-1846. IEEE, 2024. DOI [10.1109/QCE60285.2024.00213](https://ieeexplore.ieee.org/abstract/document/10821264)

```bibtex
@inproceedings{sowa2024post,
  title={Post-quantum cryptography (pqc) network instrument: Measuring pqc adoption rates and identifying migration pathways},
  author={Sowa, Jakub and Hoang, Bach and Yeluru, Advaith and Qie, Steven and Nikolich, Anita and Iyer, Ravishankar and Cao, Phuong},
  booktitle={2024 IEEE International Conference on Quantum Computing and Engineering (QCE)},
  volume={1},
  pages={1835--1846},
  year={2024},
  organization={IEEE}
}
```

![PQSee Pipeline](pipeline_v2.png)

This material is based upon work supported by the National Science Foundation
under Grant No. 2402940. Principal Investigator: Phuong Cao, Co-PI: Anita Nikolich, Santiago Nuñez-Corrales, Ravishankar Iyer.

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")
