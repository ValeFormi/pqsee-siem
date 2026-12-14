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
<summary><strong>1. Installing PQSee</strong></summary>

Start in an empty, writable folder and run the command for your platform. The installer downloads the [latest PQSee binary](https://github.com/ncsa/pqsee/releases/latest), checks it against the release's [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/latest/download/SHA256SUMS), and prints the version. No Rust, Python, or Zeek installation is required. Use the same folder for the remaining steps.

**macOS, Linux and WSL 2** (x86-64 or ARM64)

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash
```

**Windows CMD or PowerShell** (x64)

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd"
```

The same command works in Command Prompt, Windows PowerShell and PowerShell 7. Each later step adds a mode to the end of this command: `sample`, `analyze PATH` or `live`. Every mode installs or updates PQSee first, so you can start with any of them.

</details>

<details>
<summary><strong>2. Analyzing logs: the synthetic sample or your own</strong></summary>

Run PQSee on the [synthetic Zeek logs](data/sample):

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- sample
```

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd sample"
```

The sample shows PQC key exchange in **2 of 3 TLS connections (66.7%)** and **2 of 4 SSH sessions (50%)**. These percentages count records that name a key exchange. The [sample packet captures](data/pqc-pcaps/README.md) cover additional algorithms and protocols.

To analyze [your own Zeek logs](src/getting-started/DETAILS.md#8-your-own-captures-and-logs) or a packet capture, pass its path after `analyze`. An optional second path names the results folder (`pqsee-results` by default).

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- analyze /path/to/zeek-logs
```

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd analyze C:\zeek-logs"
```

Once PQSee is installed, you can also run it directly: `./pqsee analyze PATH --summary` or `.\pqsee.exe analyze PATH --summary`. Use the direct form for Windows paths with spaces.

</details>

<details>
<summary><strong>3. Running the live view on your own traffic</strong></summary>

`live` opens the [interactive dashboard](src/getting-started/README.md#interactive-dashboard) on the default network interface for 30 seconds, then writes the report. Capturing needs administrator rights: the macOS and Linux installer asks for your `sudo` password, and on Windows you open Command Prompt or PowerShell **as Administrator**.

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- live
```

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd live"
```

Open a new HTTPS connection during the capture. Options after `live` go to PQSee and replace the defaults, for example `live --duration 120`. Press `?` in the dashboard for its keys and `q` to finish early. Without a terminal, PQSee prints the live view as lines instead. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution, because WSL 2 only sees traffic on its own interface.

Once installed, the direct commands are `sudo ./pqsee analyze -i auto --live --tui --extended` and, as Administrator, `.\pqsee.exe analyze -i auto --live --tui --extended`.

</details>

<details>
<summary><strong>4. Creating an adoption report and comparing it with published rates</strong></summary>

PQSee 0.2.6 adds [algorithm names, counts and percentages](community-pqc-adoption/README.md#algorithm-details) to [optional community reports](src/getting-started/README.md#share-a-community-pqc-adoption-report-optional). The optional flag looks up your approximate location through IPinfo. You review the CSV before opening a public GitHub issue.

PQSee 0.3.0 makes the capture parser itself formally verified with Verus and native by default: it names ML-KEM certificate keys and reads key exchanges Zeek does not know. Pass `--zeek 9` to `pqsee capture` or `analyze` when you need Zeek 9 logs exactly; `--zeek 9` matches Zeek 9.0.2 field for field on the test corpus and on Zeek's own test traces.

Compare your traffic with the [published rates](src/getting-started/DETAILS.md#9-published-baselines-for-comparison) using the same protocol, time period, and denominator. For the NCSA OpenSSH comparison, use the SSH `hybrid_key_exchange` row in [daily-adoption.csv](src/getting-started/DETAILS.md#daily-adoptioncsv) and calculate `100 × pqc_records / log_records_in_scope`. The sample gives 50% (2 of 4). Use your own traffic to measure adoption at your site.

</details>

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.svg)

*30-second loopback demo with local TLS and QUIC connections and replayed SSH and DNSSEC samples. [Watch the GIF](src/getting-started/demo/live-en0.gif).*

**Run it on your own traffic.** `live` opens the [interactive dashboard](src/getting-started/README.md#interactive-dashboard) on the default network interface for 30 seconds, then writes the report. Capturing needs administrator rights: the macOS and Linux installer asks for your `sudo` password, and on Windows you open Command Prompt or PowerShell **as Administrator**.

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- live
```

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd live"
```

Open a new HTTPS connection during the capture. Options after `live` go to PQSee and replace the defaults, for example `live --duration 120`. Press `?` in the dashboard for its keys and `q` to finish early. Without a terminal, PQSee prints the live view as lines instead. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution, because WSL 2 only sees traffic on its own interface.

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
