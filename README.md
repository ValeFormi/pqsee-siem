<h1 align="center">
  <a id="pqsee" name="pqsee" href="#pqsee"><img src="assets/logo.png" width="56" height="56" alt="PQSee logo" align="absmiddle"></a>
  PQSee<br>
  Measure PQC adoption on your network
</h1>

<p align="center">
  <a href="https://github.com/ncsa/pqsee/releases/latest"><img src="https://img.shields.io/github/v/release/ncsa/pqsee?label=release&amp;logo=github&amp;cacheSeconds=300" alt="Latest GitHub release"></a>
  <a href="https://crates.io/crates/pqsee"><img src="https://img.shields.io/crates/v/pqsee.svg?logo=rust&amp;logoColor=white&amp;label=crates.io&amp;color=orange&amp;cacheSeconds=300" alt="PQSee version on crates.io"></a>
  <a href="https://github.com/ncsa/pqsee/actions/workflows/release.yml"><img src="https://github.com/ncsa/pqsee/actions/workflows/release.yml/badge.svg?branch=main" alt="Release builds"></a>
  <a href="https://crates.io/crates/pqsee"><img src="https://img.shields.io/crates/d/pqsee?logo=rust&amp;logoColor=white&amp;label=downloads&amp;cacheSeconds=3600" alt="crates.io downloads"></a>
  <a href="src/pqsee-rs/VERUS.md"><img src="https://img.shields.io/badge/formal%20verification-Verus-blue" alt="Formal verification with Verus"></a>
  <a href="https://pcao3.web.engr.illinois.edu/files/ieee-qce-camera.pdf"><img src="https://img.shields.io/badge/publication-IEEE%20QCE%202024-00629B" alt="IEEE QCE 2024 paper (PDF)"></a>
</p>

<p align="center">
  <a href="#live-pqc-capture">Demo</a> ·
  <a href="src/getting-started/README.md">Quick start</a> ·
  <a href="CATALOG.md">PQC Catalog</a> ·
  <a href="src/getting-started/DETAILS.md">Documentation</a>
</p>

**PQSee** measures the amount of post-quantum cryptography (PQC) in TLS, DNSSEC, X.509, and SSH on your network. It reads Zeek logs, a raw packet capture, or a live network interface and tells you which PQC algorithms appear and how often.

- **Inspect live PQC handshakes and digital signatures.** The [live dashboard](src/getting-started/README.md#2-live-capture) separates client offers from the algorithms peers use.
- **Track your migration.** Compare daily PQC counts and percentages in the [CSV reports](src/getting-started/DETAILS.md#7-output-files).

Organizations can use it to build a cryptographic inventory, set a baseline before a migration, and see how and where quantum-safe algorithms are deployed today. [PQSee][project] comes from [NSF-funded research][nsf-award] at the [National Center for Supercomputing Applications (NCSA)][ncsa] at the [University of Illinois Urbana-Champaign][uiuc] and on the [FABRIC testbed][fabric].

<p align="center">
  <img src="assets/banner.png" width="100%" alt="PQSee hands-on tutorial on measuring post-quantum cryptography adoption on the network, by Anita Nikolich and Phuong Cao, December 17, 2026. Illinois NCSA and FABRIC.">
    <a href="https://illinois.zoom.us/meeting/register/LXt8My02QHagxZQ_L1hPJg#/registration"> Webminar Registration: Dec 17th, 12:00 CT</a>
</p>


**New to PQSee? Start with the [Getting Started guide](src/getting-started/README.md).** It takes you from installation to your first adoption report.


## PQC Terms
These are the algorithm names you will see in the logs and in PQSee's output:

- **ML-KEM**, for key exchange. NIST standard FIPS 203. Appears in hybrids such as `X25519MLKEM768` (TLS) and `mlkem768x25519-sha256` (SSH). Early deployments used a pre-standard version, `X25519Kyber768Draft00`.
- **sntrup761**, for key exchange. Not a NIST standard. OpenSSH used it by default before switching to ML-KEM. Appears as `sntrup761x25519-sha512`.
- **ML-DSA (formerly Dilithium)**, for signatures. NIST standard FIPS 204.
- **SLH-DSA (formerly SPHINCS+)**, for signatures. NIST standard FIPS 205. 
- **Falcon**, for signatures. NIST's name for it is FN-DSA.

## What PQSee Looks For
PQSee checks the log fields below against its [catalog of 307 PQC identifiers](CATALOG.md). The catalog covers 36 algorithm families, an extensive set of pcap files containing PQC signatures, and [**sovereign PQC**](CATALOG.md#sovereign-pqc-signatures), including key exchange and signature algorithms from _national_ cryptography programs in Europe, Russia, the Middle East, and Asia.

| Measurement | Log | Fields | Examples |
| --- | --- | --- | --- |
| TLS key exchange | `ssl.log` | `curve` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519Kyber768Draft00` |
| TLS certificate | `x509.log` | `certificate.key_alg`, `certificate.sig_alg` | `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `ML-DSA-65`, `falcon512` |
| SSH key exchange and server host key | `ssh.log` | `kex_alg`, `host_key_alg` | **Key exchange** `mlkem768x25519-sha256`, `sntrup761x25519-sha512`<br>**Host key** `ssh-mldsa44`, `mldsa-44-ecdsa-p256-sha256` (hybrid), `ssh-falcon512`, `ssh-sphincs-sha256-128f-robust` |
| DNSSEC signatures and keys | `dnssec.log` | `rrtype`, `algorithm`, `private_algorithm` | `RRSIG` or `DNSKEY` with algorithm `18` (ML-DSA-44) or `19` (MTL-ML-DSA-44) |

<details>
<summary><strong>Sovereign PQC</strong></summary>

In a [sample capture](src/getting-started/DETAILS.md#3-algorithms-and-fields-that-zeek-does-not-log), PQSee identifies [SMAUG-T](https://kpqc.cryptolab.co.kr/smaug-t) for key exchange and [HAETAE](https://kpqc.cryptolab.co.kr/haetae) for signatures, both from [South Korea’s KpqC program](https://www.kpqc.or.kr/contents/03_exhibit/sub_03.html).

</details>

## Getting started

Start in an empty, writable folder. Each one-liner downloads [PQSee 0.3.5](https://github.com/ncsa/pqsee/releases/tag/v0.3.5) and verifies the binary against the release’s [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.5/SHA256SUMS). You can compile PQSee from source as well.

<details>
<summary><strong>1. Installing PQSee</strong></summary>

The install command prints `pqsee 0.3.5` and leaves `pqsee` or `pqsee.exe` in the current folder. No Rust, Python or Zeek installation is required.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `shasum`)

<!-- pqsee:install -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); curl -fsSLO "$base/$bin" && curl -fsSL "$base/SHA256SUMS" | grep -F "  $bin" | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && ./pqsee --version
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:install -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && .\pqsee.exe --version"
```

</details>

<details>
<summary><strong>2. Analyzing logs: the synthetic sample or your own</strong></summary>

Run PQSee on the [synthetic Zeek logs](data/sample). The command also checks the sample archive before extracting it. On macOS, Linux and WSL 2 you need `unzip`.

<!-- pqsee:sample -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); zip=pqsee-0.3.5-sample.zip; curl --fail-early -fsSLO "$base/$bin" -O "$base/$zip" -O "$base/SHA256SUMS" && grep -F "  $bin" SHA256SUMS | shasum -a 256 -c - && grep -F "  $zip" SHA256SUMS | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && unzip -qo "$zip" && ./pqsee analyze sample --summary
```

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && curl.exe -fsSLo sample.zip https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-sample.zip && certutil.exe -hashfile sample.zip SHA256 | findstr.exe /i 9c59024022ec84fbd47e1ded01d683a2d877fbacf7d760f45b2e7e37a67b1be5 >nul && tar.exe -xf sample.zip && .\pqsee.exe analyze sample --summary"
```

The sample shows PQC key exchange in **2 of 3 TLS connections (66.7%)** and **2 of 4 SSH sessions (50%)**. These percentages count records that name a key exchange. The [sample packet captures](data/pqc-pcaps/README.md) cover additional algorithms and protocols.

Replace `/path/to/zeek-logs` or `C:\zeek-logs` with the path to [your own Zeek logs](src/getting-started/DETAILS.md#8-your-own-captures-and-logs) or a packet capture. An optional second path names the results folder (`pqsee-results` by default).

<!-- pqsee:analyze -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); curl -fsSLO "$base/$bin" && curl -fsSL "$base/SHA256SUMS" | grep -F "  $bin" | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && ./pqsee analyze /path/to/zeek-logs --summary
```

<!-- pqsee:analyze -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && .\pqsee.exe analyze C:\zeek-logs --summary"
```

Once PQSee is installed, run `./pqsee analyze PATH --summary` or `.\pqsee.exe analyze PATH --summary`. For a Windows path with spaces, use the direct form with quotes, such as `.\pqsee.exe analyze "C:\Zeek logs" --summary`.

</details>

<details>
<summary><strong>3. Running the live view on your own traffic</strong></summary>

The command opens the [interactive dashboard](src/getting-started/README.md#interactive-dashboard) on the default network interface for 30 seconds, then writes the report. On macOS, Linux and WSL 2, `sudo` may ask for your password. On Windows, open Command Prompt or PowerShell **as Administrator**.

<!-- pqsee:live -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); curl -fsSLO "$base/$bin" && curl -fsSL "$base/SHA256SUMS" | grep -F "  $bin" | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && sudo ./pqsee analyze -i auto --live --tui --extended --system-info --duration 30
```

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && .\pqsee.exe analyze -i auto --live --tui --extended --system-info --duration 30"
```

<details>
<summary>WSL notes</summary>

Open a new HTTPS connection during the capture. For a two-minute capture, change `--duration 30` to `--duration 120`. Press `?` in the dashboard for its keys and `q` to finish early. Without a terminal, PQSee prints the live view as lines instead. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution, because WSL 2 only sees traffic on its own interface.

</details>

If PQSee is already installed, run `sudo ./pqsee analyze -i auto --live --tui --extended --system-info --duration 30` or, as Administrator, `.\pqsee.exe analyze -i auto --live --tui --extended --system-info --duration 30`.

</details>

<details>
<summary><strong>4. Creating an adoption report and comparing it with published rates</strong></summary>

The [community report](src/getting-started/README.md#share-a-community-pqc-adoption-report-optional) command captures 30 seconds on the default interface and prints live updates. It leaves out `--tui` so you can review the CSV and answer the sharing prompt after capture.

PQSee asks [IPinfo](https://ipinfo.io/) for your approximate location. IPinfo sees your public IP. The CSV includes the location and [algorithm names, counts and percentages](community-pqc-adoption/README.md#algorithm-details).

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `shasum`)

<!-- pqsee:community -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); curl -fsSLO "$base/$bin" && curl -fsSL "$base/SHA256SUMS" | grep -F "  $bin" | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && sudo ./pqsee analyze -i auto --live --extended --system-info --duration 30 --community-pqc-adoption
```

**Windows CMD or PowerShell** (open it **as Administrator**)

<!-- pqsee:community -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && .\pqsee.exe analyze -i auto --live --extended --system-info --duration 30 --community-pqc-adoption"
```

Press **Enter** to keep the report local. Choosing **y** opens a prefilled GitHub issue and sends the CSV to GitHub in the URL. Creating the issue makes the report public.

Compare your traffic with the [published rates](src/getting-started/DETAILS.md#9-published-baselines-for-comparison) using the same protocol, time period, and denominator. For the NCSA OpenSSH comparison, use the SSH `hybrid_key_exchange` row in [daily-adoption.csv](src/getting-started/DETAILS.md#daily-adoptioncsv) and calculate `100 × pqc_records / log_records_in_scope`. The sample gives 50% (2 of 4). Use your own traffic to measure adoption at your site.

</details>

### Live PQC capture

![PQSee capturing local test traffic with PQC and classical SSH, DNSSEC, TLS and QUIC](src/getting-started/demo/live-en0.svg)

*30-second loopback demo with local TLS and QUIC connections and replayed SSH and DNSSEC samples.*

**Run it on your own traffic.** The command opens the [interactive dashboard](src/getting-started/README.md#interactive-dashboard) on the default network interface for 30 seconds, then writes the report. On macOS, Linux and WSL 2, `sudo` may ask for your password. On Windows, open Command Prompt or PowerShell **as Administrator**.

<!-- pqsee:live -->
```sh
base=https://github.com/ncsa/pqsee/releases/download/v0.3.5; bin=pqsee-0.3.5-$(uname -s)-$(uname -m); curl -fsSLO "$base/$bin" && curl -fsSL "$base/SHA256SUMS" | grep -F "  $bin" | shasum -a 256 -c - && chmod +x "$bin" && mv -f "$bin" ./pqsee && sudo ./pqsee analyze -i auto --live --tui --extended --system-info --duration 30
```

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo pqsee.exe https://github.com/ncsa/pqsee/releases/download/v0.3.5/pqsee-0.3.5-Windows-x86_64.exe && certutil.exe -hashfile pqsee.exe SHA256 | findstr.exe /i 9bc1e0926063f0829f5726479869c7639eacdeb59b16cd6fa6e43dde1c77597f >nul && .\pqsee.exe analyze -i auto --live --tui --extended --system-info --duration 30"
```

<details>
<summary>WSL notes</summary>

Open a new HTTPS connection during the capture. For a two-minute capture, change `--duration 30` to `--duration 120`. Press `?` in the dashboard for its keys and `q` to finish early. Without a terminal, PQSee prints the live view as lines instead. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution, because WSL 2 only sees traffic on its own interface.

</details>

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

[![PQSee pipeline with all 29 items completed](pipeline_v2.png)](pipeline_v2.pdf)

[PQSee][project] grew out of [NSF-funded research][nsf-award] at the [National Center for Supercomputing Applications (NCSA)][ncsa] at the [University of Illinois Urbana-Champaign][uiuc] and on the [FABRIC testbed][fabric].

This material is based upon work supported by the [National Science Foundation](https://www.nsf.gov/)
under [Grant No. 2430244][nsf-award].

The principal investigator is [Phuong Cao](https://pcao3.web.engr.illinois.edu/). The co-principal investigators are [Anita Nikolich](https://ischool.illinois.edu/people/anita-nikolich), [Santiago Núñez-Corrales](https://www.ornl.gov/staff/santiago-nunez-corrales/) (Lead Quantum HPC Scientist at Oak Ridge National Laboratory), and [Ravishankar Iyer](https://iti.illinois.edu/people/profile/rkiyer).

Any opinions, findings, and conclusions or recommendations expressed in this
material are those of the author(s) and do not necessarily reflect the views of
the National Science Foundation.

![NSF Logo](https://nsf-gov-resources.nsf.gov/unified-nav/logo-desktop.png "NSF Logo")

[project]: https://pqsee.com/
[nsf-award]: https://www.nsf.gov/awardsearch/show-award/?AWD_ID=2430244
[ncsa]: https://www.ncsa.illinois.edu/
[uiuc]: https://illinois.edu/
[fabric]: https://fabric-testbed.net/
