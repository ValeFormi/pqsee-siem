# Getting started with PQSee

PQSee measures how much of your network traffic uses post-quantum cryptography (PQC). It reads a live interface, a packet capture or Zeek logs, and reports the algorithms it finds in TLS, SSH, QUIC, X.509 and DNSSEC. It looks at how connections are set up, not at the data they carry.

1. [Install PQSee and run the sample](#1-install-pqsee-and-run-the-sample)
2. [Capture live traffic](#2-live-capture)
3. [Analyze captures or Zeek logs](#3-analyze-captures-or-zeek-logs)

## 1. Install PQSee and run the sample

Run this in an empty folder. It downloads [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9), verifies its [SHA-256 checksum](https://github.com/ncsa/pqsee/releases/download/v0.3.9/SHA256SUMS), and analyzes a small set of sample logs. You do not need administrator rights, Rust, Python or Zeek.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `unzip`)

<!-- pqsee:sample -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh sample
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd sample"
```

You should see:

```text
PQC adoption, 2025-01-01 (UTC):
  TLS key exchange              2 of 3 connections          66.7%  X25519MLKEM768 2
    completed handshakes only   1 of 2 connections          50.0%
  SSH key exchange              2 of 4 sessions             50.0%  mlkem768x25519-sha256 1, sntrup761x25519-sha512@openssh.com 1
  SSH server host key           1 of 4 sessions             25.0%  ssh-mldsa44 1
  X.509 certificate key         2 of 3 certificates         66.7%  2.16.840.1.101.3.4.3.17 2
  X.509 certificate signature   1 of 4 certificates         25.0%  2.16.840.1.101.3.4.3.17 1
Counts include only records that name an algorithm; certificates count once per day.
```

- `X25519MLKEM768` is a hybrid key exchange: classical X25519 combined with post-quantum ML-KEM.
- `2.16.840.1.101.3.4.3.17` is the identifier for ML-DSA-44, a post-quantum signature.
- TLS 1.3 encrypts certificates, so on real traffic the X.509 rows mostly reflect TLS 1.2 and earlier.

Each run also saves CSV files in `pqsee-results`, then `pqsee-results-2`, and so on.

**The steps below use the program you just installed.** On Windows, type `.\pqsee.exe` in place of `./pqsee` or `sudo ./pqsee`.

## 2. Live capture

This opens the dashboard on your default interface for 60 seconds. On Windows, use a terminal opened **as Administrator**.

```sh
sudo ./pqsee analyze -i auto --live --tui --extended --duration 60
```

**Start a new connection while it runs.** PQSee only sees connections that begin during the capture. Open a website, or run `curl -I https://github.com` in a second terminal.

| To | Do this |
| --- | --- |
| Choose an interface | Replace `auto` with its name, such as `eth0`, `en0` or `"Wi-Fi"` |
| Measure more than one computer | Run PQSee on a machine that receives mirrored traffic (a SPAN port or tap), and choose that interface |
| Run longer | Change `60`, or leave out `--duration 60` and press `q` to stop |
| Get plain text instead of the dashboard | Leave out `--tui` |

### Interactive dashboard

![The PQSee dashboard during a test capture, showing TLS and QUIC algorithm details, header bytes and upgrade targets](demo/live-en0.svg)

- **OFFERED** is how often clients offered PQC.
- **PQC IN USE** is how often PQC was actually negotiated. This is your adoption rate.
- **TOP ALGORITHM** is the most common algorithm on that row: `✓` for PQC, `✗` for classical.

**Press `t` to see what to upgrade.** PQSee lists each server it saw and which side is holding back PQC:

| Upgrade | Meaning | What to do |
| --- | --- | --- |
| `server` | The client offered PQC, but the server chose a classical key exchange | Update the server’s TLS library or OpenSSH, or enable its hybrid groups |
| `client` | The client did not offer PQC | Update the browser, library or SSH client |
| `?` | PQSee could not see the client’s offer | Check both sides |
| `none` | The connection already uses PQC | Nothing |

Other useful keys: `d` lists the algorithms on a row, `r` hides server names and addresses before you take a screenshot, `?` shows more keys, and `q` quits and saves.

<details>
<summary><strong>Try the dashboard with a recording (no administrator rights)</strong></summary>

This replays [recorded handshakes](../../data/pqc-pcaps/real) in a little over a minute.

**macOS, Linux and WSL 2**

<!-- pqsee:replay -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:replay -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd && curl.exe -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap && .\pqsee.exe analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
```

</details>

<details>
<summary><strong>How PQSee counts</strong></summary>

- A record with several PQC algorithms counts once.
- Client offers never count as PQC in use.
- Each percentage divides PQC records by the records that name an algorithm. A dash means there are none yet.
- The APPLICATION row combines TLS and SSH key exchanges. QUIC has its own row.
- **Unique PQC Seen** counts different algorithms, out of the 307 identifiers in the [catalog](../../CATALOG.md).
- With Encrypted Client Hello, PQSee shows the server’s address instead of its name.

</details>

## 3. Analyze captures or Zeek logs

This step does not need administrator rights.

**Packet capture** (`.pcap` or `.pcapng`)

```sh
./pqsee analyze capture.pcap --extended
```

`--extended` adds QUIC, DNSSEC and client offers.

**Zeek logs** (a folder with `ssl.log`, `ssh.log` or `x509.log`)

```sh
./pqsee analyze /path/to/zeek-logs --summary
```

The logs must be in JSON format. If PQSee rejects them, [change Zeek’s log format](DETAILS.md#error-messages).

To name the results folder, add it after the input path. See [what each CSV file contains](DETAILS.md#7-output-files) and [published rates to compare with](DETAILS.md#9-published-baselines-for-comparison).
### Share a community PQC adoption report (optional)

You can contribute a short measurement to help show how PQC use is growing. This command captures 60 seconds of traffic, saves two CSV files on your computer, and then asks whether you want to share them. **Nothing is submitted automatically.**

**What the files contain**

- **The report:** algorithm names and counts, your approximate city, region and country, your network number (ASN), operating system version, link speed and capture length.
- **The [metadata file](../../community-pqc-adoption/README.md#the-metadata-file):** your processor and kernel, the capture date, packet and record counts, and an optional note.

Neither file contains IP addresses or raw packets.

**Note:** PQSee looks up your approximate location through [IPinfo](https://ipinfo.io/), which sees your public IP address even if you don't share the report.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `shasum`)

<!-- pqsee:community -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh community --duration 60
```

**Windows CMD or PowerShell** (open it **as Administrator**)

<!-- pqsee:community -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd community --duration 60"
```

Open a new HTTPS connection during the capture. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution. WSL 2 only sees traffic on its own interface.

Review the CSV in your terminal. The report includes [recognized algorithm names and counts](../../community-pqc-adoption/README.md#algorithm-details). **The link contains the CSV and location.** Opening it sends that information to GitHub and may save it in browser history.

1. Type **y** to open a prefilled GitHub issue, **p** to print the link over SSH, or press **Enter** to keep the report local. To share through Box or email instead, add `--share-box URL` or `--share-email ADDRESS` to the command, as [the community guide](../../community-pqc-adoption/README.md#share-by-box-or-email) shows.
2. Review the form and select **Create issue**. Your GitHub identity and the report will be public. Share only measurements you have permission to publish.

GitHub Actions validates both files, saves them once and closes the issue. You can also [submit a saved CSV or use a pull request](../../community-pqc-adoption/README.md#submit-a-saved-csv).

## Build from Source

Build [PQSee 0.3.9 from crates.io](https://crates.io/crates/pqsee/0.3.9) with Rust 2024. See [build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) if you need a C compiler.

**macOS, Linux and WSL 2** (installs Rust with rustup if needed)

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env" && cargo install --locked --version 0.3.9 pqsee && pqsee --version
```

**Windows CMD or PowerShell** (accept the Visual Studio C++ build tools if prompted)

```cmd
winget.exe install --id Rustlang.Rustup -e
```

Reopen Command Prompt or PowerShell so `cargo` is available, then run:

```cmd
cmd /c "cargo install --locked --version 0.3.9 pqsee && pqsee --version"
```

To build a checkout of the repository instead, run `cargo install --locked --path src/pqsee-rs` from its root.

## Troubleshooting and details

- **Missing `winget` on Windows?** Install [App Installer](https://apps.microsoft.com/detail/9nblggh4nns1) from the Microsoft Store.
- **Missing tools?** On Ubuntu or Debian, run `sudo apt install curl unzip libdigest-sha-perl`. On Windows, use the built-in `curl.exe`, `certutil.exe` and `tar.exe` commands.
- **Build failed?** PQSee uses the Rust 2024 edition. Check the [compiler and build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) for your system.
- **No report after capture?** If PQSee prints `Found no SSH, TLS, X.509 or DNSSEC records`, it has no records to summarize. Start the capture again and open a new HTTPS connection on the selected interface, or [replay the sample capture](#interactive-dashboard).
- **Wrong interface or no default route?** Check the `Listening on` line. `-i auto` picks the default IPv4 route, falling back to IPv6. A VPN can change that choice. Replace `-i auto` with `-i "Wi-Fi"`, `-i en0`, or `-i eth0` to select an interface yourself. List interfaces with `netsh interface show interface` on Windows, `ifconfig -l` on macOS, or `ip -br link` on Linux and WSL 2.
- **No handshakes in WSL 2?** PQSee captures traffic on the selected [WSL network interface](https://learn.microsoft.com/en-us/windows/wsl/networking). It does not see all traffic across the Windows host. While capture is running, open a second terminal in the same WSL distribution and run `curl -I https://example.com` to generate an HTTPS handshake. To capture traffic from a Windows browser, run PQSee in Command Prompt or PowerShell as Administrator.
- **Windows capture fails?** Use PQSee 0.2.2 or later. Check `pktmon status` for an existing session. PQSee uses [Windows Packet Monitor and ETW](DETAILS.md#windows) without an extra driver.
- **Want a longer capture?** Omit `--duration 60` and press Ctrl+C to finish. If the output folder already exists, PQSee adds a number to the new folder.
- **Windows cannot find `python`, `uv` or `cargo`?** Reopen Command Prompt or PowerShell after installing it so the new command is on `PATH`.

See [the sample live report](DETAILS.md#2-a-live-pqc-handshake-on-a-network-interface), [how to read a packet capture](DETAILS.md#1-pqc-in-a-raw-packet-capture), [the CSV files](DETAILS.md#7-output-files), or [more troubleshooting](DETAILS.md#error-messages).
