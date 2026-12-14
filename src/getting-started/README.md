# Getting started with PQSee

## 1. Read raw Zeek logs

Start in an empty, writable folder. One command downloads the [latest release](https://github.com/ncsa/pqsee/releases/latest), checks the binary against the release's SHA-256 checksums, and analyzes the [sample Zeek JSON logs](../../data/sample). No Rust, Python or Zeek installation is required.

**macOS, Linux and WSL 2**

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- sample
```

**Windows CMD or PowerShell**

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd sample"
```

**Expected output**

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

The sample shows post-quantum key exchange in **2 of 3 TLS connections** and **2 of 4 SSH sessions**.

To analyze your own logs, replace `sample` with `analyze` and the folder containing your JSON `ssl.log`, `ssh.log` or `x509.log` files. PQSee prints the summary and saves the CSV tables in `pqsee-results`. Add a new folder name after the path to save them elsewhere.

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- analyze /path/to/zeek-logs
```

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd analyze C:\zeek-logs"
```

<details>
<summary><strong>Alternative: the Python demo</strong></summary>

The [Python script](../pqsee_zeek_demo.py) prints the same summary from the source release. It needs Python 3 and no extra packages. Add a new output folder as the last argument to save six CSV tables.

**macOS, Linux and WSL 2** (you need `curl` and `unzip`)

```sh
curl -fsSLo pqsee.zip https://github.com/ncsa/pqsee/releases/latest/download/pqsee-source.zip && unzip -q pqsee.zip && python3 pqsee/src/pqsee_zeek_demo.py pqsee/data/sample
```

**Windows CMD or PowerShell** (with [Python](https://www.python.org/downloads/windows/) or [uv](https://docs.astral.sh/uv/) installed; replace `python` with `uv run` for uv)

```cmd
cmd /c "curl.exe -fsSLo pqsee.zip https://github.com/ncsa/pqsee/releases/latest/download/pqsee-source.zip && tar.exe -xf pqsee.zip && python pqsee\src\pqsee_zeek_demo.py pqsee\data\sample"
```

</details>

## 2. Live capture

Start in an empty, writable folder. The installer downloads the [latest release](https://github.com/ncsa/pqsee/releases/latest), checks the binary against the release's SHA-256 checksums and opens the [interactive dashboard](#interactive-dashboard) on the default interface for 30 seconds. If the folder already holds the latest verified binary, it is kept.

**macOS, Linux and WSL 2** (the installer asks for your `sudo` password; in WSL 2, use a terminal inside your Linux distribution)

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- live
```

**Windows CMD or PowerShell** (open it **as Administrator**)

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd live"
```

Options after `live` go to PQSee and replace the defaults, for example `live --duration 120` or `live --packets 5000`. To skip the installer, run `sudo ./pqsee analyze -i auto --live --tui --extended --duration 30`, or the same with `.\pqsee.exe` on Windows.

Open a new HTTPS site during the capture. PQSee selects the default network interface, updates the display every second, and saves the final CSV files in `pqsee-results`.

![PQSee 0.3.3 showing TLS and QUIC algorithm details and header bytes during a loopback capture](demo/live-en0.svg)

*The real PQSee 0.3.3 dashboard during a 30-second loopback capture. [Watch the GIF](demo/live-en0.gif).*

### Interactive dashboard

Try the dashboard without capture privileges. This command installs PQSee and replays [real PQC handshakes](../../data/pqc-pcaps/real) recorded in a packet capture.

**macOS, Linux and WSL 2**

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/main/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

**Windows CMD or PowerShell**

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd && curl.exe -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/main/data/pqc-pcaps/real/real-handshakes.pcap && pqsee.exe analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
```

To replay your own recording, run `./pqsee analyze capture.pcap --live --tui --extended`, or `.\pqsee.exe` on Windows. The `live` command in [Live capture](#2-live-capture) opens the same dashboard on your network interface. Press `q` to finish.

The dashboard reads from top to bottom in one 80×24 frame.

```text
┏━ PQSee 0.3.3 · LIVE en0 · 00:01:12 ━━━━━━━━━━━━━ PQC records 6/10 · 60.0% ━┓
┃ 100% │ PQC share of records over time  .       .       .       .       .    ┃
┃  50% │ .       .       .       .       .       .       .       .       .  * ┃
┃   0% │ .       .       .       .       .       .       .       .       .    ┃
┣━ LAYER ━━━━━━━━━━━━━━━ OFFERED ━━━━━ PQC IN USE ━━━━━━ TOP PQC ALGORITHM ━━━┫
┃  APPLICATION               1/2 ████░░  66.7%       2/3 key exchanges        ┃
┃    TLS key exchange        1/2 ███░░░  50.0%       1/2 X25519MLKEM768     1 ┃
┃    SSH key exchange          - ██████ 100.0%       1/1 mlkem768x2551~     1 ┃
┃    ...                                                                      ┃
┃  TRANSPORT (QUIC)          0/1 ░░░░░░   0.0%       0/1 No PQC             0 ┃
┃  INTERNET           4,180 IP packets · 0 pkt/s                              ┃
┃  LINK               Ethernet · 4,200 frames · 4.2 MB · 0.0 kbit/s           ┃
┣━ RECENT PQC EVENTS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━ PQC IDs SEEN ━━━━━━━━━━┫
┃ 14:02:31 Hybrid KEM   X25519+ML-KEM-768           ┃ All KEMs       2 of 111 ┃
┃ 14:02:33 Signature    ML-DSA-65                   ┃ All sigs.      2 of 196 ┃
┃                                                   ┃ Total          4 of 307 ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━━━━━━━━━━━┛
↑↓ select  d details  c chart  p pause  ? help  q quit       4/307 PQC IDs seen
```

The top border shows the version, capture mode and interface, elapsed time, and the share of protocol records using PQC. The chart below it plots that cumulative share across all protocols on a fixed 0–100% scale. Each refresh adds one point at the right edge. A record with several PQC algorithms counts once. Client offers alone do not count.

The layer table lists Application first, then Transport, Internet and Link, as in the TCP/IP model. Its columns separate client offers from observed use.

- **OFFERED** counts TLS, QUIC and SSH records whose client offered at least one PQC or hybrid algorithm. It appears with `--extended`, and each qualifying record counts once even when several client lists include PQC. A dash means no client offers yet. Rows without client offers, such as X.509, leave it blank.
- **PQC IN USE** shows a bar, a percentage and the PQC count out of all observations for the measure. For example, 114 PQC key exchanges out of 139 observed TLS key exchanges gives 82.0%. A dash means there are no observations yet. The Application row combines TLS and SSH key exchanges, and the Transport row shows QUIC server key exchanges.
- **TOP PQC ALGORITHM** shows the most frequently observed PQC algorithm on that row and its count. If several algorithms appear, the PQC IN USE count can exceed this count. Press `d` and use `,` or `.` to list the others.

An offer alone cannot confirm that a server received or selected an algorithm.

| Key | TCP/IP layer | OSI layers | Measures |
| --- | --- | --- | --- |
| `4` | Application | 7–5 | TLS, X.509, SSH and DNSSEC |
| `3` | Transport | 4 | QUIC key exchange |
| `2` | Internet | 3 | Packets per second |
| `1` | Link | 2–1 | Link type and throughput |

**RECENT PQC EVENTS** lists the newest events at the bottom, with time, catalog type and algorithm. Time uses the original record timestamp in the local time zone, in 24-hour `HH:MM:SS` format, including during replay. Missing timestamps appear as `--:--:--`. Types use the detailed catalog categories, including KEM, Hybrid KEM and Signature. A hybrid such as `X25519MLKEM768` appears as `X25519+ML-KEM-768`. A question mark indicates an unknown component, and a trailing `~` marks a shortened name. The same algorithm appears once per record.

**PQC IDs SEEN** counts distinct identifiers observed in Application and Transport against the 307 post-quantum and hybrid identifiers in the built-in catalog. An identifier used in both layers counts once. Repeated uses and client offers do not increase the total. When the panel has room, for example after `c` hides the chart, it lists all six catalog types. Otherwise it combines them into KEMs and signatures. Narrower terminals stack the two panels.

The last line shows the most useful keys and the total number of PQC IDs seen. Press `?` to replace the panels with the full key list.

Use the arrow keys or `j`/`k` to move the cursor through every row of the table. Press `d` to list the algorithms observed on the selected row, with each algorithm's share and count, and `,` or `.` to scroll that list. Press `h` to show up to four bytes from each recent algorithm header, such as `TLS server X25519MLKEM768 … 11 ec 04 60`. Press Tab to close details and hex and return the cursor to the top.

| Key | Action |
| --- | --- |
| Up/down or `k`/`j` | Move the cursor through the table rows |
| `1`–`4` | Jump to a layer |
| Left/right or `[`/`]` | Previous or next layer |
| `d` | List the selected row's algorithms |
| Page Up/Down or `,`/`.` | Scroll that list |
| `h` | Toggle algorithm header bytes |
| `c` | Toggle the PQC chart |
| `p` | Freeze or resume the display while capture continues |
| `+`/`-` | Refresh faster or slower |
| `s` | Write the displayed frame to `pqsee-live-snapshot.txt` |
| Tab | Reset the view |
| `?` | Show or hide the full key list |
| `q` or Ctrl-C | Finish and save results |

Both `analyze` and `capture` accept `--live --tui`. With `--system-info`, system information appears in the final report. Redirecting input or diagnostic output switches to the printed view.

In the [30-second demo](demo/live-en0.gif) above, PQSee captures local TLS and QUIC connections and replayed SSH and DNSSEC samples on `lo0`. Press `d` to expand TLS key exchange, then `3` to see the QUIC algorithms. Seven of the 14 QUIC server key shares were hybrid, so **TRANSPORT (QUIC)** ends at 50%. Press Tab to return to the overview and `h` to show header bytes.

The **TLS 1.2 signature** row ends with 9/14 offered and 0/5 in use. Nine of 14 client signature offers included PQC. All five visible TLS 1.2 server signatures were classical.

### Read the printed live view

The **PQC records** counter counts each log record that uses PQC once, even if several fields match. **Unique PQC identifiers used** counts distinct post-quantum and hybrid catalog entries. TLS and QUIC server key shares appear immediately, so an identifier can appear before the connection produces a log record. Client offers alone do not count.

The count excludes 29 classical identifiers from the catalog of 336. A hundred connections using the same `X25519MLKEM768` group contribute just one of the 307 possible PQC identifiers.

The start time uses local time with a seasonal zone abbreviation such as CST or CDT. With `--system-info`, the bottom of the live view and final report shows the OS, kernel version, CPU, interface, and TCP and UDP counts. Omit the flag to hide these details.

For the full view with the footer, use a terminal at least 110 columns wide and 42 rows tall. Each row summarizes the capture across many records. The left column counts offers that include PQC. The middle shows observed usage by layer. The **Server Accepted Algo** column shows server selections for handshakes, observed algorithms for certificates and DNSSEC, and traffic details for packet rows.

`WIRE` shows algorithm headers. For a TLS key share, it shows only the group and key length.

### Share a community PQC adoption report (optional)

With [PQSee 0.2.6](https://github.com/ncsa/pqsee/releases/tag/v0.2.6), `--community-pqc-adoption` saves a 28-column CSV with PQC and classical algorithm counts. You can share a report with a GitHub account. No fork or Git installation is required.

Start in an empty, writable folder. The `community` mode of the installer verifies the [latest PQSee binary](https://github.com/ncsa/pqsee/releases/latest) and captures 30 seconds on the default interface with the printed live view, so the consent prompt that follows stays readable. No Rust, Cargo or Python installation is required.

After capture, PQSee asks [IPinfo](https://ipinfo.io/) for your approximate city, state or region, and country. IPinfo sees your public IP. PQSee saves the location, OS family, version, duration and aggregate TLS, SSH and X.509 counts locally. The CSV excludes IP addresses and raw packets. **Nothing is submitted automatically.**

**macOS, Linux and WSL 2**

```sh
curl -fsSL https://github.com/ncsa/pqsee/releases/latest/download/install.sh | bash -s -- community
```

**Windows CMD or PowerShell** (open it **as Administrator**)

```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/latest/download/install.cmd && install.cmd community"
```

Open a new HTTPS connection during the capture. In WSL 2, run `curl -I https://github.com` in a second terminal inside the same Linux distribution. WSL 2 only sees traffic on its own interface.

Review the CSV in your terminal. The report includes [recognized algorithm names and counts](../../community-pqc-adoption/README.md#algorithm-details). **The link contains the CSV and location.** Opening it sends that information to GitHub and may save it in browser history.

1. Type **y** to open a prefilled GitHub issue, **p** to print the link over SSH, or press **Enter** to keep the report local.
2. Review the form and select **Create issue**. Your GitHub identity and the report will be public. Share only measurements you have permission to publish.

GitHub Actions validates the CSV, saves it once and closes the issue. You can also [submit a saved CSV or use a pull request](../../community-pqc-adoption/README.md#submit-a-saved-csv).

## Build from Source

Use this option to build the [latest release](https://github.com/ncsa/pqsee/releases/latest) from [crates.io](https://crates.io/crates/pqsee) with Rust 2024. See [build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) if you need a C compiler.

**macOS, Linux and WSL 2** (installs Rust with rustup if needed)

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env" && cargo install --locked pqsee && pqsee --version
```

**Windows CMD or PowerShell** (accept the Visual Studio C++ build tools if prompted)

```cmd
winget.exe install --id Rustlang.Rustup -e
```

Reopen Command Prompt or PowerShell so `cargo` is available, then run:

```cmd
cmd /c "cargo install --locked pqsee && pqsee --version"
```

To build a checkout of the repository instead, run `cargo install --locked --path src/pqsee-rs` from its root.

## Troubleshooting and details

- **Missing `winget` on Windows?** Install [App Installer](https://apps.microsoft.com/detail/9nblggh4nns1) from the Microsoft Store.
- **Missing tools?** On Ubuntu or Debian, run `sudo apt install curl unzip`. On Windows, use the built-in `curl.exe` and `tar.exe` commands.
- **Build failed?** PQSee uses the Rust 2024 edition. Check the [compiler and build prerequisites](DETAILS.md#install-pqsee-on-linux-macos-or-windows) for your system.
- **Wrong interface or no default route?** Check the `Listening on` line. `-i auto` picks the default IPv4 route, falling back to IPv6. A VPN can change that choice. Replace `-i auto` with `-i "Wi-Fi"`, `-i en0`, or `-i eth0` to select an interface yourself. List interfaces with `netsh interface show interface` on Windows, `ifconfig -l` on macOS, or `ip -br link` on Linux and WSL 2.
- **No handshakes in WSL 2?** PQSee captures traffic on the selected [WSL network interface](https://learn.microsoft.com/en-us/windows/wsl/networking). It does not see all traffic across the Windows host. While capture is running, open a second terminal in the same WSL distribution and run `curl -I https://example.com` to generate an HTTPS handshake. To capture traffic from a Windows browser, run PQSee in Command Prompt or PowerShell as Administrator.
- **Windows capture fails?** Use PQSee 0.2.2 or later. Check `pktmon status` for an existing session. PQSee uses [Windows Packet Monitor and ETW](DETAILS.md#windows) without an extra driver.
- **Want a longer capture?** Omit `--duration 30` and press Ctrl+C to finish. If the output folder already exists, PQSee adds a number to the new folder.
- **Windows cannot find `python`, `uv` or `cargo`?** Reopen Command Prompt or PowerShell after installing it so the new command is on `PATH`.

See [the sample live report](DETAILS.md#2-a-live-pqc-handshake-on-a-network-interface), [how to read a packet capture](DETAILS.md#1-pqc-in-a-raw-packet-capture), [the CSV files](DETAILS.md#7-output-files), or [more troubleshooting](DETAILS.md#error-messages).
