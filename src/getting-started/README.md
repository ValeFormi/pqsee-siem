# Getting started with PQSee

**Before you start:** work in an empty folder where you can save files. Each command downloads [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9), checks it against the release’s [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.9/SHA256SUMS), and then runs it. If this version is already in the folder, the command reuses it, so you can start with any step. The program is saved there as `pqsee` (`pqsee.exe` on Windows). You do not need Rust, Python or Zeek.


## 1. Read raw Zeek logs

Start in an empty, writable folder. Each command downloads [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9) and the [sample Zeek JSON logs](../../data/sample), checks both downloads against the release’s [SHA-256 checksums](https://github.com/ncsa/pqsee/releases/download/v0.3.9/SHA256SUMS), and prints an adoption report. No Rust, Python or Zeek installation is required.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl`, `shasum` and `unzip`)

<!-- pqsee:sample -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh sample
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:sample -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd sample"
```

**Expected summary**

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

To analyze your own logs, replace `/path/to/zeek-logs` or `C:\zeek-logs` with the folder containing your JSON `ssl.log`, `ssh.log` or `x509.log` files. PQSee saves the CSV tables in `pqsee-results`, then `pqsee-results-2` and so on. To choose a different output folder, put its name after the input path.

<!-- pqsee:analyze -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh analyze /path/to/zeek-logs
```

<!-- pqsee:analyze -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd analyze C:\zeek-logs"
```

<details>
<summary><strong>Alternative: the Python demo</strong></summary>

The [Python script](../pqsee_zeek_demo.py) prints the same summary from the PQSee 0.3.9 source archive. It needs Python 3 and no extra packages. Add a new output folder as the last argument to save six CSV tables.

**macOS, Linux and WSL 2** (you need `curl` and `unzip`)

```sh
curl -fsSLo pqsee.zip https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-source.zip && unzip -qo pqsee.zip -d pqsee-src && python3 pqsee-src/pqsee/src/pqsee_zeek_demo.py pqsee-src/pqsee/data/sample
```

**Windows CMD or PowerShell** (with [Python](https://www.python.org/downloads/windows/) or [uv](https://docs.astral.sh/uv/) installed; replace `python` with `uv run` for uv)

```cmd
cmd /c "curl.exe -fsSLo pqsee.zip https://github.com/ncsa/pqsee/releases/download/v0.3.9/pqsee-source.zip && tar.exe -xf pqsee.zip && python pqsee\src\pqsee_zeek_demo.py pqsee\data\sample"
```

</details>

## 2. Live capture

In an empty, writable folder, run the command for your platform. It downloads and verifies [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9), then opens the [interactive dashboard](#interactive-dashboard) on the default interface for 60 seconds.

**macOS, Linux and WSL 2** (use your Linux terminal in WSL 2)

<!-- pqsee:live -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh live --duration 60
```

**Windows CMD or PowerShell** (open it **as Administrator**)

<!-- pqsee:live -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd live --duration 60"
```

For two minutes, change `--duration 60` to `--duration 120`. For a packet limit, replace it with `--packets 5000`. If you already have the binary, run `sudo ./pqsee analyze -i auto --live --tui --extended --system-info --duration 60` or, as Administrator, `.\pqsee.exe analyze -i auto --live --tui --extended --system-info --duration 60`.

Open a new HTTPS connection while the dashboard is running. For example, run `curl -I https://github.com` in a second terminal (`curl.exe -I https://github.com` on Windows). Wait for the handshake to appear before pressing `q` to finish early. PQSee updates the display every second and saves the CSV files in `pqsee-results`.

![PQSee 0.3.7 in the NEON theme showing TLS and QUIC algorithm details, header bytes and upgrade targets during a loopback capture](demo/live-en0.svg)

*The real PQSee 0.3.7 dashboard, in the NEON theme, during a 30-second loopback capture. [Watch the GIF](demo/live-en0.gif).*

### Interactive dashboard

Try the dashboard without capture privileges. This command installs PQSee and replays [real PQC handshakes](../../data/pqc-pcaps/real) recorded in a packet capture.

**macOS, Linux and WSL 2** (x86-64 or ARM64, with `curl` and `shasum`)

<!-- pqsee:replay -->
```sh
curl -fsSLo install.sh https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.sh && bash install.sh && curl -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap && ./pqsee analyze real-handshakes.pcap --live --tui --extended --refresh 0.5
```

**Windows CMD or PowerShell** (x64)

<!-- pqsee:replay -->
```cmd
cmd /c "curl.exe -fsSLo install.cmd https://github.com/ncsa/pqsee/releases/download/v0.3.9/install.cmd && call .\install.cmd && curl.exe -fsSLO https://raw.githubusercontent.com/ncsa/pqsee/v0.3.9/data/pqc-pcaps/real/real-handshakes.pcap && .\pqsee.exe analyze real-handshakes.pcap --live --tui --extended --refresh 0.5"
```

The full replay processes 2,294 packets. With `--extended`, the final summary shows PQC key exchange in 21 of 70 TLS connections and 4 of 7 SSH sessions.

To replay your own recording, run `./pqsee analyze capture.pcap --live --tui --extended` or `.\pqsee.exe analyze capture.pcap --live --tui --extended` on Windows. The command in [Live capture](#2-live-capture) opens the same dashboard on your network interface. Press `q` to finish.

The dashboard reads from top to bottom in one 80×24 frame.

```text
┏━ PQSee 0.3.3 · LIVE en0 · 00:01:12 ━━━━━━━━━━━━━ PQC records 6/10 · 60.0% ━┓
┃ 100% │ PQC share of records over time  .       .       .       .       .    ┃
┃  50% │ .       .       .       .       .       .       .       .       .  * ┃
┃   0% │ .       .       .       .       .       .       .       .       .    ┃
┣━ LAYER ━━━━━━━━━━━━━━━ OFFERED ━━━━━ PQC IN USE ━━━━━━ TOP ALGORITHM ━━━━━━━┫
┃  APPLICATION               1/2 ████░░  66.7%       2/3 key exchanges        ┃
┃    TLS key exchange        1/2 ███░░░  50.0%       1/2 ✓X25519MLKEM768    1 ┃
┃    SSH key exchange          - ██████ 100.0%       1/1 ✓mlkem768x25519-s~ 1 ┃
┃    ...                                                                      ┃
┃  TRANSPORT (QUIC)          0/1 ░░░░░░   0.0%       0/1 ✗x25519            1 ┃
┃  INTERNET           4,180 IP packets · 0 pkt/s                              ┃
┃  LINK               Ethernet · 4,200 frames · 4.2 MB · 0.0 kbit/s           ┃
┣━ RECENT PQC EVENTS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━ Unique PQC Seen ━━━━━━━┫
┃ 14:02:33 Signature    ML-DSA-65                   ┃ All KEMs       2 of 111 ┃
┃ 14:02:31 Hybrid KEM   X25519+ML-KEM-768           ┃ All sigs.      2 of 196 ┃
┃                                                   ┃ Total          4 of 307 ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━━━━━━━━━━━┛
↑↓ select  d details  t targets  p pause  ? help  q quit  4/307 Unique PQC Seen
```

The top border shows the version, capture mode and interface, elapsed time, and the share of records using PQC across the Application and Transport layers. Application records are the TLS, SSH, X.509 and DNSSEC log records. Transport records are the QUIC server key shares, counted as they pass. The chart below it plots that cumulative share on a fixed 0–100% scale. Each refresh adds one point at the right edge. A record with several PQC algorithms counts once. Client offers alone do not count.

The layer table lists Application first, then Transport, Internet and Link, as in the TCP/IP model. Its columns separate client offers from observed use.

- **OFFERED** counts TLS, QUIC and SSH records whose client offered at least one PQC or hybrid algorithm. It appears with `--extended`, and each qualifying record counts once even when several client lists include PQC. A dash means no client offers yet. Rows without client offers, such as X.509, leave it blank.
- **PQC IN USE** shows a bar, a percentage and the PQC count out of all observations for the measure. For example, 114 PQC key exchanges out of 139 observed TLS key exchanges gives 82.0%. A dash means there are no observations yet. The Application row combines TLS and SSH key exchanges, and the Transport row shows QUIC server key exchanges.
- **TOP ALGORITHM** shows the most frequently observed PQC algorithm on that row and its count. If several algorithms appear, the PQC IN USE count can exceed this count. A mark before the name says which kind it is: `✓` for PQC and `✗` for classical, or `+` and `-` in a terminal without Unicode. A row without PQC names its most frequent classical algorithm in yellow, such as `x25519` or `ecdsa_secp256r1_sha256`: the algorithm that PQC should replace. Press `d` and use `,` or `.` to list the others.

An offer alone cannot confirm that a server received or selected an algorithm.

| Key | TCP/IP layer | OSI layers | Measures |
| --- | --- | --- | --- |
| `4` | Application | 7–5 | TLS, X.509, SSH and DNSSEC |
| `3` | Transport | 4 | QUIC key exchange |
| `2` | Internet | 3 | Packets per second |
| `1` | Link | 2–1 | Link type and throughput |

**RECENT PQC EVENTS** lists the newest events first by record time, with time, server, catalog type and algorithm. The server column holds the server name or address and port, when the record names one and the panel has room; `r` masks it. Time uses the original record timestamp in the local time zone, in 24-hour `HH:MM:SS` format, including during replay. Missing timestamps appear as `--:--:--`. Types use the detailed catalog categories, including KEM, Hybrid KEM and Signature. A hybrid such as `X25519MLKEM768` appears as `X25519+ML-KEM-768`. A question mark indicates an unknown component, and a trailing `~` marks a shortened name. The same algorithm appears once per record.

**Unique PQC Seen** counts distinct identifiers observed in Application and Transport against the 307 post-quantum and hybrid identifiers in the built-in catalog. An identifier used in both layers counts once. Repeated uses and client offers do not increase the total. When the panel has room, for example after `c` hides the chart, it lists all six catalog types. Otherwise it combines them into KEMs and signatures. Narrower terminals stack the two panels.

#### Upgrade targets

Press `t` to replace the bottom panels with **UPGRADE TARGETS**, the servers of the TLS, QUIC and SSH key exchanges. Each row shows a server name, or an address when the handshake names none, with its port. It also shows the PQC key exchange the client offered, the key exchange the server chose, who should upgrade and how many handshakes match.

```text
┣━ UPGRADE TARGETS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ t closes ━┫
┃ SERVER              PROTO CLIENT OFFERED   SERVER CHOSE       UPGRADE COUNT ┃
┃ api.example.com:443 TLS   X25519MLKEM768   x25519             server      3 ┃
┃ legacy.example~:443 TLS   no PQC           secp256r1          client      1 ┃
┃ [2001:db8::5]:22    SSH   -                curve25519-sha256  ?           1 ┃
```

- **server**: the client offered PQC, but the server chose a classical key exchange. Upgrade the server's TLS library or OpenSSH, or enable its hybrid groups.
- **client**: the client offered no PQC key exchange. Upgrade the browser, library or SSH client.
- **?**: the record has no client list, so either side may need the upgrade. Use `--extended` to keep client offers.
- **none**: the key exchange already uses PQC.

Servers to upgrade come first, then the most frequent. Press `r` to mask server names and addresses, for example before a screenshot or `s` snapshot. TLS 1.3 encrypts certificates, so the table covers key exchanges only. With Encrypted Client Hello, the table shows the server address instead of its name.

#### NEON theme

Press `v` to switch to the NEON theme, or start in it with `PQSEE_THEME=neon`. It keeps the layout and colors and changes the drawing: rounded frames, segmented bars and a step trace in the chart. With `sudo`, pass the variable through: `sudo env PQSEE_THEME=neon ./pqsee analyze -i auto --live --tui --extended`. Terminals without Unicode keep the ASCII frame.

#### MATRIX theme

Press `v` again, or start with `PQSEE_THEME=matrix`, for green text on a black background. Titles are white, PQC algorithms bright green and classical algorithms red. The frames are square, the bars shaded, and half-width katakana fall behind the chart trace. The layout and the numbers are the same as in the other themes.

The last line shows the most useful keys and the total number of unique PQC identifiers seen. Press `?` to replace the panels with the full key list.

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
| `t` | Show the upgrade targets in place of the recent events |
| `r` | Mask or show server names and addresses |
| `v` | Cycle through the classic, NEON and MATRIX themes |
| `s` | Write the displayed frame to `pqsee-live-snapshot.txt` |
| Tab | Reset the view |
| `?` | Show or hide the full key list |
| `q` or Ctrl-C | Finish and save results |

Both `analyze` and `capture` accept `--live --tui`. With `--system-info`, system information appears in the final report. Redirecting input or diagnostic output switches to the printed view.

In the [30-second demo](demo/live-en0.gif) above, PQSee runs in the NEON theme and captures TLS, SSH, DNSSEC and QUIC handshakes replayed over local sockets on `lo0`. Press `d` to expand TLS key exchange, then `3` to see the QUIC algorithms. Seven of the 15 QUIC server key shares were hybrid, so **TRANSPORT (QUIC)** ends at 46.7%. Press Tab to return to the overview, `h` to show header bytes and `t` to list the upgrade targets.

The **TLS 1.2 signature** row ends with 36/67 offered and 0/27 in use. Of 67 client signature offers, 36 included PQC. All 27 visible TLS 1.2 server signatures were classical.

### Read the printed live view

For printed updates, remove `--tui` from the [live capture command](#2-live-capture) and keep `--live`.

The **PQC records** counter counts each log record that uses PQC once, even if several fields match, plus each QUIC server key share with a PQC group. The record total counts the same two layers. **Unique PQC identifiers used** counts distinct post-quantum and hybrid catalog entries. TLS and QUIC server key shares appear immediately, so an identifier can appear before the connection produces a log record. Client offers alone do not count.

The count excludes 29 classical identifiers from the catalog of 336. A hundred connections using the same `X25519MLKEM768` group contribute just one of the 307 possible PQC identifiers.

The start time uses local time with a seasonal zone abbreviation such as CST or CDT. With `--system-info`, the bottom of the live view and final report shows the OS, kernel version, CPU, interface, and TCP and UDP counts. Omit the flag to hide these details.

For the full view with the footer, use a terminal at least 110 columns wide and 42 rows tall. Each row summarizes the capture across many records. The left column counts offers that include PQC. The middle shows observed usage by layer. The **Server Accepted Algo** column shows server selections for handshakes, observed algorithms for certificates and DNSSEC, and traffic details for packet rows.

`WIRE` shows algorithm headers. For a TLS key share, it shows only the group and key length.

### Share a community PQC adoption report (optional)

You can contribute a short measurement to help show how PQC use is growing. This command captures 60 seconds of traffic, saves two CSV files on your computer, and then asks whether you want to share them. Nothing is submitted automatically.

**What the files contain**
-**The report**: algorithm names and counts, your approximate city, region and country, your network number (ASN), operating system version, link speed and capture length.
-**The metadata file**: your processor and kernel, the capture date, packet and record counts, and an optional note.

Neither file contains IP addresses or raw packets.
`--community-pqc-adoption` saves a 31-column CSV with PQC and classical algorithm counts, and a metadata CSV about the machine and the traffic. You can share them with a GitHub account, through a Box upload link or by email. No fork or Git installation is required.

Start in an empty, writable folder. The command downloads and verifies [PQSee 0.3.9](https://github.com/ncsa/pqsee/releases/tag/v0.3.9), then captures 60 seconds on the default interface. This command uses the printed live view. Leave out `--tui` so you can answer the sharing prompt after capture.

If the capture contains TLS, SSH or X.509 records, PQSee asks [IPinfo](https://ipinfo.io/) for your approximate city, state or region, country and autonomous system number (ASN). IPinfo sees your public IP. PQSee saves the location, ASN, OS family and version, link speed, duration and aggregate counts locally. The [metadata file](../../community-pqc-adoption/README.md#the-metadata-file) adds the kernel, CPU, capture day, packet and record counts, extended shares and an optional note. Neither file holds IP addresses or raw packets. **Nothing is submitted automatically.**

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
