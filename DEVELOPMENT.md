# Testing PQSee locally

Run these commands from the root of the repository. Build first:

```sh
cargo build --release --manifest-path src/pqsee-rs/Cargo.toml
```

Each command below writes its results to a new folder in `/tmp`. Remove the folder before a second run, or choose another name, because `pqsee` refuses an existing output folder.

## Sovereign PQC row and the `d` key

A replay needs no `sudo`. `--speed 0.05` slows the replay so you have time to press keys.

```sh
src/pqsee-rs/target/release/pqsee analyze data/pqc-pcaps/profiles/02-tls-sovereign.pcap --live --tui --extended --speed 0.05 /tmp/sov-test
```

- The `Sovereign PQC` row, below a rule, turns bold orange and reads `2 of 60`.
- The top line shows a bold orange `SOVEREIGN PQC 2`, or `SOV 2` in a narrow terminal.
- The first `d` lists the algorithms of the selected row.
- The second `d` lists the sovereign PQC algorithms: `curveSM2MLKEM768` and `Aigis-sig1`, both from China.
- The third `d` closes the list. `q` quits, and the summary table follows the report.

## Automatic theme

```sh
src/pqsee-rs/target/release/pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap --live --tui --extended /tmp/theme-test
TERM=linux src/pqsee-rs/target/release/pqsee analyze data/pqc-pcaps/real/real-handshakes.pcap --live --tui --extended /tmp/theme-test2
```

The first command opens in NEON, with rounded corners. The second opens in the classic theme. To force a theme, put `PQSEE_THEME=classic`, `neon` or `matrix` before the command. `v` cycles through the themes.

## Summary after Ctrl+C or the end of the duration

```sh
sudo src/pqsee-rs/target/release/pqsee analyze -i auto --live --tui --extended --duration 300 /tmp/live-test
```

Open a website, then press Ctrl+C. The report and the summary table follow. Without Ctrl+C, the same summary appears after 300 seconds. Leave out `--tui` to test the printed view.

## Installer default of 300 seconds

```sh
REPO=$PWD
mkdir -p /tmp/inst && cd /tmp/inst && bash "$REPO/install.sh" live
```

The capture stops after 300 seconds. The script still downloads the released binary named in `install.sh`, so this tests the installer default, not the dashboard of your build.

## Tests and checks

```sh
(cd src/pqsee-rs && env -u RUSTFLAGS cargo test && env -u RUSTFLAGS cargo clippy --all-targets)
python3 scripts/bump-version.py --check && python3 -m unittest scripts/test_bump_version.py
```

`env -u RUSTFLAGS` drops a `RUSTFLAGS` such as `-Awarnings` from the shell, so the compiler and clippy report every warning.
