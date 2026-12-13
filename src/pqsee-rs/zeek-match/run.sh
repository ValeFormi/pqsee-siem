#!/bin/sh
# 1:1 matching test: PQSee capture mode vs Zeek 9, per capture file.
#
# Usage:
#   run.sh smoke            # representative subset (fast)
#   run.sh full             # every capture under data/pqc-pcaps (slow)
#   run.sh <pcap> [<pcap>...]
#   run.sh --profile extended <tier|pcap...>
#
# Environment:
#   PQSEE_BIN   pqsee binary (default: ../../target/release/pqsee, built
#               with cargo when missing)
#   ZEEK_BIN    zeek binary (default: zeek from PATH)
#   WORKDIR     scratch root (default: mktemp -d, removed on success
#               only when KEEP_WORKDIR is unset; reports always kept
#               under zeek-match/results/<tier>-<timestamp>/)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CORPUS="$ROOT/data/pqc-pcaps"
PROFILE=default
TIER=smoke
FILES=""

while [ $# -gt 0 ]; do
    case "$1" in
        --profile) PROFILE=$2; shift 2 ;;
        smoke|full) TIER=$1; shift ;;
        /*) FILES="$FILES $1"; shift ;;
        *) FILES="$FILES $PWD/$1"; shift ;;
    esac
done

ZEEK_BIN=${ZEEK_BIN:-zeek}
command -v "$ZEEK_BIN" >/dev/null || { echo "zeek not found (ZEEK_BIN=$ZEEK_BIN)" >&2; exit 2; }
ZEEK_VERSION=$("$ZEEK_BIN" --version 2>&1 | head -1)
case "$ZEEK_VERSION" in
    *"version 9."*) ;;
    *) echo "warning: reference must be Zeek 9.x, got: $ZEEK_VERSION" >&2 ;;
esac

PQSEE_BIN=${PQSEE_BIN:-"$ROOT/src/pqsee-rs/target/release/pqsee"}
if [ ! -x "$PQSEE_BIN" ]; then
    echo "building pqsee..." >&2
    cargo build --release --quiet --manifest-path "$ROOT/src/pqsee-rs/Cargo.toml"
fi

if [ -z "$FILES" ]; then
    if [ "$TIER" = smoke ]; then
        FILES=$(cat "$HERE/smoke.txt" | tr '\n' ' ')
    else
        FILES=$( (cd "$CORPUS" && find . -name '*.pcap' -o -name '*.pcapng' | sed 's|^\./||' | sort) )
    fi
    PREFIX="$CORPUS/"
else
    PREFIX=""
    TIER=custom
fi

STAMP=$(date +%Y%m%dT%H%M%S)
RESULTS="$HERE/results/${PROFILE}-${TIER}-${STAMP}"
mkdir -p "$RESULTS"
{
    echo "zeek: $ZEEK_VERSION"
    echo "openssl-cli: $(openssl version 2>/dev/null || echo none)"
    echo "pqsee: $("$PQSEE_BIN" --version 2>&1 | head -1)"
    echo "profile: $PROFILE tier: $TIER"
} > "$RESULTS/versions.txt"

EXTENDED=""
ZEEK_EXTRA=""
if [ "$PROFILE" = extended ]; then
    EXTENDED="--extended"
    # Zeek's ssl-log-ext policy script populates the same legacy fields
    # pqsee --extended fills; without it the extended profile would diff
    # on ~20 fields Zeek leaves unset by default.
    ZEEK_EXTRA_SCRIPT=${ZEEK_SSL_LOG_EXT:-}
    if [ -z "$ZEEK_EXTRA_SCRIPT" ]; then
        for cand in /opt/homebrew/Cellar/zeek/*/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek \
                    /usr/local/zeek/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek \
                    /opt/zeek/share/zeek/policy/protocols/ssl/ssl-log-ext.zeek; do
            [ -f "$cand" ] && ZEEK_EXTRA_SCRIPT=$cand && break
        done
    fi
    if [ -z "$ZEEK_EXTRA_SCRIPT" ] || [ ! -f "$ZEEK_EXTRA_SCRIPT" ]; then
        echo "extended profile needs Zeek's ssl-log-ext.zeek (set ZEEK_SSL_LOG_EXT)" >&2
        exit 2
    fi
    ZEEK_EXTRA="$ZEEK_EXTRA_SCRIPT"
fi

fail=0
passed=0
total=0
for rel in $FILES; do
    f="$PREFIX$rel"
    [ -f "$f" ] || { echo "MISSING $rel" >&2; fail=1; continue; }
    total=$((total + 1))
    work=$(mktemp -d)
    mkdir -p "$work/zeek" "$work/pqsee"
    # Parser exit codes are not the verdict (both may warn on odd
    # captures); the comparator judges the logs they produced.
    (cd "$work/zeek" && timeout 600 "$ZEEK_BIN" -C -r "$f" LogAscii::use_json=T $ZEEK_EXTRA >/dev/null 2>&1) \
        || echo "warning: zeek exited nonzero for $rel" >&2
    timeout 600 "$PQSEE_BIN" capture --zeek 9 $EXTENDED -o "$work/pqsee" "$f" >/dev/null 2>&1 \
        || echo "warning: pqsee exited nonzero for $rel" >&2
    name=$(echo "$rel" | tr '/' '_')
    if python3 "$HERE/compare.py" --zeek-dir "$work/zeek" --pqsee-dir "$work/pqsee" \
            --register "$HERE/known-differences.json" --profile "$PROFILE" \
            --report "$RESULTS/$name.json" > "$work/out.txt" 2>&1; then
        echo "PASS $rel"
        passed=$((passed + 1))
    else
        echo "FAIL $rel (see $RESULTS/$name.json)"
        cat "$work/out.txt"
        fail=1
    fi
    if [ -z "${KEEP_WORKDIR:-}" ]; then rm -rf "$work"; else echo "  workdir: $work"; fi
done

echo "---"
echo "$PROFILE/$TIER: $passed/$total captures passed; reports in $RESULTS"

# Tier-level register hygiene: every profile-applicable entry must have
# suppressed at least one diff somewhere in this tier, else it is stale.
STALE=$(python3 - "$RESULTS" "$HERE/known-differences.json" "$PROFILE" "$TIER" <<'PYEOF'
import glob, json, sys
results, register_path, profile, tier = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(register_path) as fh:
    entries = json.load(fh)["entries"]
applicable = {e["id"] for e in entries
              if ("profiles" not in e or profile in e["profiles"])
              and ("tiers" not in e or tier in e["tiers"])}
used = set()
for path in glob.glob(results + "/*.json"):
    with open(path) as fh:
        used.update(json.load(fh).get("used_register_entries", []))
print(" ".join(sorted(applicable - used)))
PYEOF
)
if [ -n "$STALE" ]; then
    echo "FAIL: stale register entries (used nowhere in tier): $STALE" >&2
    fail=1
fi
exit $fail
