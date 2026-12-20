#!/usr/bin/env bash
set -euo pipefail

EXTENSION_VERSION="v0.2"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
SNIPPET_FILE="$REPO_ROOT/integrations/wazuh/agent/pqsee-localfile.xml"
SEMANTIC_DIR="$REPO_ROOT/integrations/wazuh/semantic"
LOCAL_PQSEE_BINARY="$REPO_ROOT/src/pqsee-rs/target/release/pqsee"
PQSEE_BINARY=""
WAZUH_CONF="/var/ossec/etc/ossec.conf"

profile=""

usage() {
    cat <<'EOF'
Usage: installer/install.sh [--profile event-export|wazuh-collector|wazuh-semantic]

Profiles:
  event-export       Create PQSee runtime directories and print the event export command.
  wazuh-collector    Event export plus an existing Wazuh agent localfile block.
  wazuh-semantic     Collector profile plus paths and instructions for Wazuh 5 content.
EOF
}

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

while (($# > 0)); do
    case "$1" in
        --profile)
            (($# >= 2)) || fail "--profile requires a value"
            profile="$2"
            shift 2
            ;;
        --profile=*)
            profile="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown option: $1"
            ;;
    esac
done

case "$profile" in
    ""|event-export|wazuh-collector|wazuh-semantic) ;;
    *) fail "unknown profile: $profile" ;;
esac

printf 'PQSee SIEM Extension %s\n\n' "$EXTENSION_VERSION"

if [[ -z "$profile" ]]; then
    [[ -t 0 ]] || fail "no interactive terminal; select a profile with --profile"
    printf 'Select deployment profile:\n\n'
    printf '1. Event Export\n2. Wazuh Collector Integration\n3. Wazuh Semantic Integration\n\n'
    read -r -p 'Profile [1-3]: ' choice
    case "$choice" in
        1) profile="event-export" ;;
        2) profile="wazuh-collector" ;;
        3) profile="wazuh-semantic" ;;
        *) fail "choose 1, 2, or 3" ;;
    esac
else
    printf 'Selected profile: %s\n\n' "$profile"
fi

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    SUDO=()
elif command -v sudo >/dev/null 2>&1; then
    SUDO=(sudo)
else
    fail "root privileges or sudo are required to create /var/log/pqsee and /var/lib/pqsee"
fi

as_root() {
    "${SUDO[@]}" "$@"
}

mkdir_runtime_dirs() {
    as_root mkdir -p /var/log/pqsee /var/lib/pqsee
    printf 'Runtime directories ready: /var/log/pqsee and /var/lib/pqsee\n'
}

resolve_absolute_path() {
    local candidate="$1"
    local candidate_dir

    if [[ "$candidate" == /* ]]; then
        printf '%s\n' "$candidate"
        return
    fi

    candidate_dir="$(CDPATH= cd -- "$(dirname -- "$candidate")" && pwd)"
    printf '%s/%s\n' "$candidate_dir" "$(basename -- "$candidate")"
}

check_pqsee_binary() {
    local path_on_path=""

    if [[ -f "$LOCAL_PQSEE_BINARY" && -x "$LOCAL_PQSEE_BINARY" ]]; then
        PQSEE_BINARY="$LOCAL_PQSEE_BINARY"
    elif path_on_path="$(command -v pqsee 2>/dev/null)" &&
        [[ -f "$path_on_path" && -x "$path_on_path" ]]; then
        PQSEE_BINARY="$(resolve_absolute_path "$path_on_path")"
    fi

    if [[ -z "$PQSEE_BINARY" ]]; then
        printf 'PQSee binary: not found on PATH or at %s; install/build PQSee before starting capture.\n' \
            "$LOCAL_PQSEE_BINARY"
        return
    fi

    if "$PQSEE_BINARY" capture --help 2>&1 | grep -q -- '--event-output'; then
        printf 'PQSee binary: %s supports --event-output.\n' "$PQSEE_BINARY"
    else
        printf 'Warning: %s does not advertise --event-output; use a PQSee build with SIEM event output.\n' "$PQSEE_BINARY"
    fi
}

print_capture_command() {
    local capture_binary="pqsee"
    if [[ -n "$PQSEE_BINARY" ]]; then
        capture_binary="$PQSEE_BINARY"
    fi

    printf '\nCanonical event-export command:\n\n'
    printf '  %s capture \\\n' "$capture_binary"
    printf '    -i eth1 \\\n'
    printf '    --extended \\\n'
    printf '    -o "/var/lib/pqsee/archive-$(date -u +%%Y%%m%%dT%%H%%M%%SZ)" \\\n'
    printf '    --event-output /var/log/pqsee/events.jsonl\n'
    printf '\nThe archive directory must be new or empty for each capture run.\n'
}

validate_wazuh_xml() {
    if command -v xmllint >/dev/null 2>&1; then
        as_root xmllint --noout "$WAZUH_CONF"
        return
    fi
    if command -v python3 >/dev/null 2>&1; then
        as_root python3 - "$WAZUH_CONF" <<'PY'
import sys
import xml.etree.ElementTree as ET

ET.parse(sys.argv[1])
PY
        return
    fi
    printf 'Warning: neither xmllint nor python3 is available; XML validation was skipped.\n'
}

configure_wazuh_agent() {
    local changed=0
    if [[ ! -f "$WAZUH_CONF" ]]; then
        printf 'Existing Wazuh agent configuration not found at %s.\n' "$WAZUH_CONF"
        printf 'Wazuh Collector was not installed; Event Export remains usable.\n'
        printf 'Install/configure an existing Wazuh 5 agent separately, then add:\n%s\n' "$SNIPPET_FILE"
        return 0
    fi
    [[ -f "$SNIPPET_FILE" ]] || fail "missing reusable agent snippet: $SNIPPET_FILE"

    if as_root grep -Fq '<location>/var/log/pqsee/events.jsonl</location>' "$WAZUH_CONF"; then
        printf 'Wazuh agent already contains the PQSee localfile location; no duplicate added.\n'
    else
        changed=1
        backup="$WAZUH_CONF.pqsee-siem-$EXTENSION_VERSION.$(date -u +%Y%m%dT%H%M%SZ).bak"
        as_root cp -p -- "$WAZUH_CONF" "$backup"
        temp_config="$(mktemp)"
        trap 'rm -f "$temp_config"' RETURN

        if ! as_root cat "$WAZUH_CONF" | awk -v snippet="$SNIPPET_FILE" '
            BEGIN {
                block = ""
                while ((getline line < snippet) > 0) block = block line "\n"
                close(snippet)
            }
            /^[[:space:]]*<\/ossec_config>[[:space:]]*$/ && !inserted {
                printf "%s", block
                inserted = 1
            }
            { print }
            END { if (!inserted) exit 2 }
        ' > "$temp_config"; then
            rm -f "$temp_config"
            fail "could not find a closing </ossec_config> in $WAZUH_CONF; backup is $backup"
        fi

        as_root cp -- "$temp_config" "$WAZUH_CONF"
        rm -f "$temp_config"
        trap - RETURN
        printf 'Backed up Wazuh agent configuration to %s\n' "$backup"

        if ! validate_wazuh_xml; then
            as_root cp -p -- "$backup" "$WAZUH_CONF"
            fail "Wazuh agent XML validation failed; restored $WAZUH_CONF from $backup"
        fi
        printf 'Added the PQSee localfile block to %s\n' "$WAZUH_CONF"
    fi

    if command -v systemctl >/dev/null 2>&1; then
        if (( changed )) && as_root systemctl is-active --quiet wazuh-agent; then
            as_root systemctl restart wazuh-agent
            printf 'Restarted wazuh-agent after successful configuration.\n'
        elif (( !changed )); then
            printf 'Wazuh agent configuration was already current; no restart needed.\n'
        else
            printf 'wazuh-agent is not active; configuration changed but the service was not started.\n'
        fi
        if as_root systemctl is-active --quiet wazuh-agent; then
            printf 'wazuh-agent status: active\n'
        else
            printf 'wazuh-agent status: inactive or unavailable\n'
        fi
    else
        printf 'systemctl not found; restart wazuh-agent manually after reviewing the configuration.\n'
    fi
}

show_semantic_next_steps() {
    cat <<EOF

Wazuh Semantic assets are staged in:
  $SEMANTIC_DIR/decoder/core-pqsee-root.yaml
  $SEMANTIC_DIR/decoder/pqsee.yaml
  $SEMANTIC_DIR/rules/pqsee-non-pqc-ssh.yaml

Manual Wazuh 5 steps are required. In Ruleset Management:
  First determine whether the Draft/Test/Custom space already has a custom
  root decoder. Wazuh 5 has exactly one shared root decoder per space.

  Case A - no custom root exists:
    1. Create/import integration pqsee-core in category Unclassified with
       core-pqsee-root.yaml as its root decoder only.
    2. Configure it to accept /var/log/pqsee/events.jsonl.
    3. Set decoder/core-wazuh-message/0 as the Draft root decoder.
    4. Create/import integration pqsee in category Network Activity with the
       PQSee child decoder and example rule.

  Case B - a custom root already exists:
    1. Do not import another root and do not overwrite the existing root.
    2. Preserve every existing root condition and add both PQSee OR branches:
         regex_match(\$wazuh.protocol.location, '^/var/log/pqsee/events[.]jsonl$')
         regex_match(\$event.original, '.*\"schema\"[[:space:]]*:[[:space:]]*\"pqsee[.]event\".*')
    3. Create/import only integration pqsee in category Network Activity with
       the PQSee child decoder and example rule. Its parent remains
       decoder/core-wazuh-message/0.

  In either case:
  1. Promote Draft to Test and validate with Wazuh Log Test. Log Test normally
     reports wazuh.protocol.location = "-"; the reference root also accepts a
     PQSee schema marker in event.original.
  2. Promote Test to Custom.
  3. Create detector "PQSee PQC Policy" with:
       data source: wazuh-events-v5-network-activity
       space: Custom
       integration: pqsee
       rule: PQSee SSH negotiated without PQC
       schedule: 1 minute

No Wazuh manager, indexer, or dashboard was modified by this installer.
Server-admin access is required for these semantic steps.
EOF
}

mkdir_runtime_dirs
check_pqsee_binary
print_capture_command

case "$profile" in
    event-export)
        printf '\nEvent Export profile is ready. Wazuh was not changed.\n'
        ;;
    wazuh-collector)
        configure_wazuh_agent
        ;;
    wazuh-semantic)
        configure_wazuh_agent
        show_semantic_next_steps
        ;;
esac
