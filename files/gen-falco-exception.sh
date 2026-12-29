#!/usr/bin/env bash

set -euo pipefail

DEFAULT_LOG="/var/log/falco/events.json"
LOG_FILE="$DEFAULT_LOG"
ANSIBLE_MODE=false

show_help() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] [PATH_TO_EVENTS_JSON]

Generates unique (deduplicated) Falco rule exceptions for:
  - 'Read sensitive file untrusted'
  - 'Log files were tampered'
from Falco's JSON event log (/var/log/falco/events.json).

Requires either 'jq' or 'python3' (uses jq if available, falls back to python3).

Options:
  -a, --ansible   Outputs the block formatted as an Ansible host_vars/group_vars
                  variable ('falco_custom_rules: |') with proper indentation.
  -h, --help      Shows this help message and exits.

Arguments:
  PATH_TO_EVENTS_JSON   Optional path to the Falco JSON log file
                        (default: $DEFAULT_LOG)

Examples:
  $(basename "$0")
  $(basename "$0") /tmp/events.json
  $(basename "$0") -a >> host_vars/my-server.yml
EOF
}

# Parse command-line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        -a|--ansible)
            ANSIBLE_MODE=true
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            echo "Use '$0 --help' for more information." >&2
            exit 1
            ;;
        *)
            LOG_FILE="$1"
            shift
            ;;
    esac
done

if [[ ! -f "$LOG_FILE" ]]; then
    echo "Error: Log file '$LOG_FILE' not found." >&2
    exit 1
fi

CONTAINER_VALUES=""
HOST_VALUES=""
TAMPER_CONDITIONS=""

if command -v jq &> /dev/null; then
    # --- Primary Parser: jq ---
    CONTAINER_VALUES=$(jq -r '
      select(.rule == "Read sensitive file untrusted")
      | .output_fields
      | select(.["proc.aname[2]"] != null and .["proc.aname[2]"] != "<NA>")

      | "        - [\(.["proc.name"] | tostring | @json), \(.["proc.exepath"] | tostring | @json), \(.["fd.name"] | tostring | @json), \(.["proc.aname[2]"] | tostring | @json), \(.["user.uid"] | tostring | @json)]"
    ' "$LOG_FILE" | sort -u)

    HOST_VALUES=$(jq -r '
      select(.rule == "Read sensitive file untrusted")
      | .output_fields
      | select(.["proc.aname[2]"] == null or .["proc.aname[2]"] == "<NA>")

      | "        - [\(.["proc.name"] | tostring | @json), \(.["proc.exepath"] | tostring | @json), \(.["fd.name"] | tostring | @json), \(.["user.uid"] | tostring | @json)]"
    ' "$LOG_FILE" | sort -u)

    TAMPER_CONDITIONS=$(jq -r '
      select(.rule == "Log files were tampered")
      | .output_fields
      | select(.["proc.name"] != null and .["fd.name"] != null)
      | (
          if (.["proc.pname"] != null and .["proc.pname"] != "<NA>") then
            "and not (proc.name = \(.["proc.name"] | tostring | @json) and proc.pname = \(.["proc.pname"] | tostring | @json) and fd.name = \(.["fd.name"] | tostring | @json))"
          else
            "and not (proc.name = \(.["proc.name"] | tostring | @json) and fd.name = \(.["fd.name"] | tostring | @json))"
          end
        )
    ' "$LOG_FILE" | sort -u)

elif command -v python3 &> /dev/null; then
    # --- Fallback Parser: Python 3 (Standard Library only) ---
    CONTAINER_VALUES=$(python3 -c '
import json, sys

seen = set()
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if data.get("rule") != "Read sensitive file untrusted":
            continue
        fields = data.get("output_fields", {})
        gparent = fields.get("proc.aname[2]")
        if gparent is not None and gparent != "<NA>":
            row = [
                json.dumps(str(fields.get("proc.name", ""))),
                json.dumps(str(fields.get("proc.exepath", ""))),
                json.dumps(str(fields.get("fd.name", ""))),
                json.dumps(str(gparent)),
                json.dumps(str(fields.get("user.uid", "")))
            ]
            seen.add("        - [" + ", ".join(row) + "]")

for item in sorted(seen):
    print(item)
' "$LOG_FILE")

    HOST_VALUES=$(python3 -c '
import json, sys

seen = set()
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if data.get("rule") != "Read sensitive file untrusted":
            continue
        fields = data.get("output_fields", {})
        gparent = fields.get("proc.aname[2]")
        if gparent is None or gparent == "<NA>":
            row = [
                json.dumps(str(fields.get("proc.name", ""))),
                json.dumps(str(fields.get("proc.exepath", ""))),
                json.dumps(str(fields.get("fd.name", ""))),
                json.dumps(str(fields.get("user.uid", "")))
            ]
            seen.add("        - [" + ", ".join(row) + "]")

for item in sorted(seen):
    print(item)
' "$LOG_FILE")

    TAMPER_CONDITIONS=$(python3 -c '
import json, sys

seen = set()
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if data.get("rule") != "Log files were tampered":
            continue
        fields = data.get("output_fields", {})
        proc_name = fields.get("proc.name")
        fd_name = fields.get("fd.name")
        if proc_name is None or fd_name is None:
            continue
        pname = fields.get("proc.pname")
        if pname is not None and pname != "<NA>":
            cond = (
                f"and not (proc.name = {json.dumps(str(proc_name))} "
                f"and proc.pname = {json.dumps(str(pname))} "
                f"and fd.name = {json.dumps(str(fd_name))})"
            )
        else:
            cond = (
                f"and not (proc.name = {json.dumps(str(proc_name))} "
                f"and fd.name = {json.dumps(str(fd_name))})"
            )
        seen.add(cond)

for item in sorted(seen):
    print(item)
' "$LOG_FILE")

else
    echo "Error: Neither 'jq' nor 'python3' is installed." >&2
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        source /etc/os-release
        case "${ID:-}" in
            debian|ubuntu|linuxmint|pop)
                echo "Install jq via: sudo apt update && sudo apt install -y jq" >&2
                ;;
            rhel|centos|fedora|rocky|almalinux|ol)
                echo "Install jq via: sudo dnf install -y jq" >&2
                ;;
            sles|opensuse*|sled)
                echo "Install jq via: sudo zypper install -y jq" >&2
                ;;
            *)
                echo "Please install 'jq' or 'python3' using your package manager." >&2
                ;;
        esac
    fi
    exit 1
fi

if [[ -z "$CONTAINER_VALUES" && -z "$HOST_VALUES" && -z "$TAMPER_CONDITIONS" ]]; then
    echo "No matches found for 'Read sensitive file untrusted' or 'Log files were tampered' in '$LOG_FILE'." >&2
    exit 0
fi

# Build the combined YAML output
YAML_OUTPUT=$(
    if [[ -n "$CONTAINER_VALUES" || -n "$HOST_VALUES" ]]; then
        echo "- rule: Read sensitive file untrusted"
        echo "  exceptions:"

        if [[ -n "$CONTAINER_VALUES" ]]; then
            cat <<EOF
    - name: allow_custom_container_sensitive_reads
      fields: [proc.name, proc.exepath, fd.name, "proc.aname[2]", user.uid]
      comps: [=, =, =, =, =]
      values:
$CONTAINER_VALUES
EOF
        fi

        if [[ -n "$HOST_VALUES" ]]; then
            cat <<EOF
    - name: allow_custom_host_sensitive_reads
      fields: [proc.name, proc.exepath, fd.name, user.uid]
      comps: [=, =, =, =]
      values:
$HOST_VALUES
EOF
        fi

        cat <<EOF
  override:
    exceptions: append
EOF
    fi

    if [[ -n "$TAMPER_CONDITIONS" ]]; then
        [[ -n "$CONTAINER_VALUES" || -n "$HOST_VALUES" ]] && echo ""
        echo "- rule: Log files were tampered"
        echo "  condition: >"
        echo "$TAMPER_CONDITIONS" | sed 's/^/    /'
        cat <<EOF
  override:
    condition: append
EOF
    fi
)

# Output either raw YAML or indented Ansible variable format
if [[ "$ANSIBLE_MODE" == true ]]; then
    echo "falco_custom_rules: |"
    echo "$YAML_OUTPUT" | sed 's/^/  /'
else
    echo "$YAML_OUTPUT"
fi
