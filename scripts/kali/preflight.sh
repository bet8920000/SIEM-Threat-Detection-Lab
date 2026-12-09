#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Kali defensive-lab preflight'
  cat <<'USAGE'
Usage: preflight.sh [--json] [--help]

Report the local OS, Bash version, and availability of the commands used by
this repository's offline Shell practices. The check is read-only. It does not
install packages, contact services, collect account data, or require root.

Options:
  --json   Print a machine-readable JSON report.
  --help   Show this help.
USAGE
}

json_output=false
while (($#)); do
  case "$1" in
    --json) json_output=true ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done

bash_major="${BASH_VERSINFO[0]}"
bash_minor="${BASH_VERSINFO[1]}"
os_id='unknown'
os_name='unknown'
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/etc/os-release
  source /etc/os-release
  os_id="${ID:-unknown}"
  os_name="${PRETTY_NAME:-${NAME:-unknown}}"
fi

required_commands=(awk bash chmod cmp cut date find grep head id jq mkdir mktemp realpath sha256sum sed sort stat tar tr wc)
optional_commands=(dpkg-query journalctl shellcheck splunk systemctl wazuh-logtest xmllint)
missing=()
available=()
for tool in "${required_commands[@]}"; do
  if command -v "$tool" >/dev/null 2>&1; then
    available+=("$tool")
  else
    missing+=("$tool")
  fi
done

optional_available=()
optional_missing=()
for tool in "${optional_commands[@]}"; do
  if command -v "$tool" >/dev/null 2>&1; then
    optional_available+=("$tool")
  else
    optional_missing+=("$tool")
  fi
done

status='pass'
if ((${#missing[@]})); then
  status='needs_dependencies'
fi
if ((bash_major < 4)); then
  status='unsupported_bash'
fi

array_to_json() {
  local array_name="$1"
  local -n values="$array_name"
  local output='[]'
  if ((${#values[@]})); then
    output="$(printf '%s\n' "${values[@]}" | jq -R . | jq -s .)"
  fi
  printf '%s' "$output"
}

if [[ "$json_output" == true ]]; then
  command -v jq >/dev/null 2>&1 || kali_die 'jq is needed for JSON output; rerun without --json.'
  jq -n \
    --arg status "$status" \
    --arg os_id "$os_id" \
    --arg os_name "$os_name" \
    --arg bash_version "${bash_major}.${bash_minor}" \
    --argjson required_available "$(array_to_json available)" \
    --argjson required_missing "$(array_to_json missing)" \
    --argjson optional_available "$(array_to_json optional_available)" \
    --argjson optional_missing "$(array_to_json optional_missing)" \
    '{status:$status, os:{id:$os_id,name:$os_name}, bash:$bash_version,
      required_available:$required_available, required_missing:$required_missing,
      optional_available:$optional_available, optional_missing:$optional_missing,
      network_used:false, changes_made:false}'
else
  printf 'Operating system : %s (%s)\n' "$os_name" "$os_id"
  printf 'Bash             : %s.%s\n' "$bash_major" "$bash_minor"
  printf 'Preflight status : %s\n' "$status"
  printf 'Required found   : %s\n' "${available[*]:-(none)}"
  printf 'Required missing : %s\n' "${missing[*]:-(none)}"
  printf 'Optional found   : %s\n' "${optional_available[*]:-(none)}"
  printf 'Optional missing : %s\n' "${optional_missing[*]:-(none)}"
  printf 'Network used     : no\nChanges made     : no\n'
fi

[[ "$status" != 'unsupported_bash' ]] || exit 2
((${#missing[@]} == 0)) || exit 1
