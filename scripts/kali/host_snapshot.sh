#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Local host posture snapshot'
  cat <<'USAGE'
Usage: host_snapshot.sh --output NEW_FILE [--help]

Write a small read-only snapshot of OS release, kernel, package count, selected
local service states, and installed lab tools. The file is created with mode
0600 and is never uploaded. Hostnames, IP addresses, usernames, command lines,
credentials, and full package inventories are not collected.

Options:
  --output NEW_FILE   New report path; the parent directory must exist.
  --help              Show this help.

The script does not require root, install packages, change services, or use a
network connection. The output may still reveal environment details; review it
before sharing.
USAGE
}

output_path=''
while (($#)); do
  case "$1" in
    --output)
      (($# >= 2)) || kali_usage_error '--output needs a path.'
      output_path="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$output_path" ]] || kali_usage_error 'Set --output to a new file.'
parent_dir="$(dirname -- "$output_path")"
file_name="$(basename -- "$output_path")"
[[ -d "$parent_dir" && -w "$parent_dir" ]] || kali_die "Output parent must already exist and be writable: $parent_dir"
[[ "$file_name" != '.' && "$file_name" != '..' && -n "$file_name" ]] || kali_usage_error 'Use a named output file.'
[[ ! -e "$output_path" && ! -L "$output_path" ]] || kali_die "Refusing to overwrite: $output_path"
kali_require_commands date uname dpkg-query wc

output_absolute="$(cd -- "$parent_dir" && pwd -P)/$file_name"
kali_new_private_file "$output_absolute"

{
  printf '# Local host posture snapshot\n'
  printf 'generated_utc: %s\n' "$(kali_timestamp_utc)"
  printf 'collector: scripts/kali/host_snapshot.sh\n'
  printf 'collection_mode: read_only\n'
  printf 'network_used: false\n'
  printf 'root_required: false\n\n'

  printf '## Operating system\n'
  if [[ -r /etc/os-release ]]; then
    # shellcheck source=/etc/os-release
    source /etc/os-release
    printf 'distribution: %s\n' "${PRETTY_NAME:-${NAME:-unknown}}"
    printf 'distribution_id: %s\n' "${ID:-unknown}"
  else
    printf 'distribution: unavailable\n'
  fi
  printf 'kernel: %s\n' "$(uname -srm)"
  printf 'architecture: %s\n' "$(uname -m)"
  printf 'uptime_seconds: %s\n' "$(awk '{print int($1)}' /proc/uptime 2>/dev/null || printf unknown)"

  printf '\n## Installed package count\n'
  package_count="$(dpkg-query -W -f='${binary:Package}\n' 2>/dev/null | wc -l | tr -d ' ')"
  printf 'dpkg_packages: %s\n' "${package_count:-unknown}"

  printf '\n## Selected services\n'
  if command -v systemctl >/dev/null 2>&1; then
    for service in wazuh-manager wazuh-agent splunk splunkd ssh; do
      if systemctl is-active --quiet "$service" 2>/dev/null; then
        printf '%s: active\n' "$service"
      elif systemctl list-unit-files --no-legend "$service.service" 2>/dev/null | grep -q "$service"; then
        printf '%s: installed_not_active\n' "$service"
      else
        printf '%s: not_detected\n' "$service"
      fi
    done
  else
    printf 'systemd: unavailable\n'
  fi

  printf '\n## Selected tools\n'
  for tool in jq shellcheck splunk wazuh-logtest xmllint; do
    if command -v "$tool" >/dev/null 2>&1; then
      printf '%s: available\n' "$tool"
    else
      printf '%s: not_found\n' "$tool"
    fi
  done

  printf '\n## Collection boundary\n'
  printf 'No usernames, hostnames, IP addresses, credentials, full package lists, or process command lines were collected.\n'
  printf 'This snapshot is a local observation, not a compliance result or proof of system security.\n'
} >"$output_absolute"
chmod 600 -- "$output_absolute"
printf 'Snapshot saved to %s\n' "$output_absolute"
printf 'Permissions: %s\n' "$(stat -c '%a' -- "$output_absolute")"
printf 'Review the report before sharing it.\n'
