#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Bounded local journal summary'
  cat <<'USAGE'
Usage: journal_summary.sh --unit UNIT --hours N --confirm-authorized [--help]

Read a bounded journal window for one allowlisted local service. The script
prints only counts by severity and never prints message text, usernames, IP
addresses, or raw records. It does not query a remote journal, restart a unit,
or change a service.

Allowed units: ssh.service, sshd.service, wazuh-agent.service,
wazuh-manager.service, splunk.service, splunkd.service.

Options:
  --unit UNIT           One allowlisted local systemd unit.
  --hours N             Look back 1-72 hours.
  --confirm-authorized  Confirm local access to this journal is approved.
  --help                Show this help.

Requires journalctl and jq. Access depends on the current user's local journal
permissions. No elevated privileges are requested.
USAGE
}

unit=''
hours=''
confirm_authorized=false
while (($#)); do
  case "$1" in
    --unit)
      (($# >= 2)) || kali_usage_error '--unit needs a value.'
      unit="$2"
      shift
      ;;
    --hours)
      (($# >= 2)) || kali_usage_error '--hours needs an integer.'
      hours="$2"
      shift
      ;;
    --confirm-authorized) confirm_authorized=true ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ "$confirm_authorized" == true ]] || kali_usage_error 'Pass --confirm-authorized after checking local access.'
[[ "$unit" =~ ^(ssh|sshd|wazuh-agent|wazuh-manager|splunk|splunkd)\.service$ ]] || kali_usage_error 'Select one service from the allowlist.'
[[ "$hours" =~ ^[0-9]+$ ]] || kali_usage_error '--hours must be an integer.'
((hours >= 1 && hours <= 72)) || kali_usage_error '--hours must be from 1 through 72.'
kali_require_commands journalctl jq sort uniq

journal_output="$(journalctl --no-pager --output=json --unit "$unit" --since "$hours hours ago" --until now --lines 5000 2>/dev/null)" || kali_die 'Could not read this local journal window. Check permissions and unit name.'
row_count=0
priority_values=()
while IFS= read -r json_line; do
  [[ -n "$json_line" ]] || continue
  ((row_count += 1))
  ((row_count <= 5000)) || kali_die 'Journal output exceeded the configured record bound.'
  priority="$(jq -r 'if (.PRIORITY|tostring|test("^[0-7]$")) then .PRIORITY else "unknown" end' <<<"$json_line")"
  priority_values+=("$priority")
done <<<"$journal_output"

printf 'Local unit      : %s\n' "$unit"
printf 'Window          : %s hours\n' "$hours"
printf 'Rows inspected  : %d\n' "$row_count"
printf 'Network used    : no\n'
printf '\nPriority counts:\n'
if ((${#priority_values[@]} == 0)); then
  printf '  no matching records\n'
else
  printf '%s\n' "${priority_values[@]}" | sort | uniq -c | while read -r count priority; do
    case "$priority" in
      0) label='emergency' ;;
      1) label='alert' ;;
      2) label='critical' ;;
      3) label='error' ;;
      4) label='warning' ;;
      5) label='notice' ;;
      6) label='info' ;;
      7) label='debug' ;;
      *) label='unknown' ;;
    esac
    printf '  %-12s %s\n' "$label" "$count"
  done
fi
printf '\nMessage content was not displayed or saved.\n'
