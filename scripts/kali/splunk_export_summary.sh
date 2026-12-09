#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Local Splunk JSONL export summary'
  cat <<'USAGE'
Usage: splunk_export_summary.sh --input FILE [--help]

Summarize a local newline-delimited JSON export from an authorized Splunk lab.
Each row must contain a string event_type and outcome. Only category counts
are printed. The script does not call splunk, HEC, a REST endpoint, or any
network service, and it never reads credentials.

Options:
  --input FILE   Local JSONL file exported from your own lab.
  --help         Show this help.

Input limit: 10 MiB and 10,000 records. Symlinks are rejected.
USAGE
}

input_file=''
while (($#)); do
  case "$1" in
    --input)
      (($# >= 2)) || kali_usage_error '--input needs a file path.'
      input_file="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$input_file" ]] || kali_usage_error 'Set --input to a local JSONL export.'
kali_require_commands jq
kali_require_small_file "$input_file" 10485760

row_count=0
valid_count=0
invalid_count=0
declare -A event_counts=()
declare -A outcome_counts=()
while IFS= read -r line || [[ -n "$line" ]]; do
  ((row_count += 1))
  ((row_count <= 10000)) || kali_die 'Export exceeds the 10,000-row limit.'
  if ! jq -e 'type == "object" and (.event_type|type) == "string" and (.outcome|type) == "string"' >/dev/null 2>&1 <<<"$line"; then
    ((invalid_count += 1))
    continue
  fi
  type_value="$(jq -r '.event_type' <<<"$line")"
  outcome_value="$(jq -r '.outcome' <<<"$line")"
  [[ "$type_value" =~ ^[A-Za-z0-9_.:-]{1,80}$ ]] || type_value=other
  [[ "$outcome_value" =~ ^[A-Za-z0-9_.:-]{1,40}$ ]] || outcome_value=other
  event_counts["$type_value"]=$(( ${event_counts["$type_value"]:-0} + 1 ))
  outcome_counts["$outcome_value"]=$(( ${outcome_counts["$outcome_value"]:-0} + 1 ))
  ((valid_count += 1))
done <"$input_file"

printf 'Local export     : one JSONL file (path withheld)\n'
printf 'Rows processed  : %d\n' "$row_count"
printf 'Valid rows      : %d\n' "$valid_count"
printf 'Invalid rows    : %d\n' "$invalid_count"
printf '\nEvent type counts:\n'
if ((${#event_counts[@]})); then
  for key in "${!event_counts[@]}"; do printf '%s\t%d\n' "$key" "${event_counts[$key]}"; done | sort -k2,2nr -k1,1 | sed 's/^/  /'
else
  printf '  none\n'
fi
printf '\nOutcome counts:\n'
if ((${#outcome_counts[@]})); then
  for key in "${!outcome_counts[@]}"; do printf '%s\t%d\n' "$key" "${outcome_counts[$key]}"; done | sort -k2,2nr -k1,1 | sed 's/^/  /'
else
  printf '  none\n'
fi
printf '\nNo event details or identity fields were printed.\n'
((invalid_count == 0)) || exit 1
