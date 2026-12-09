#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'JSONL event triage'
  cat <<'USAGE'
Usage: triage_jsonl.sh --input FILE [--max-records N] [--help]

Validate and summarize one newline-delimited JSON event file. Only event_type
and outcome categories are printed. Host names, principal references, IP
addresses, evidence references, and raw lines are not displayed.

Options:
  --input FILE        Local JSONL file; no network input is supported.
  --max-records N     Maximum rows to inspect (default: 10000, max: 50000).
  --help              Show this help.

Input limit: 10 MiB. Each line must be a JSON object with string event_type
and outcome fields. Symlink inputs are rejected.
USAGE
}

input_file=''
max_records=10000
while (($#)); do
  case "$1" in
    --input)
      (($# >= 2)) || kali_usage_error '--input needs a file path.'
      input_file="$2"
      shift
      ;;
    --max-records)
      (($# >= 2)) || kali_usage_error '--max-records needs an integer.'
      max_records="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$input_file" ]] || kali_usage_error 'Set --input to a JSONL file.'
[[ "$max_records" =~ ^[0-9]+$ ]] || kali_usage_error '--max-records must be an integer.'
((max_records > 0 && max_records <= 50000)) || kali_usage_error '--max-records must be from 1 through 50000.'
kali_require_commands jq
kali_require_small_file "$input_file" 10485760

record_count=0
invalid_count=0
valid_count=0
declare -A event_counts=()
declare -A outcome_counts=()
while IFS= read -r line || [[ -n "$line" ]]; do
  ((record_count += 1))
  if ((record_count > max_records)); then
    kali_die "Record limit reached (${max_records}); no partial report was produced."
  fi
  if ((${#line} > 65536)); then
    ((invalid_count += 1))
    continue
  fi
  if ! jq -e 'type == "object" and (.event_type|type) == "string" and (.outcome|type) == "string"' >/dev/null 2>&1 <<<"$line"; then
    ((invalid_count += 1))
    continue
  fi
  event_type="$(jq -r '.event_type' <<<"$line")"
  outcome="$(jq -r '.outcome' <<<"$line")"
  # Limit report labels and reject control characters before printing.
  [[ "$event_type" =~ ^[A-Za-z0-9_.:-]{1,80}$ ]] || event_type='other'
  [[ "$outcome" =~ ^[A-Za-z0-9_.:-]{1,40}$ ]] || outcome='other'
  event_counts["$event_type"]=$(( ${event_counts["$event_type"]:-0} + 1 ))
  outcome_counts["$outcome"]=$(( ${outcome_counts["$outcome"]:-0} + 1 ))
  ((valid_count += 1))
done <"$input_file"

printf 'Input source     : one local JSONL file (path withheld)\n'
printf 'Rows inspected   : %d\n' "$record_count"
printf 'Valid events     : %d\n' "$valid_count"
printf 'Rejected records : %d\n' "$invalid_count"
printf '\nEvent types:\n'
if ((${#event_counts[@]})); then
  for label in "${!event_counts[@]}"; do printf '%s\t%d\n' "$label" "${event_counts[$label]}"; done | sort -k2,2nr -k1,1 | sed 's/^/  /'
else
  printf '  none\n'
fi
printf '\nOutcomes:\n'
if ((${#outcome_counts[@]})); then
  for label in "${!outcome_counts[@]}"; do printf '%s\t%d\n' "$label" "${outcome_counts[$label]}"; done | sort -k2,2nr -k1,1 | sed 's/^/  /'
else
  printf '  none\n'
fi
printf '\nThis report contains category counts only; it is not an incident verdict.\n'
((invalid_count == 0)) || exit 1
