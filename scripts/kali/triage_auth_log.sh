#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Local SSH authentication log triage'
  cat <<'USAGE'
Usage: triage_auth_log.sh --input FILE [--help]

Count selected sshd outcomes from one explicitly supplied local text file.
Source addresses are replaced by short SHA-256 labels. Usernames and raw log
lines are never printed. The input is read only; no live auth.log is opened by
default.

Options:
  --input FILE   Synthetic fixture or an authorized, minimized local export.
  --help         Show this help.

Input limit: 10 MiB. Symlinks and non-regular files are rejected.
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
[[ -n "$input_file" ]] || kali_usage_error 'Set --input to one local file.'
kali_require_small_file "$input_file" 10485760

failed=0
accepted=0
closed=0
other=0
declare -A address_counts=()
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ (Failed[[:space:]]password|Invalid[[:space:]]user|authentication[[:space:]]failure) ]]; then
    ((failed += 1))
  elif [[ "$line" =~ (Accepted[[:alnum:]_-]+|Accepted[[:space:]]password|Accepted[[:space:]]publickey) ]]; then
    ((accepted += 1))
  elif [[ "$line" =~ (Connection[[:space:]]closed|Disconnected[[:space:]]from) ]]; then
    ((closed += 1))
  else
    ((other += 1))
  fi

  source_address="$(sed -nE 's/.* from ([0-9A-Fa-f:.]+) port [0-9]+.*/\1/p' <<<"$line" | head -n 1)"
  if [[ -n "$source_address" ]]; then
    address_label="ip-$(printf '%s' "$source_address" | sha256sum | cut -c1-12)"
    address_counts["$address_label"]=$(( ${address_counts["$address_label"]:-0} + 1 ))
  fi
done <"$input_file"

printf 'Input source     : one local file (path withheld)\n'
printf 'Failed outcomes : %d\n' "$failed"
printf 'Accepted logins : %d\n' "$accepted"
printf 'Closed sessions : %d\n' "$closed"
printf 'Other lines     : %d\n' "$other"
printf '\nSource address counts (pseudonymous labels):\n'
if ((${#address_counts[@]} == 0)); then
  printf '  none\n'
else
  for label in "${!address_counts[@]}"; do
    printf '%s\t%d\n' "$label" "${address_counts[$label]}"
  done | sort -k2,2nr -k1,1 | sed 's/^/  /'
fi
printf '\nRaw usernames and log lines were not written to output.\n'
printf 'Address hashing is pseudonymization, not anonymization.\n'
