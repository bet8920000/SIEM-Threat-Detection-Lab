#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Synthetic JSONL data minimization'
  cat <<'USAGE'
Usage: minimize_jsonl.sh --input FILE --output NEW_FILE [--help]

Create a minimized copy of a JSONL file. Every record must be valid JSON and
explicitly contain "synthetic": true. The output keeps only event_id,
timestamp, source, event_type, outcome, and synthetic. Identity, host, network,
and evidence-reference fields are removed. The input is never changed.

Options:
  --input FILE       Source JSONL file.
  --output NEW_FILE  New output path; the parent directory must exist.
  --help             Show this help.

Input limit: 10 MiB and 10,000 records. Output is created with mode 0600.
USAGE
}

input_file=''
output_file=''
while (($#)); do
  case "$1" in
    --input)
      (($# >= 2)) || kali_usage_error '--input needs a path.'
      input_file="$2"
      shift
      ;;
    --output)
      (($# >= 2)) || kali_usage_error '--output needs a path.'
      output_file="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$input_file" && -n "$output_file" ]] || kali_usage_error 'Set both --input and --output.'
kali_require_commands jq realpath mktemp
kali_require_small_file "$input_file" 10485760
input_absolute="$(realpath -e -- "$input_file")"
output_parent="$(dirname -- "$output_file")"
output_name="$(basename -- "$output_file")"
[[ -d "$output_parent" && -w "$output_parent" ]] || kali_die "Output parent must already exist and be writable: $output_parent"
[[ "$output_name" != '.' && "$output_name" != '..' && -n "$output_name" ]] || kali_usage_error 'Use a named output file.'
output_parent="$(realpath -e -- "$output_parent")"
output_absolute="$output_parent/$output_name"
[[ "$input_absolute" != "$output_absolute" ]] || kali_die 'Input and output must be different files.'
[[ ! -e "$output_absolute" && ! -L "$output_absolute" ]] || kali_die "Refusing to overwrite: $output_absolute"

temporary_output="$(mktemp "$output_parent/.minimized-jsonl.XXXXXX")"
chmod 600 -- "$temporary_output"
cleanup() {
  [[ -z "${temporary_output:-}" ]] || rm -f -- "$temporary_output"
}
trap cleanup EXIT

row_count=0
while IFS= read -r line || [[ -n "$line" ]]; do
  ((row_count += 1))
  ((row_count <= 10000)) || kali_die 'Input exceeds the 10,000-record limit.'
  (( ${#line} <= 65536 )) || kali_die "Record $row_count exceeds 64 KiB."
  jq -e 'type == "object" and .synthetic == true and
    (.event_id|type) == "string" and (.timestamp|type) == "string" and
    (.source|type) == "string" and (.event_type|type) == "string" and
    (.outcome|type) == "string"' >/dev/null 2>&1 <<<"$line" || kali_die "Record $row_count is invalid or not marked synthetic."
  jq -c '{event_id,timestamp,source,event_type,outcome,synthetic}' <<<"$line" >>"$temporary_output"
done <"$input_absolute"
((row_count > 0)) || kali_die 'Input contains no records.'

[[ ! -e "$output_absolute" && ! -L "$output_absolute" ]] || kali_die 'Output appeared during processing; refusing to overwrite it.'
mv --no-clobber -- "$temporary_output" "$output_absolute"
[[ -f "$output_absolute" ]] || kali_die 'Minimized output was not created.'
temporary_output=''
chmod 600 -- "$output_absolute"
printf 'Minimized file : created (path withheld)\n'
printf 'Records        : %d\n' "$row_count"
printf 'Permissions    : %s\n' "$(stat -c '%a' -- "$output_absolute")"
printf 'Network used   : no\n'
