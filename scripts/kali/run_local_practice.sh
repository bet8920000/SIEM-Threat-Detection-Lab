#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Run the offline Kali SIEM practice'
  cat <<'USAGE'
Usage: run_local_practice.sh --output-dir NEW_DIRECTORY [--with-wazuh] [--help]

Generate fixed synthetic SSH records, summarize them, minimize the JSONL, check
fixture integrity, and package the lab evidence. The output directory is created
with mode 0700. No host logs are read and no network requests are made.

Options:
  --output-dir DIR   New output directory. Its parent must already exist.
  --with-wazuh       Pass the synthetic auth log to local wazuh-logtest.
  --help             Show this help.

The optional Wazuh step uses only the generated documentation-range fixture.
The script never installs software, changes rules, restarts services, or sends
Splunk events. It summarizes a local JSONL export without connecting to Splunk.
USAGE
}

output_dir=''
with_wazuh=false
while (($#)); do
  case "$1" in
    --output-dir)
      (($# >= 2)) || kali_usage_error '--output-dir needs a path.'
      output_dir="$2"
      shift
      ;;
    --with-wazuh) with_wazuh=true ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$output_dir" ]] || kali_usage_error 'Set --output-dir to a new directory.'
parent_dir="$(dirname -- "$output_dir")"
base_name="$(basename -- "$output_dir")"
[[ "$base_name" != '.' && "$base_name" != '..' && -n "$base_name" ]] || kali_usage_error 'Use a named output directory.'
[[ -d "$parent_dir" && -w "$parent_dir" ]] || kali_die "Output parent must already exist and be writable: $parent_dir"
[[ ! -e "$output_dir" && ! -L "$output_dir" ]] || kali_die "Output directory already exists: $output_dir"
kali_require_commands bash jq find tar sha256sum
mkdir -m 700 -- "$output_dir"
output_dir="$(cd -- "$output_dir" && pwd -P)"
fixture_dir="$output_dir/fixtures"
mkdir -m 700 -- "$fixture_dir"

"$SCRIPT_DIR/generate_auth_fixture.sh" --output-dir "$fixture_dir/generated"
"$SCRIPT_DIR/triage_auth_log.sh" --input "$fixture_dir/generated/auth-events.log" >"$output_dir/auth-summary.txt"
"$SCRIPT_DIR/triage_jsonl.sh" --input "$fixture_dir/generated/auth-events.jsonl" >"$output_dir/event-summary.txt"
"$SCRIPT_DIR/splunk_export_summary.sh" --input "$fixture_dir/generated/auth-events.jsonl" >"$output_dir/splunk-export-summary.txt"
"$SCRIPT_DIR/minimize_jsonl.sh" \
  --input "$fixture_dir/generated/auth-events.jsonl" \
  --output "$output_dir/minimized-events.jsonl"
"$SCRIPT_DIR/integrity_audit.sh" \
  --create --directory "$fixture_dir/generated" \
  --manifest "$output_dir/fixtures.sha256" >"$output_dir/integrity-create.txt"
"$SCRIPT_DIR/integrity_audit.sh" \
  --verify --directory "$fixture_dir/generated" \
  --manifest "$output_dir/fixtures.sha256" >"$output_dir/integrity-verify.txt"

if [[ "$with_wazuh" == true ]]; then
  "$SCRIPT_DIR/wazuh_logtest.sh" \
    --input "$fixture_dir/generated/auth-events.log" \
    --confirm-synthetic >"$output_dir/wazuh-logtest.txt"
fi

"$SCRIPT_DIR/package_evidence.sh" \
  --input-dir "$fixture_dir/generated" \
  --output "$output_dir/synthetic-evidence.tar.gz" \
  --confirm-synthetic >"$output_dir/package-summary.txt"

printf 'Practice complete: %s\n' "$output_dir"
printf 'Artifacts are synthetic and mode-restricted. Review before sharing.\n'
printf 'Network used: no\n'
