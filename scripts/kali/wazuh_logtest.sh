#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Local Wazuh ruleset test'
  cat <<'USAGE'
Usage: wazuh_logtest.sh --input SYNTHETIC_LOG --confirm-synthetic [--tool PATH] [--help]

Pass the generated authentication fixture to a locally installed wazuh-logtest
command. The file must sit beside the generator's synthetic-fixture.json marker
and use the expected lab hostname and documentation-only IP range. The script
does not edit Wazuh rules, restart services, call the Wazuh API, or send events
over a network.

Options:
  --input FILE          Generated auth-events.log file.
  --confirm-synthetic   Confirm that the fixture contains no real telemetry.
  --tool PATH           Optional wazuh-logtest executable path.
  --help                Show this help.
USAGE
}

input_file=''
confirm_synthetic=false
tool_path=''
while (($#)); do
  case "$1" in
    --input)
      (($# >= 2)) || kali_usage_error '--input needs a file path.'
      input_file="$2"
      shift
      ;;
    --confirm-synthetic) confirm_synthetic=true ;;
    --tool)
      (($# >= 2)) || kali_usage_error '--tool needs an executable path.'
      tool_path="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$input_file" ]] || kali_usage_error 'Set --input to the generated synthetic log.'
[[ "$confirm_synthetic" == true ]] || kali_usage_error 'Pass --confirm-synthetic after reviewing the file.'
kali_require_commands jq
kali_require_small_file "$input_file" 1048576

marker_path="$(dirname -- "$input_file")/synthetic-fixture.json"
kali_require_small_file "$marker_path" 4096
jq -e '.synthetic == true and .generator == "scripts/kali/generate_auth_fixture.sh" and .network_used == false' "$marker_path" >/dev/null || kali_die 'Synthetic fixture marker is missing or invalid.'

if [[ -z "$tool_path" ]]; then
  if command -v wazuh-logtest >/dev/null 2>&1; then
    tool_path="$(command -v wazuh-logtest)"
  elif [[ -x /var/ossec/bin/wazuh-logtest ]]; then
    tool_path=/var/ossec/bin/wazuh-logtest
  else
    kali_die 'wazuh-logtest is unavailable. Install or access Wazuh only in your own lab.'
  fi
fi
[[ -x "$tool_path" ]] || kali_die "Not an executable wazuh-logtest path: $tool_path"

line_count=0
while IFS= read -r line || [[ -n "$line" ]]; do
  ((line_count += 1))
  ((line_count <= 100)) || kali_die 'Fixture exceeds the 100-line limit.'
  [[ "$line" == *'kali-lab'* ]] || kali_die 'Input does not match the generated kali-lab fixture.'
  [[ "$line" =~ 192\.0\.2\.[0-9]{1,3} ]] || kali_die 'Input is missing the expected documentation-only IP range.'
  [[ "$line" != *'198.51.100.'* && "$line" != *'203.0.113.'* ]] || kali_die 'Unexpected address range in the fixture.'
done <"$input_file"
((line_count > 0)) || kali_die 'Fixture is empty.'

printf 'Passing %d synthetic lines to local wazuh-logtest.\n' "$line_count"
printf 'Review decoder and rule output; no response action is performed.\n\n'
"$tool_path" <"$input_file"
