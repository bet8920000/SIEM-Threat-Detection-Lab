#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Offline Wazuh XML rule check'
  cat <<'USAGE'
Usage: check_wazuh_rules.sh [--file XML_FILE] [--help]

Check XML well-formedness and uniqueness of the local rule IDs. The default
file is detections/wazuh-local.xml. This does not load or change a Wazuh
manager configuration and does not prove that a rule matches a live event.

Options:
  --file XML_FILE   Explicit local rule file.
  --help            Show this help.

Requires xmllint from the libxml2-utils package. The check is offline.
USAGE
}

rule_file="$KALI_REPO_ROOT/detections/wazuh-local.xml"
while (($#)); do
  case "$1" in
    --file)
      (($# >= 2)) || kali_usage_error '--file needs a path.'
      rule_file="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
kali_require_commands xmllint grep sort uniq wc
kali_require_small_file "$rule_file" 1048576

xmllint --noout --nonet "$rule_file"
mapfile -t rule_ids < <(grep -oE '<rule[[:space:]]+id="[0-9]+"' "$rule_file" | grep -oE '[0-9]+' || true)
((${#rule_ids[@]} > 0)) || kali_die 'No numeric Wazuh rule IDs were found.'

sorted_ids="$(printf '%s\n' "${rule_ids[@]}" | sort -n)"
unique_ids="$(printf '%s\n' "${rule_ids[@]}" | sort -n | uniq -d)"
[[ -z "$unique_ids" ]] || kali_die "Duplicate rule ID(s): ${unique_ids//$'\n'/, }"
for rule_id in "${rule_ids[@]}"; do
  ((rule_id >= 100500 && rule_id <= 100599)) || kali_die "Rule ID $rule_id is outside this repository's reserved lab range (100500-100599)."
done

printf 'XML syntax     : PASS\n'
printf 'Rule IDs found : %d\n' "${#rule_ids[@]}"
printf 'ID range       : 100500-100599\n'
printf 'IDs            : %s\n' "${sorted_ids//$'\n'/, }"
printf 'Manager changed: no\nNetwork used   : no\n'
