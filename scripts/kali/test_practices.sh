#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Offline Shell practice regression tests'
  cat <<'USAGE'
Usage: test_practices.sh [--help]

Run bounded checks in a new temporary directory. The tests use synthetic data,
do not require root, do not access the network, and remove their temporary files
on exit. Optional Wazuh and Splunk services are not contacted.

Options:
  --help   Show this help.
USAGE
}

while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done

kali_require_commands bash jq sha256sum tar mktemp grep chmod stat
work_directory="$(mktemp -d "${TMPDIR:-/tmp}/kali-shell-tests.XXXXXX")"
chmod 700 -- "$work_directory"
cleanup() {
  rm -rf -- "$work_directory"
}
trap cleanup EXIT

pass_count=0
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}
pass() {
  ((pass_count += 1))
  printf 'PASS: %s\n' "$*"
}

for script in "$SCRIPT_DIR"/*.sh; do
  bash -n "$script" || fail "bash -n: $(basename -- "$script")"
done
pass 'all practice scripts pass bash -n'

"$SCRIPT_DIR/preflight.sh" --json >"$work_directory/preflight.json"
jq -e '.network_used == false and .changes_made == false' "$work_directory/preflight.json" >/dev/null || fail 'preflight declares the wrong boundary'
pass 'preflight emits valid bounded JSON'

"$SCRIPT_DIR/generate_auth_fixture.sh" --output-dir "$work_directory/fixture"
[[ "$(stat -c '%a' "$work_directory/fixture")" == 700 ]] || fail 'fixture directory is not mode 0700'
[[ "$(stat -c '%a' "$work_directory/fixture/auth-events.log")" == 600 ]] || fail 'fixture log is not mode 0600'
jq -e '.synthetic == true and .network_used == false' "$work_directory/fixture/synthetic-fixture.json" >/dev/null || fail 'fixture marker is invalid'
pass 'generator writes marked synthetic fixtures with restrictive permissions'

auth_summary="$("$SCRIPT_DIR/triage_auth_log.sh" --input "$work_directory/fixture/auth-events.log")"
grep -q '^Failed outcomes : 4$' <<<"$auth_summary" || fail 'auth failure count differs from fixture'
grep -q '^Accepted logins : 2$' <<<"$auth_summary" || fail 'auth success count differs from fixture'
! grep -qE '192\.0\.2\.|lab-user|analyst' <<<"$auth_summary" || fail 'auth summary exposed a raw address or username'
pass 'auth triage counts outcomes without printing source identities'

event_summary="$("$SCRIPT_DIR/triage_jsonl.sh" --input "$work_directory/fixture/auth-events.jsonl")"
grep -q '^Valid events     : 7$' <<<"$event_summary" || fail 'JSONL event count differs from fixture'
! grep -qE 'principal-test|192\.0\.2\.' <<<"$event_summary" || fail 'JSONL summary exposed identity fields'
pass 'JSONL triage summarizes categories only'

"$SCRIPT_DIR/splunk_export_summary.sh" --input "$work_directory/fixture/auth-events.jsonl" >"$work_directory/splunk-summary.txt"
grep -q '^Valid rows      : 7$' "$work_directory/splunk-summary.txt" || fail 'local Splunk-export parser count differs'
pass 'local Splunk export summary works without a service connection'

"$SCRIPT_DIR/minimize_jsonl.sh" \
  --input "$work_directory/fixture/auth-events.jsonl" \
  --output "$work_directory/minimized.jsonl" >"$work_directory/minimize-summary.txt"
[[ "$(wc -l <"$work_directory/minimized.jsonl" | tr -d ' ')" == 7 ]] || fail 'minimized output has an unexpected row count'
if grep -qE 'principal_ref|src_ip|host_id|evidence_ref' "$work_directory/minimized.jsonl"; then
  fail 'minimized output retained a disallowed field'
fi
[[ "$(stat -c '%a' "$work_directory/minimized.jsonl")" == 600 ]] || fail 'minimized output is not mode 0600'
pass 'minimization retains only the approved synthetic fields'

"$SCRIPT_DIR/integrity_audit.sh" \
  --create --directory "$work_directory/fixture" \
  --manifest "$work_directory/fixture-baseline.sha256" >"$work_directory/integrity-create.txt"
"$SCRIPT_DIR/integrity_audit.sh" \
  --verify --directory "$work_directory/fixture" \
  --manifest "$work_directory/fixture-baseline.sha256" >"$work_directory/integrity-pass.txt"
grep -q '^Integrity check: PASS$' "$work_directory/integrity-pass.txt" || fail 'integrity baseline did not pass'
printf '\n' >>"$work_directory/fixture/auth-events.log"
if "$SCRIPT_DIR/integrity_audit.sh" \
  --verify --directory "$work_directory/fixture" \
  --manifest "$work_directory/fixture-baseline.sha256" >"$work_directory/integrity-fail.txt" 2>&1; then
  fail 'integrity check accepted a modified fixture'
fi
grep -q '^Integrity check: FAIL$' "$work_directory/integrity-fail.txt" || fail 'integrity failure was not reported'
pass 'integrity baseline detects an edited fixture'

mkdir -m 700 -- "$work_directory/permissions"
printf 'synthetic evidence\n' >"$work_directory/permissions/open.txt"
chmod 666 -- "$work_directory/permissions/open.txt"
permission_summary="$("$SCRIPT_DIR/permissions_audit.sh" --directory "$work_directory/permissions")"
grep -q '^World-writable files  : 1$' <<<"$permission_summary" || fail 'permission audit missed a world-writable file'
[[ "$(stat -c '%a' "$work_directory/permissions/open.txt")" == 666 ]] || fail 'permission audit modified file permissions'
pass 'permission audit reports a finding without fixing it'

"$SCRIPT_DIR/package_evidence.sh" \
  --input-dir "$work_directory/fixture" \
  --output "$work_directory/evidence.tar.gz" \
  --confirm-synthetic >"$work_directory/package-summary.txt"
tar -tzf "$work_directory/evidence.tar.gz" >/dev/null || fail 'evidence archive cannot be listed'
(cd "$work_directory" && sha256sum --check --status evidence.tar.gz.sha256) || fail 'evidence sidecar does not verify'
pass 'evidence archive has a matching SHA-256 sidecar'

if command -v xmllint >/dev/null 2>&1; then
  "$SCRIPT_DIR/check_wazuh_rules.sh" >"$work_directory/wazuh-xml-check.txt" || fail 'Wazuh XML rule check failed'
  pass 'Wazuh rules pass local XML and ID checks'
else
  printf 'SKIP: Wazuh XML check needs xmllint\n'
fi

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck "$SCRIPT_DIR"/*.sh || fail 'ShellCheck reported a warning'
  pass 'ShellCheck found no warnings'
else
  printf 'SKIP: ShellCheck is not installed\n'
fi

printf '\nShell practice tests passed: %d\n' "$pass_count"
printf 'Temporary test data will be removed.\n'
