#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Synthetic authentication fixture generator'
  cat <<'USAGE'
Usage: generate_auth_fixture.sh --output-dir NEW_DIRECTORY [--help]

Create a small, fixed set of synthetic SSH authentication events for offline
triage. The IP addresses are from documentation-only ranges. The script writes
only two new mode-0600 files and one synthetic-fixture marker beneath the new
mode-0700 output directory.

It does not start sshd, attempt a login, contact an address, or read host logs.
USAGE
}

output_dir=''
while (($#)); do
  case "$1" in
    --output-dir)
      (($# >= 2)) || kali_usage_error '--output-dir needs a path.'
      output_dir="$2"
      shift
      ;;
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
mkdir -m 700 -- "$output_dir"
output_dir="$(cd -- "$output_dir" && pwd -P)"

log_path="$output_dir/auth-events.log"
jsonl_path="$output_dir/auth-events.jsonl"
marker_path="$output_dir/synthetic-fixture.json"
kali_new_private_file "$log_path"
kali_new_private_file "$jsonl_path"
kali_new_private_file "$marker_path"

cat >"$log_path" <<'LOGS'
Jan 15 10:15:00 kali-lab sshd[4101]: Failed password for invalid user lab-user from 192.0.2.23 port 41001 ssh2
Jan 15 10:15:03 kali-lab sshd[4102]: Failed password for invalid user lab-user from 192.0.2.23 port 41002 ssh2
Jan 15 10:15:06 kali-lab sshd[4103]: Failed password for invalid user lab-user from 192.0.2.23 port 41003 ssh2
Jan 15 10:16:12 kali-lab sshd[4104]: Accepted publickey for analyst from 192.0.2.44 port 41101 ssh2
Jan 15 10:17:30 kali-lab sshd[4105]: Failed password for analyst from 192.0.2.23 port 41004 ssh2
Jan 15 10:18:09 kali-lab sshd[4106]: Connection closed by authenticating user lab-user 192.0.2.23 port 41005 [preauth]
Jan 15 10:19:22 kali-lab sshd[4107]: Accepted publickey for analyst from 192.0.2.44 port 41102 ssh2
LOGS

cat >"$jsonl_path" <<'JSONL'
{"event_id":"kali-auth-001","timestamp":"2026-01-15T10:15:00Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_failure","outcome":"deny","src_ip":"192.0.2.23","principal_ref":"principal-test-7","synthetic":true}
{"event_id":"kali-auth-002","timestamp":"2026-01-15T10:15:03Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_failure","outcome":"deny","src_ip":"192.0.2.23","principal_ref":"principal-test-7","synthetic":true}
{"event_id":"kali-auth-003","timestamp":"2026-01-15T10:15:06Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_failure","outcome":"deny","src_ip":"192.0.2.23","principal_ref":"principal-test-7","synthetic":true}
{"event_id":"kali-auth-004","timestamp":"2026-01-15T10:16:12Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_success","outcome":"allow","src_ip":"192.0.2.44","principal_ref":"principal-test-2","synthetic":true}
{"event_id":"kali-auth-005","timestamp":"2026-01-15T10:17:30Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_failure","outcome":"deny","src_ip":"192.0.2.23","principal_ref":"principal-test-7","synthetic":true}
{"event_id":"kali-auth-006","timestamp":"2026-01-15T10:18:09Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_disconnect","outcome":"observed","src_ip":"192.0.2.23","principal_ref":"principal-test-7","synthetic":true}
{"event_id":"kali-auth-007","timestamp":"2026-01-15T10:19:22Z","source":"synthetic-auth","host_id":"kali-lab-01","event_type":"auth_success","outcome":"allow","src_ip":"192.0.2.44","principal_ref":"principal-test-2","synthetic":true}
JSONL

cat >"$marker_path" <<'MARKER'
{
  "schema_version": 1,
  "generator": "scripts/kali/generate_auth_fixture.sh",
  "synthetic": true,
  "network_used": false,
  "host_logs_read": false
}
MARKER
chmod 600 -- "$log_path" "$jsonl_path" "$marker_path"
printf 'Created synthetic fixtures in %s\n' "$output_dir"
printf '  %s\n  %s\n  %s\n' "$log_path" "$jsonl_path" "$marker_path"
printf 'No host logs were read and no network connection was made.\n'
