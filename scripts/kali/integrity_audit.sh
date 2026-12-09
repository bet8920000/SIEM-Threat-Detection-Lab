#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Local file-integrity baseline'
  cat <<'USAGE'
Usage:
  integrity_audit.sh --create --directory DIR --manifest NEW_FILE
  integrity_audit.sh --verify --directory DIR --manifest FILE

Create a SHA-256 inventory of regular files, or compare the current inventory
with a previously created manifest. The script reads files but never changes
the scanned directory. It rejects symbolic links and special files. The
manifest must be outside the directory being scanned.

No root access, package installation, network access, or remediation is used.
USAGE
}

mode=''
scan_directory=''
manifest_path=''
while (($#)); do
  case "$1" in
    --create|--verify)
      [[ -z "$mode" ]] || kali_usage_error 'Choose either --create or --verify.'
      mode="${1#--}"
      ;;
    --directory)
      (($# >= 2)) || kali_usage_error '--directory needs a path.'
      scan_directory="$2"
      shift
      ;;
    --manifest)
      (($# >= 2)) || kali_usage_error '--manifest needs a path.'
      manifest_path="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$mode" && -n "$scan_directory" && -n "$manifest_path" ]] || kali_usage_error 'Provide a mode, directory, and manifest.'
kali_require_commands find sort sha256sum stat cmp realpath mktemp
kali_require_directory "$scan_directory"
scan_directory="$(realpath -e -- "$scan_directory")"

manifest_parent="$(dirname -- "$manifest_path")"
manifest_name="$(basename -- "$manifest_path")"
[[ "$manifest_name" != '.' && "$manifest_name" != '..' && -n "$manifest_name" ]] || kali_usage_error 'Use a named manifest file.'
[[ -d "$manifest_parent" ]] || kali_die "Manifest parent directory must already exist: $manifest_parent"
manifest_parent="$(realpath -e -- "$manifest_parent")"
manifest_absolute="$manifest_parent/$manifest_name"
[[ ! -L "$manifest_absolute" ]] || kali_die 'Manifest path must not be a symbolic link.'
kali_is_inside "$manifest_absolute" "$scan_directory" && kali_die 'Keep the manifest outside the directory being scanned.'

symlink_path="$(find -P "$scan_directory" -type l -print -quit)"
[[ -z "$symlink_path" ]] || kali_die "Symbolic link found; review the tree before scanning: ${symlink_path#"$scan_directory"/}"
special_path="$(find -P "$scan_directory" ! -type d ! -type f -print -quit)"
[[ -z "$special_path" ]] || kali_die "Non-regular filesystem entry found: ${special_path#"$scan_directory"/}"

build_manifest() {
  local file_path relative_path checksum_line checksum_value
  while IFS= read -r -d '' file_path; do
    relative_path="${file_path#"$scan_directory"/}"
    [[ "$relative_path" != *$'\n'* && "$relative_path" != *$'\r'* && "$relative_path" != *$'\t'* ]] || kali_die 'File names containing control separators are not supported.'
    checksum_line="$(sha256sum -- "$file_path")"
    checksum_value="${checksum_line%% *}"
    [[ "$checksum_value" =~ ^[a-fA-F0-9]{64}$ ]] || kali_die "Could not hash file: $relative_path"
    printf '%s  %s\n' "$checksum_value" "$relative_path"
  done < <(find -P "$scan_directory" -type f -print0 | sort -z)
}

temporary_manifest=""
cleanup() {
  [[ -z "$temporary_manifest" ]] || rm -f -- "$temporary_manifest"
}
trap cleanup EXIT

case "$mode" in
  create)
    [[ ! -e "$manifest_absolute" ]] || kali_die "Manifest already exists: $manifest_absolute"
    temporary_manifest="$(mktemp "${TMPDIR:-/tmp}/kali-integrity.XXXXXX")"
    chmod 600 -- "$temporary_manifest"
    build_manifest >"$temporary_manifest"
    mv --no-clobber -- "$temporary_manifest" "$manifest_absolute"
    [[ -f "$manifest_absolute" ]] || kali_die 'Manifest was not created.'
    temporary_manifest=''
    chmod 600 -- "$manifest_absolute"
    file_count="$(wc -l <"$manifest_absolute" | tr -d ' ')"
    printf 'Baseline created: %s\n' "$manifest_absolute"
    printf 'Files recorded : %s\n' "$file_count"
    printf 'Algorithm      : SHA-256\n'
    ;;
  verify)
    kali_require_readable_file "$manifest_absolute"
    kali_require_small_file "$manifest_absolute" 10485760
    temporary_manifest="$(mktemp "${TMPDIR:-/tmp}/kali-integrity.XXXXXX")"
    chmod 600 -- "$temporary_manifest"
    build_manifest >"$temporary_manifest"
    if cmp -s -- "$manifest_absolute" "$temporary_manifest"; then
      printf 'Integrity check: PASS\n'
      printf 'Manifest       : %s\n' "$(basename -- "$manifest_absolute")"
      printf 'Directory      : %s\n' "$(basename -- "$scan_directory")"
    else
      printf 'Integrity check: FAIL\n' >&2
      printf 'The file set or one or more file hashes changed. Review locally before taking action.\n' >&2
      exit 1
    fi
    ;;
esac
