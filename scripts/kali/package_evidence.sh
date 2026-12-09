#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Package a synthetic evidence bundle'
  cat <<'USAGE'
Usage: package_evidence.sh --input-dir DIR --output FILE.tar.gz --confirm-synthetic [--help]

Create a compressed archive from a small local lab directory and write a SHA-256
sidecar. The source must contain only .json, .jsonl, .log, .md, .txt, or .sha256
files. Symbolic links, hidden files, secret-like names, and existing outputs are
rejected. The source is read only.

Options:
  --input-dir DIR        Explicit local evidence directory.
  --output FILE.tar.gz   New archive path; its parent must exist.
  --confirm-synthetic    Confirm that the directory contains no real telemetry.
  --help                 Show this help.

The bundle is a convenience copy, not proof of provenance or immutability.
USAGE
}

input_dir=''
output_file=''
confirm_synthetic=false
while (($#)); do
  case "$1" in
    --input-dir)
      (($# >= 2)) || kali_usage_error '--input-dir needs a path.'
      input_dir="$2"
      shift
      ;;
    --output)
      (($# >= 2)) || kali_usage_error '--output needs a path.'
      output_file="$2"
      shift
      ;;
    --confirm-synthetic) confirm_synthetic=true ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$input_dir" && -n "$output_file" ]] || kali_usage_error 'Provide --input-dir and --output.'
[[ "$confirm_synthetic" == true ]] || kali_usage_error 'Pass --confirm-synthetic after reviewing the source directory.'
kali_require_commands find tar gzip sha256sum realpath mktemp awk stat sort
kali_require_directory "$input_dir"
input_dir="$(realpath -e -- "$input_dir")"
[[ "$input_dir" != / && "$input_dir" != "$HOME" && "$input_dir" != "$KALI_REPO_ROOT" ]] || kali_die 'Choose a dedicated lab output directory.'

output_parent="$(dirname -- "$output_file")"
output_name="$(basename -- "$output_file")"
[[ -d "$output_parent" ]] || kali_die "Output parent directory must exist: $output_parent"
output_parent="$(realpath -e -- "$output_parent")"
output_absolute="$output_parent/$output_name"
[[ "$output_absolute" != "$input_dir"/* ]] || kali_die 'Store the archive outside the source directory.'
[[ ! -e "$output_absolute" && ! -L "$output_absolute" ]] || kali_die 'Archive output already exists.'
[[ "$output_name" == *.tar.gz ]] || kali_usage_error 'Output filename must end in .tar.gz.'

symlink_entry="$(find -P "$input_dir" -type l -print -quit)"
[[ -z "$symlink_entry" ]] || kali_die 'Source contains a symbolic link.'
hidden_entry="$(find -P "$input_dir" -mindepth 1 -name '.*' -print -quit)"
[[ -z "$hidden_entry" ]] || kali_die 'Hidden files are not included; review and remove them from the bundle source.'
special_entry="$(find -P "$input_dir" ! -type d ! -type f -print -quit)"
[[ -z "$special_entry" ]] || kali_die 'Source contains a non-regular filesystem entry.'

file_count=0
total_bytes=0
while IFS= read -r -d '' file_path; do
  name="$(basename -- "$file_path")"
  lower_name="${name,,}"
  [[ "$lower_name" != *secret* && "$lower_name" != *token* && "$lower_name" != *credential* && "$lower_name" != *password* ]] || kali_die "Sensitive filename rejected: $name"
  case "$name" in
    *.json|*.jsonl|*.log|*.md|*.txt|*.sha256) ;;
    *) kali_die "Unsupported evidence file type: $name" ;;
  esac
  size="$(stat -c '%s' -- "$file_path")"
  ((size <= 10485760)) || kali_die "Single file exceeds 10 MiB: $name"
  ((total_bytes += size))
  ((file_count += 1))
  ((file_count <= 100)) || kali_die 'Evidence directory exceeds the 100-file limit.'
done < <(find -P "$input_dir" -type f -print0 | sort -z)
((file_count > 0)) || kali_die 'Evidence directory is empty.'
((total_bytes <= 52428800)) || kali_die 'Evidence directory exceeds the 50 MiB total limit.'

archive_tmp="$(mktemp "${TMPDIR:-/tmp}/kali-evidence.XXXXXX")"
checksum_tmp="${archive_tmp}.sha256"
file_list=''
cleanup() {
  [[ -z "$archive_tmp" ]] || rm -f -- "$archive_tmp"
  [[ -z "$checksum_tmp" ]] || rm -f -- "$checksum_tmp"
  [[ -z "$file_list" ]] || rm -f -- "$file_list"
}
trap cleanup EXIT
chmod 600 -- "$archive_tmp"

# The archive contains only enumerated regular files; no symlink traversal.
file_list="$(mktemp "${TMPDIR:-/tmp}/kali-evidence-list.XXXXXX")"
chmod 600 -- "$file_list"
while IFS= read -r -d '' file_path; do
  relative_path="${file_path#"$input_dir"/}"
  [[ "$relative_path" != *$'\n'* && "$relative_path" != *$'\r'* ]] || kali_die 'Newline characters in filenames are not supported.'
  printf '%s\0' "$relative_path" >>"$file_list"
done < <(find -P "$input_dir" -type f -print0 | sort -z)
tar --create --gzip --no-recursion --file "$archive_tmp" --directory "$input_dir" --null --files-from "$file_list"
rm -f -- "$file_list"
file_list=''
archive_digest="$(sha256sum -- "$archive_tmp" | awk '{print $1}')"
printf '%s  %s\n' "$archive_digest" "$output_name" >"$checksum_tmp"
chmod 600 -- "$checksum_tmp"

mv -- "$archive_tmp" "$output_absolute"
archive_tmp=''
mv -- "$checksum_tmp" "$output_absolute.sha256"
checksum_tmp=''
printf 'Bundle created : %s\n' "$output_absolute"
printf 'SHA-256 file   : %s.sha256\n' "$output_absolute"
printf 'Files included : %d\n' "$file_count"
printf 'Bytes included : %d\n' "$total_bytes"
printf 'Network used   : no\n'
