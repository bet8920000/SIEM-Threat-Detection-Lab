#!/usr/bin/env bash
# Shared helpers for the Kali defensive-lab scripts.
# These functions operate on explicitly supplied local paths only.

set -o pipefail

KALI_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
KALI_REPO_ROOT="$(cd -- "$KALI_SCRIPT_DIR/../.." && pwd -P)"

kali_log() {
  printf '[kali-lab] %s\n' "$*"
}

kali_warn() {
  printf '[kali-lab] WARNING: %s\n' "$*" >&2
}

kali_die() {
  printf '[kali-lab] ERROR: %s\n' "$*" >&2
  exit 2
}

kali_usage_error() {
  printf '[kali-lab] ERROR: %s\n' "$*" >&2
  printf 'Run with --help for usage.\n' >&2
  exit 2
}

kali_require_commands() {
  local missing=()
  local command_name
  for command_name in "$@"; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
      missing+=("$command_name")
    fi
  done
  if ((${#missing[@]})); then
    printf '[kali-lab] ERROR: missing command(s): %s\n' "${missing[*]}" >&2
    return 1
  fi
}

kali_require_readable_file() {
  local file_path="$1"
  [[ -f "$file_path" && -r "$file_path" ]] || kali_die "Input must be a readable regular file: $file_path"
  [[ ! -L "$file_path" ]] || kali_die "Symbolic-link inputs are not accepted: $file_path"
}

kali_require_directory() {
  local directory_path="$1"
  [[ -d "$directory_path" && -r "$directory_path" ]] || kali_die "Input must be a readable directory: $directory_path"
  [[ ! -L "$directory_path" ]] || kali_die "Symbolic-link directories are not accepted: $directory_path"
}

kali_require_small_file() {
  local file_path="$1"
  local maximum_bytes="${2:-10485760}"
  kali_require_readable_file "$file_path"
  local actual_bytes
  actual_bytes="$(stat -c '%s' -- "$file_path")"
  [[ "$actual_bytes" =~ ^[0-9]+$ ]] || kali_die "Could not determine input size: $file_path"
  ((actual_bytes <= maximum_bytes)) || kali_die "Input exceeds the ${maximum_bytes}-byte limit: $file_path"
}

kali_create_private_directory() {
  local directory_path="$1"
  [[ -n "$directory_path" ]] || kali_die "Output directory cannot be empty."
  [[ "$directory_path" != "/" ]] || kali_die "Refusing to use the filesystem root as output."
  [[ ! -L "$directory_path" ]] || kali_die "Output path must not be a symbolic link: $directory_path"
  [[ ! -e "$directory_path" ]] || kali_die "Output path already exists; choose a new directory: $directory_path"
  mkdir -m 700 -- "$directory_path" || kali_die "Could not create output directory: $directory_path"
  chmod 700 -- "$directory_path"
  KALI_CREATED_DIRECTORY="$(cd -- "$directory_path" && pwd -P)"
}

kali_new_private_file() {
  local file_path="$1"
  [[ ! -e "$file_path" && ! -L "$file_path" ]] || kali_die "Refusing to overwrite an existing path: $file_path"
  (umask 077; : >"$file_path") || kali_die "Could not create file: $file_path"
}

kali_is_inside() {
  local candidate="$1"
  local parent="$2"
  [[ "$candidate" == "$parent" || "$candidate" == "$parent"/* ]]
}

kali_safe_relative_path() {
  local value="$1"
  [[ -n "$value" ]] || return 1
  [[ "$value" != /* ]] || return 1
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 1
  local part
  IFS='/' read -r -a _kali_parts <<<"$value"
  for part in "${_kali_parts[@]}"; do
    [[ -n "$part" && "$part" != "." && "$part" != ".." ]] || return 1
  done
}

kali_timestamp_utc() {
  date -u '+%Y-%m-%dT%H:%M:%SZ'
}

kali_print_help_header() {
  local title="$1"
  printf '%s\n' "$title"
  printf '%s\n' 'Local-only defensive practice. No network requests or response actions are performed.'
  printf '\n'
}
