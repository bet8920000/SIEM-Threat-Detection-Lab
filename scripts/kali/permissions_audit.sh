#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/kali/lib.sh
source "$SCRIPT_DIR/lib.sh"

usage() {
  kali_print_help_header 'Read-only directory permissions audit'
  cat <<'USAGE'
Usage: permissions_audit.sh --directory LAB_DIRECTORY [--max-files N] [--help]

Inspect permission bits in one explicit local lab directory. The report counts
world-writable and group-writable regular files and symbolic links. It does not
print filenames, change permissions, follow symbolic links, or inspect the
whole filesystem.

Options:
  --directory DIR   Required directory to inspect.
  --max-files N     Maximum regular files to check (default: 10000, max: 50000).
  --help            Show this help.

Choose a dedicated lab output directory. Do not point this audit at /, $HOME,
or the repository root. The result is a review lead, not a compliance verdict.
USAGE
}

directory=''
max_files=10000
while (($#)); do
  case "$1" in
    --directory)
      (($# >= 2)) || kali_usage_error '--directory needs a path.'
      directory="$2"
      shift
      ;;
    --max-files)
      (($# >= 2)) || kali_usage_error '--max-files needs an integer.'
      max_files="$2"
      shift
      ;;
    --help|-h) usage; exit 0 ;;
    *) kali_usage_error "Unknown option: $1" ;;
  esac
  shift
done
[[ -n "$directory" ]] || kali_usage_error 'Set --directory to one lab directory.'
[[ "$max_files" =~ ^[0-9]+$ ]] || kali_usage_error '--max-files must be an integer.'
((max_files > 0 && max_files <= 50000)) || kali_usage_error '--max-files must be from 1 through 50000.'
kali_require_commands find stat realpath
kali_require_directory "$directory"
directory="$(realpath -e -- "$directory")"
[[ "$directory" != / && "$directory" != "$HOME" && "$directory" != "$KALI_REPO_ROOT" ]] || kali_die 'Choose a dedicated lab output directory.'

entry_count=0
file_count=0
world_writable=0
group_writable=0
symlink_count=0
unknown_count=0
while IFS= read -r -d '' entry; do
  ((entry_count += 1))
  ((entry_count <= max_files)) || kali_die "Entry limit exceeded (${max_files}); no summary was produced."
  if [[ -L "$entry" ]]; then
    ((symlink_count += 1))
    continue
  fi
  [[ -f "$entry" ]] || continue
  ((file_count += 1))
  ((file_count <= max_files)) || kali_die "File limit exceeded (${max_files}); no summary was produced."
  mode="$(stat -c '%a' -- "$entry")"
  [[ "$mode" =~ ^[0-7]{3,4}$ ]] || { ((unknown_count += 1)); continue; }
  mode_value=$((8#$mode))
  (( (mode_value & 0002) != 0 )) && ((world_writable += 1)) || true
  (( (mode_value & 0020) != 0 )) && ((group_writable += 1)) || true
done < <(find -P "$directory" \( -type f -o -type l \) -print0)

printf 'Directory             : user-supplied lab directory (path withheld)\n'
printf 'Regular files checked : %d\n' "$file_count"
printf 'World-writable files  : %d\n' "$world_writable"
printf 'Group-writable files  : %d\n' "$group_writable"
printf 'Symbolic links        : %d (not followed)\n' "$symlink_count"
printf 'Unknown modes         : %d\n' "$unknown_count"
printf '\nNo files or permissions were changed. Review findings manually.\n'
