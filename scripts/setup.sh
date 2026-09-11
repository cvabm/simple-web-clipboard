#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
generator="$project_dir/tools/generate-env.php"

printf 'Set an access password (at least 8 characters): '
stty -echo
trap 'stty echo' EXIT INT TERM
IFS= read -r password
stty echo
trap - EXIT INT TERM
printf '\n'

umask 077
printf '%s' "$password" | docker run --rm -i \
  -v "$generator:/generate-env.php:ro" \
  php:8.4-cli-alpine php /generate-env.php > "$project_dir/.env"
unset password

printf 'Created %s/.env\n' "$project_dir"
