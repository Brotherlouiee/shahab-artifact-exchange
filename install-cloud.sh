#!/usr/bin/env bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
destination="${1:-/workspace/.local/bin}"
commit="$(git -C "$source_dir" rev-parse --verify HEAD)"
if [[ -n "$(git -C "$source_dir" status --porcelain --untracked-files=no)" ]]; then
  printf '%s\n' 'Refusing to install from a checkout with tracked modifications.' >&2
  exit 1
fi
mkdir -p -- "$destination"
stage="$(mktemp -d)"
output="$(mktemp "$destination/.shahab-artifact.XXXXXXXX")"
trap 'rm -rf -- "$stage"; rm -f -- "$output"' EXIT
mkdir "$stage/app"
git -C "$source_dir" archive "$commit:src" shahab_artifact | tar -xf - -C "$stage/app"
printf '%s\n' "$commit" > "$stage/app/shahab_artifact/INSTALL_COMMIT"
cat > "$stage/app/__main__.py" <<'PYTHON'
from shahab_artifact.cli import main

raise SystemExit(main())
PYTHON
python3 -m zipapp "$stage/app" -p '/usr/bin/env python3' -o "$output"
chmod 0755 "$output"
"$output" --version
test "$("$output" --commit)" = "$commit"
mv -fT -- "$output" "$destination/shahab-artifact"
