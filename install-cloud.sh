#!/usr/bin/env bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
destination="${1:-/workspace/.local/bin}"
mkdir -p -- "$destination"
stage="$(mktemp -d)"
output="$(mktemp "$destination/.shahab-artifact.XXXXXXXX")"
trap 'rm -rf -- "$stage"; rm -f -- "$output"' EXIT
mkdir "$stage/app"
cp -R -- "$source_dir/src/shahab_artifact" "$stage/app/"
find "$stage/app" -type d -name __pycache__ -prune -exec rm -rf {} +
python3 -m zipapp "$stage/app" -m shahab_artifact.cli:main -p '/usr/bin/env python3' -o "$output"
chmod 0755 "$output"
"$output" --version
mv -fT -- "$output" "$destination/shahab-artifact"
