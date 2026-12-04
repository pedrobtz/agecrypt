#!/usr/bin/env bash
# Check that src/mlkem/ holds exactly the files src/mlkem/PROVENANCE lists,
# byte for byte: the vendored mlkem-native sources carry no local changes.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$ROOT_DIR/src/mlkem"
PROV="$DIR/PROVENANCE"

expected="$(sed -n 's/^  \([0-9a-f]\{64\}\)  \(.*\)$/\1  \2/p' "$PROV")"
actual="$(cd "$DIR" && find . -type f ! -name PROVENANCE ! -name '*.o' |
  LC_ALL=C sort | while read -r f; do
    printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "${f#./}"
  done)"

if [ "$expected" != "$actual" ]; then
  echo "src/mlkem differs from src/mlkem/PROVENANCE:" >&2
  diff <(echo "$expected") <(echo "$actual") >&2 || true
  exit 1
fi
echo "src/mlkem matches PROVENANCE ($(grep '^tag:' "$PROV"))."
