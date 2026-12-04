#!/usr/bin/env bash
# Re-vendor mlkem-native into src/mlkem/: the portable C sources only (no
# native/ backends, no assembly), unmodified. agecrypt configures the build
# through its own src/mlkem_config.h and compiles it as one unit through
# src/mlkem768.c; nothing under src/mlkem/ is edited. The procedure is in
# .agents/vendoring-mlkem.md.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

REPO_URL="${MLKEM_REPO_URL:-https://github.com/pq-code-package/mlkem-native.git}"
REF="${1:-${MLKEM_REF:-}}"
EXPECTED_COMMIT="${2:-${MLKEM_EXPECTED_COMMIT:-}}"
DEST_DIR="${MLKEM_DEST_DIR:-src/mlkem}"

usage() {
  cat <<EOF
Usage:
  $0 <tag> <expected-full-commit-sha>

Environment overrides:
  MLKEM_REPO_URL         upstream repository URL
                         default: https://github.com/pq-code-package/mlkem-native.git
  MLKEM_REF              tag to vendor, used when <tag> is omitted
  MLKEM_EXPECTED_COMMIT  full commit SHA, used when the second argument is omitted
  MLKEM_DEST_DIR         destination directory relative to the package root
                         default: src/mlkem

Example:
  $0 v2.1.0 4d69d6b0358e678e3a694ea1bb8404a41770f68e
EOF
}

if [ -z "$REF" ] || [ -z "$EXPECTED_COMMIT" ]; then
  usage >&2
  exit 2
fi

DEST_PATH="$ROOT_DIR/$DEST_DIR"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mlkem-vendor.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Fetching $REPO_URL at $REF..."
git -C "$TMP_DIR" init -q repo
git -C "$TMP_DIR/repo" remote add origin "$REPO_URL"
git -C "$TMP_DIR/repo" fetch -q --depth 1 origin "refs/tags/$REF:refs/tags/$REF"
git -C "$TMP_DIR/repo" checkout -q --detach "refs/tags/$REF"

ACTUAL_COMMIT="$(git -C "$TMP_DIR/repo" rev-parse HEAD)"

if [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ]; then
  echo "Commit mismatch!" >&2
  echo "Expected: $EXPECTED_COMMIT" >&2
  echo "Actual:   $ACTUAL_COMMIT" >&2
  exit 1
fi

SRC="$TMP_DIR/repo/mlkem"

echo "Replacing $DEST_DIR..."
rm -rf "$DEST_PATH"
mkdir -p "$DEST_PATH/src/fips202"

cp "$TMP_DIR/repo/LICENSE" "$DEST_PATH/LICENSE"
cp "$SRC/mlkem_native.c" "$SRC/mlkem_native.h" "$DEST_PATH/"
# Top-level sources and headers, without the native/ backends.
find "$SRC/src" -maxdepth 1 -type f \
  \( -name '*.c' -o -name '*.h' -o -name '*.inc' \) \
  -exec cp {} "$DEST_PATH/src/" \;
find "$SRC/src/fips202" -maxdepth 1 -type f \
  \( -name '*.c' -o -name '*.h' \) \
  -exec cp {} "$DEST_PATH/src/fips202/" \;

# Provenance, checked by tools/verify-vendored-mlkem.sh.
{
  echo "upstream: $REPO_URL"
  echo "tag: $REF"
  echo "commit: $ACTUAL_COMMIT"
  echo "files:"
  (cd "$DEST_PATH" && find . -type f ! -name PROVENANCE | LC_ALL=C sort |
    while read -r f; do
      printf '  %s  %s\n' "$(shasum -a 256 "$f" | cut -d' ' -f1)" "${f#./}"
    done)
} > "$DEST_PATH/PROVENANCE"

cat <<EOF
Done.

Vendored commit:
  $ACTUAL_COMMIT

Next steps:
  1. Update the mlkem-native release in inst/COPYRIGHTS and
     .agents/vendoring-mlkem.md.
  2. Check that src/mlkem_config.h still names every option upstream
     expects (diff upstream's mlkem/mlkem_native_config.h between releases).
  3. Rebuild and run the tests: Rscript -e 'devtools::test(filter = "mlkem")'
  4. Review changes with:
       git diff --stat -- src/mlkem
EOF
