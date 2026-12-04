#!/usr/bin/env bash
# Regenerate tests/testthat/fixtures/mlkem/ from pinned upstream commits:
# NIST's ACVP FIPS 203 vectors (ML-KEM-768 groups only, as TSV) and the
# C2SP CCTV ML-KEM-768 files that still hold under final FIPS 203 (copied
# verbatim). Needs curl and python3. Provenance: fixtures/mlkem/README.md.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT_DIR/tests/testthat/fixtures/mlkem"
ACVP_COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
CCTV_COMMIT=f086168f404dd08d093929bc45e5c25cd1fb1a05
ACVP="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$ACVP_COMMIT/gen-val/json-files"
CCTV="https://raw.githubusercontent.com/C2SP/CCTV/$CCTV_COMMIT/ML-KEM"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/mlkem-fixtures.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

curl -fsSL "$ACVP/ML-KEM-keyGen-FIPS203/internalProjection.json" -o "$TMP/keygen.json"
curl -fsSL "$ACVP/ML-KEM-encapDecap-FIPS203/internalProjection.json" -o "$TMP/encdec.json"
curl -fsSL "$CCTV/strcmp/ML-KEM-768.txt" -o "$OUT/cctv-strcmp-768.txt"
curl -fsSL "$CCTV/unluckysample/ML-KEM-768.txt" -o "$OUT/cctv-unlucky-768.txt"
curl -fsSL "$CCTV/modulus/ML-KEM-768.txt.gz" -o "$OUT/cctv-modulus-768.txt.gz"

python3 -I - "$TMP" "$OUT" <<'PY'
import json, sys
tmp, out = sys.argv[1], sys.argv[2]

def groups(path, **want):
    for g in json.load(open(path))["testGroups"]:
        if g["parameterSet"] == "ML-KEM-768" and all(g.get(k) == v for k, v in want.items()):
            yield from g["tests"]

def write(name, cols, rows):
    with open(f"{out}/{name}", "w", newline="\n") as f:
        f.write("\t".join(cols) + "\n")
        for t in rows:
            f.write("\t".join(str(t[c]) for c in cols) + "\n")

write("acvp-keygen-768.tsv", ["tcId", "d", "z", "ek", "dk"],
      groups(f"{tmp}/keygen.json"))
write("acvp-encaps-768.tsv", ["tcId", "ek", "m", "c", "k"],
      groups(f"{tmp}/encdec.json", function="encapsulation"))
write("acvp-decaps-768.tsv", ["tcId", "dk", "c", "k", "reason"],
      groups(f"{tmp}/encdec.json", function="decapsulation"))
write("acvp-ekcheck-768.tsv", ["tcId", "ek", "testPassed", "reason"],
      groups(f"{tmp}/encdec.json", function="encapsulationKeyCheck"))
write("acvp-dkcheck-768.tsv", ["tcId", "dk", "testPassed", "reason"],
      groups(f"{tmp}/encdec.json", function="decapsulationKeyCheck"))
PY
ls -l "$OUT"
