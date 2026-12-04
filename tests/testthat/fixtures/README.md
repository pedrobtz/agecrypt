# Test fixtures — provenance

## `testkit/`

The **complete** C2SP CCTV age testkit, copied unmodified from `age/testdata`
at commit `1e3d2860d46e94e777e1b17c7a6f2436387e3ecc` (`fuzz.yaml` also
seeds its corpus from these files):

- <https://age-encryption.org/testkit>
- <https://github.com/C2SP/CCTV/tree/main/age>

Each file is a `key: value` metadata header, a blank line, then the
ciphertext body, possibly zlib-compressed. `test-testkit.R` runs every vector
and compares the outcome and payload hash it states. To update, copy
`age/testdata` from a newer commit and update the hash here and in
`inst/COPYRIGHTS`.

Licence: the CCTV vectors are Copyright (c) 2022 The age Authors and are
available under your choice of Zero-Clause BSD, CC0 1.0, or the Unlicense — see
the upstream `age/README.md`. Their redistribution here is compatible with this
package's licensing (see `inst/COPYRIGHTS`).

## `interop/`

Ciphertexts and a throwaway key file generated locally with the **reference age
implementation** (FiloSottile/age v1.3.1,
<https://github.com/FiloSottile/age>). `test-interop-fixtures.R` uses them to
confirm that this package decrypts files produced by an independent
implementation (binary, ASCII-armored, and a sub-probe-size payload). `key.txt`
is a disposable identity created only for these tests and protects nothing.
`key.pub` is its recipient as `age-keygen -y key.txt` derives it, the oracle for
`age_pubkey()`.

`sweep/` holds reference-age ciphertexts of `strrep("A", n)` for `n` in
`{0, 5, 34, 35, 100, 8000, 8192, 70000, 73728}`, both binary
(`size-<n>-bin.age`) and ASCII-armored (`size-<n>-arm.age`), to the same
`key.txt` recipient: 18 files. The sizes straddle the 35-byte armor-detection
probe, the 8 KiB output buffer and the 64 KiB STREAM chunk boundary (70000
spans two chunks; 73728 makes the last chunk decrypt to exactly 8 KiB). The payload is reconstructed from the file name, so only the
ciphertext is committed.

These files are checked in and **the reference `age` binary is only used to
create them, never at test time** — the suite runs entirely offline, which is
required on CRAN check machines. Regenerate (or refresh against a newer `age`)
with `tools/gen-interop-fixtures.R`, which also asserts the reverse direction —
that reference `age` decrypts ciphertext this package produces — as a one-time
offline check that cannot be captured as a static fixture.

## `mlkem/`

ML-KEM-768 known answers for the vendored mlkem-native, used by
`test-mlkem.R`. `tools/gen-mlkem-fixtures.sh` regenerates every file from the
pinned commits below.

- `acvp-*.tsv`: NIST's ACVP vectors for final FIPS 203
  (`usnistgov/ACVP-Server`, `gen-val/json-files`, commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`), the `ML-KEM-768` groups of
  `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`
  (`internalProjection.json`), one test per row with hex fields: key
  generation from `d` and `z` (25), encapsulation with given `m` (25),
  decapsulation of valid and modified ciphertexts (10), and the
  encapsulation- and decapsulation-key checks (10 each). A work of the
  United States government.
- `cctv-strcmp-768.txt`, `cctv-unlucky-768.txt`, `cctv-modulus-768.txt.gz`:
  copied unmodified from C2SP CCTV (`ML-KEM/`, commit
  `f086168f404dd08d093929bc45e5c25cd1fb1a05`), CC0 1.0. These vectors target
  the FIPS 203 draft. Only their encapsulation, decapsulation and modulus
  answers are used, which the final standard did not change; their `d` and
  `z` are not used, because final key generation hashes `d || k` where the
  draft hashed `d`. For the same reason CCTV's accumulated hashes are not
  used; `test-mlkem.R` takes the accumulated hashes for final FIPS 203 from
  Go's `crypto/mlkem` tests (`TestAccumulated`).
