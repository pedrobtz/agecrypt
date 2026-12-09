# Vendoring mlkem-native

`src/mlkem/` holds the ML-KEM-768 implementation behind age's post-quantum
`mlkem768x25519` recipients ([ADR 003](decisions/003-post-quantum-recipients.md),
[roadmap](roadmap.md#stage-1--ml-kem-768-backend)). It comes from
[mlkem-native](https://github.com/pq-code-package/mlkem-native) (Apache-2.0
OR ISC OR MIT), part of the Linux Foundation's Post-Quantum Cryptography
Alliance. Its C is portable C90, its FIPS 202 (SHA-3) code is included, and
upstream proves memory and type safety of the C code with CBMC.

## Current snapshot

```text
Repository:  https://github.com/pq-code-package/mlkem-native
Tag:         v2.1.0 (2026-11-26)
Commit:      4d69d6b0358e678e3a694ea1bb8404a41770f68e
```

[`inst/COPYRIGHTS`](../inst/COPYRIGHTS) records the same, and
`src/mlkem/PROVENANCE` lists every vendored file with its SHA-256.

## What is vendored, and what is ours

Vendored, unmodified, from upstream's `mlkem/` directory:

- `mlkem_native.c` (upstream's single-file "monolithic" build, which
  includes every other `.c`) and `mlkem_native.h` (the API);
- `src/*.c`, `src/*.h`, `src/zetas.inc`, `src/fips202/*.{c,h}`;
- upstream's `LICENSE`.

Not vendored: `src/native/` and `src/fips202/native/` (the AArch64, x86-64,
RISC-V and PowerPC backends), `mlkem_native_asm.S`, and upstream's default
`mlkem_native_config.h`.

Package-owned:

- `src/mlkem_config.h`: the build configuration, included by mlkem-native
  through `MLK_CONFIG_FILE`. ML-KEM-768 only, every symbol prefixed
  `agecrypt_mlkem768_`, randomness from `randombuf()` in `src/platform.c`.
  No native backend. Inline assembly is left on: it is the one-line barrier
  that keeps constant-time selection and zeroization from being optimised
  away under gcc and clang, and without it upstream refuses to build.
- `src/mlkem768.c`: compiles `mlkem_native.c` as one object, plus the
  test-only accumulated check.
- `src/mlkem.h`: what the rest of the package includes to call the API.
- `src/Makevars`, `src/Makevars.win`: list `mlkem768.o` and add
  `-iquote .`, so mlkem-native finds `mlkem_config.h` by name.

There are no local patches. A change mlkem-native needs goes upstream;
anything agecrypt-specific belongs in `src/mlkem_config.h`.

## Update procedure

1. Pick a release tag. Read its release notes for API or configuration
   changes: diff upstream's `mlkem/mlkem_native_config.h` and
   `mlkem/mlkem_native.h` between the two tags.
2. Import it. The script replaces `src/mlkem/` and writes `PROVENANCE`:

   ```sh
   tools/update-vendored-mlkem.sh <tag> <full-commit-sha>
   tools/verify-vendored-mlkem.sh
   ```

3. Update `src/mlkem_config.h` if an option was renamed or added, and the
   tag and commit here and in `inst/COPYRIGHTS`.
4. Rebuild and run the known-answer tests, then the whole suite:

   ```sh
   Rscript -e 'pkgbuild::compile_dll()'
   Rscript -e 'devtools::test(filter = "mlkem|binding-hardening")'
   ```

5. Check that no forbidden symbol came in (CRAN refuses `printf`, `abort`,
   `exit`, standard streams and system RNGs in compiled code):

   ```sh
   nm -u src/mlkem768.o
   ```

   Today it lists only `memcpy`, `bzero`/`memset`, stack-protector symbols
   and `randombuf`. `R CMD check` reports the forbidden ones too, on every
   CI leg.
6. Open the pull request with the `full-ci` label: the sanitizers, valgrind
   and the other native checks run only in the full profile.

## Test oracles

`tests/testthat/test-mlkem.R` holds the library to final FIPS 203. The
fixtures and their provenance are in `tests/testthat/fixtures/README.md`;
`tools/gen-mlkem-fixtures.sh` regenerates them.

- NIST ACVP vectors: key generation, encapsulation, decapsulation of valid
  and modified ciphertexts, and both key checks, byte for byte.
- C2SP CCTV `strcmp`, `unluckysample` and `modulus` vectors.
- Go's `crypto/mlkem` accumulated test: 100 and 10 000 seeded key
  generations, encapsulations and decapsulations hashed with SHAKE-128.

C2SP CCTV's ML-KEM key-generation and accumulated values are **not** used:
they predate final FIPS 203, whose key generation hashes `d || k` where the
draft hashed `d`. Their encapsulation and decapsulation answers did not
change and are used.
