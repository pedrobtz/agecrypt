# CLAUDE.md

<!-- markdownlint-disable-next-line MD013 -->
This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Shared conventions

<!-- r-skills: shared-rules -->

The portfolio's shared rules (`workflow`, `r-package`, `ci`, `native-code`,
`correctness`, `assurance`) come from the
[r-skills](https://github.com/pedrobtz/r-skills) plugin's `rules/`, loaded at
session start because of the marker above. Never copy them here. Where this
file and a shared rule disagree, this file wins for this package. Cloud
sessions do not load the plugin and run without them.

## What this is

`agecrypt` is an R package implementing the
[age v1 file-encryption format](https://age-encryption.org/v1) through a
vendored copy of the 0BSD C implementation
[`agec`](https://git.sr.ht/~min/agec). It encrypts and decrypts raw vectors,
strings and files for X25519 recipients or with a scrypt passphrase, with
optional ASCII armor. It has no external C library dependencies, draws
randomness from the operating system, and interoperates with the reference
`age` implementation. Hard R dependencies are zero; `askpass` is optional and
used only for secure interactive prompting.

SSH keys, plugins and hardware recipients require native stanza support and
are intentionally out of scope. Do not add them as superficial R glue.
Software post-quantum (`mlkem768x25519`) recipients are planned natively for
0.2.0 ([ADR 003](.agents/decisions/003-post-quantum-recipients.md), accepted). The full out-of-scope list is in
[package-design.md](.agents/package-design.md#out-of-scope).

The detailed agent documentation is indexed in
[`.agents/README.md`](.agents/README.md) and outranks this file:

- [Architecture](.agents/architecture.md)
- [Package design](.agents/package-design.md)
- [Roadmap](.agents/roadmap.md)
- [Development conventions](.agents/conventions.md)
- [Testing](.agents/testing.md)
- [Assurance](.agents/assurance.md)
- [Release process](.agents/release-process.md)
- [Vendoring agec](.agents/vendoring-agec.md)
- [Vendoring mlkem-native](.agents/vendoring-mlkem.md)
- [Architecture decisions](.agents/decisions/README.md)

Treat these documents and [`inst/COPYRIGHTS`](inst/COPYRIGHTS) as sources of
truth. Update them when a change makes them inaccurate. Inspect the worktree
before editing and preserve unrelated user changes
([conventions.md](.agents/conventions.md#working-tree-discipline)).

`AGENTS.md` carries the same package instructions for other coding agents.
Keep the package-specific facts in the two files consistent.

## Current state

Verified 2026-12-04: 0.1.1 is on CRAN, published 2026-10-21, tagged `0.1.1`
with a GitHub release. `main` carries `Version: 0.1.2`, ready to submit.
Planned for 0.2.0: post-quantum recipients, staged in
[roadmap.md](.agents/roadmap.md). Planned later: encrypted R-object helpers, R
connection streaming and an `age_version()` introspection function
([package-design.md](.agents/package-design.md#planned-work)).

## Versions and dependents

The current version's parent issue is
[`#32`](https://github.com/pedrobtz/agecrypt/issues/32) for `v0.1.2`; the
next is [`#81`](https://github.com/pedrobtz/agecrypt/issues/81) for `v0.2.0`. Sibling
packages that depend on this one: none recorded.

## Commands

Beyond the shared `devtools` commands:

```sh
Rscript -e 'pkgbuild::compile_dll()'              # rebuild src/ only
Rscript tools/gen-interop-fixtures.R              # regenerate interop fixtures
Rscript fuzz/gen-corpus.R                         # local fuzz corpus
fuzz/build.sh                                     # fuzz targets, ASan+UBSan
tools/update-vendored-agec.sh <ref> <full-sha>    # re-vendor agec
tools/update-vendored-mlkem.sh <tag> <full-sha>   # re-vendor mlkem-native
tools/verify-vendored-mlkem.sh                    # src/mlkem matches PROVENANCE
tools/gen-mlkem-fixtures.sh                       # regenerate ML-KEM vectors
```

Regenerate the committed interoperability fixtures only when intentionally
updating them; the command requires `age` or `rage` on `PATH`.
`fuzz/gen-corpus.R` needs `dev/agec` and an installed package; see
[`fuzz/README.md`](fuzz/README.md).

## Architecture

`R/` is organised by I/O shape (`raw.R`, `text.R`, `file.R`, `passphrase.R`,
`identity.R`, `recipients.R`, `conditions.R`). `src/binding.c` holds the
`.Call` entry points registered in `src/init.c`, which call the package-owned
library core extracted from agec's CLI (`src/agec/agecore.c`). Raw-vector
operations go through negative virtual file descriptors in `src/memio.c`;
file operations stream real descriptors in 64 KiB chunks through
`src/fileio.c`. `src/platform.c` replaces upstream's randomness.
`src/mlkem768.c` builds the vendored mlkem-native as one object, configured
by `src/mlkem_config.h`; for now only test-only `age_c_mlkem768_*` entry
points call it.
[architecture.md](.agents/architecture.md) has the details, the list of
package-owned files and the Makevars layout.

## Invariants that are easy to break

- Use age terminology and prefix public functions with `age_`.
- Keep recipient and passphrase APIs as separate functions.
- Raw APIs return raw vectors, including armored ciphertext.
- File APIs stream through native file descriptors; do not load whole files
  into R vectors.
- Every native entry point returns `(status, payload)`. C must clean up and
  return an error suffix; it must not call `Rf_error()` mid-operation.
- Keep native error suffixes aligned with the `age_error_*` R condition
  classes.
- The backend is not reentrant. Run it on R's main thread, one operation at a
  time.
- Keep identity secrets in opaque, scrubbed native allocations. Do not print,
  coerce, or expose secret bytes. Key files are read and scrubbed in C:
  reading them in R interns the secret lines in R's global string cache.
- Never silently overwrite files or remove input/output collision checks.
- Use operating-system CSPRNGs only. Compiled code must not call `exit()` or
  `abort()` or write to standard streams.
- The reference `age` or `rage` CLI is a test oracle, never a runtime backend.
- `src/Makevars` and `src/Makevars.win` list objects explicitly. Update both
  when compiled files change: their `clean` targets remove `$(OBJECTS)`, so a
  stale list leaks object files into the source tarball. Keep
  `all: $(SHLIB)` as the first rule, or `clean` becomes make's default goal,
  and preserve `-iquote` so agec's `io.h` does not shadow the Windows system
  header.

## Testing

- **Oracles.** The complete C2SP CCTV age testkit in
  `tests/testthat/fixtures/testkit/` (`test-testkit.R`), and fixtures
  produced by the reference
  `age`/`rage` CLI in `tests/testthat/fixtures/interop/`, which give
  reference-to-R coverage without a CLI at test time. The other direction,
  reference `age` reading what agecrypt writes, is `test-interop-live.R`: it
  skips without `age` on `PATH`, and the `platforms` job installs it and sets
  `AGECRYPT_INTEROP_LIVE=true` so it cannot skip there. Passphrase
  interoperability relies on the C2SP scrypt vectors, because the reference
  CLI reads passphrases from a TTY. ML-KEM-768 is held to NIST's ACVP FIPS
  203 vectors, the CCTV strcmp, unlucky and modulus vectors and Go's
  accumulated hashes (`test-mlkem.R`); CCTV's ML-KEM keygen vectors predate
  the final standard and are not used.
- `tests/testthat/helper-age.R` provides `new_pair()` (a fresh identity and
  its recipient) and `read_vector()` (parses a CCTV-style fixture).
- `test-binding-hardening.R` calls the registered native symbols directly:
  C must never crash, leak or reach undefined behaviour on bad input, with
  the R layer as defence in depth only.
- For native changes, cover boundary sizes, authentication failures, cleanup
  paths, vectors, interoperability and fuzzing as applicable. The required
  behaviour matrix is in
  [testing.md](.agents/testing.md#required-behavior-matrix).

## Continuous integration

- `R-CMD-check.yaml` calls r-actions' `r-cmd-check.yml@v1`;
  `native-checks.yaml` calls `sanitizers`, `valgrind`, `lto`, `gctorture`,
  `rchk`, `analyzers` and `cran-special`; `coverage.yaml` calls
  `coverage.yml`, pinned to a commit; `cran-release.yaml` calls
  `cran-release.yml`, pinned to a commit. Committing `CRAN-SUBMISSION` to
  `main` tags the release, publishes the GitHub release and opens the
  `.9000` bump pull request.
- Both callers pass `profile: auto`: quick on pull requests, full with the
  `full-ci` label, on the weekly Saturday schedule and on dispatch. They have
  no `push:` trigger. ASan and valgrind run only in the full profile, so a
  native change takes `full-ci`. gctorture is the exception: every pull
  request, `full-ci` included, runs its wide quick step under a 10-minute
  budget, and step 100 runs weekly and on dispatch, with one `gctorture`
  issue while the schedule is red.
- `platforms.yaml` calls r-actions' `platforms.yml` on Ubuntu only; its
  `tools/ci/platform.sh` installs reference `age` and runs
  `test-interop-live.R`. `alloc-failure.yaml` calls `alloc-failure.yml`
  weekly and on dispatch, failing each allocation of
  `tools/alloc-exercise.R` in turn.
- `fuzz.yaml` is the package's own: libFuzzer under ASan+UBSan over the two
  decrypt targets, seeded from the committed testkit, 120 s on pull requests
  that touch `src/`, `fuzz/` or the testkit, 900 s weekly. It gates with a
  `paths` filter rather than `changes.yml`.
- `pkgdown.yaml` is r-lib's example workflow, not an r-actions caller.
- Valgrind runs without suppressions; a future one may cover only a
  third-party library loaded by the suite, never agecrypt's own code.
- `assurance.yaml` calls r-actions' `assurance.yml`, which holds
  [`.agents/assurance.md`](.agents/assurance.md) to the shared standard. Every
  open gap there has an `assurance` issue.

## Vendored native code

Most files under `src/agec/` are upstream agec sources (0BSD), including the
transitive third-party code in `src/agec/crypto/`. Do not edit them
opportunistically. Put upstreamable fixes on `fix/*` branches in
[`pedrobtz/agec`](https://github.com/pedrobtz/agec), import an immutable
`vendor-YYYY-MM-DD` tag, and record all provenance and `[package-only]`
changes in `inst/COPYRIGHTS`. The current snapshot is `vendor-2026-12-03.2`
on SourceHut 1.0.0; the update procedure is in
[vendoring-agec.md](.agents/vendoring-agec.md).

`src/mlkem/` is mlkem-native v2.1.0 (Apache-2.0 OR ISC OR MIT), portable C
and FIPS 202 only, vendored unmodified: `tools/verify-vendored-mlkem.sh`
checks it against `src/mlkem/PROVENANCE`. Build options go in
`src/mlkem_config.h`, fixes upstream. See
[vendoring-mlkem.md](.agents/vendoring-mlkem.md).
