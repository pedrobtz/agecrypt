## Resubmission

The pretest could not reach https://age-encryption.org/v1 (connection
reset). That address only redirects to the age specification on GitHub, so
DESCRIPTION, the package help page and README now link the specification
directly: https://github.com/C2SP/C2SP/blob/main/age.md

## Submission notes

This is an update of agecrypt 0.1.1 (published 2026-10-21) that fixes two
defects found by running the complete C2SP age test suite and a critical
review against it:

* Decrypting a malformed or truncated ASCII-armored file could crash R with an
  out-of-bounds read in the vendored armor reader. 0.1.1 is affected. It now
  fails with a classed R error.
* Encryption de-armored plaintext that was itself an armored age file, so a
  round trip returned different bytes. Encryption is now byte-transparent.

It also reads armor as the age specification allows (CRLF line endings,
surrounding whitespace bounded as the reference implementation bounds it, no
final newline), no longer quotes an unrecognised identity string, which may be
a secret key, in its error message, allocates the identity object
before any secret key is parsed, so an allocation failure in R cannot leave
key material unscrubbed, and scrubs the old copy whenever an internal buffer
holding keys or plaintext grows.

The vendored 'agec' C library carries these fixes; provenance and all local
changes are recorded in inst/COPYRIGHTS.

## Test environments

* local: macOS 15.7 (x86_64), R 4.6.2
* GitHub Actions (`R CMD check --as-cran`): macOS, Windows and Ubuntu
  (R release), Windows (R-devel), Ubuntu (R oldrel-1)
* GitHub Actions R-devel containers: clang23, ubuntu-clang, ubuntu-gcc16
  (with CRAN's `-std=gnu23 -pedantic`), and a check without Suggests
* clang and gcc UBSan, clang-asan and gcc-asan, valgrind, gctorture, rchk,
  LTO, gcc `-fanalyzer`
* CRAN's additional checks: rcnst, rlibro, vnu

## R CMD check results

0 errors | 0 warnings | 0 notes

## Reverse dependencies

There are no reverse dependencies.
