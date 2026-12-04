#!/usr/bin/env bash
# Per-OS checks for r-actions platforms.yml: bash tools/ci/platform.sh <os>.
set -euo pipefail
os="${1:?usage: platform.sh <macos|windows|ubuntu>}"

case "$os" in
  ubuntu)
    echo "::group::Install the reference age CLI"
    sudo apt-get update -qq
    sudo apt-get install -y -qq age
    age --version
    echo "::endgroup::"

    # src/mlkem/ is vendored unmodified; PROVENANCE pins every byte.
    echo "::group::Vendored mlkem-native matches PROVENANCE"
    bash tools/verify-vendored-mlkem.sh
    echo "::endgroup::"

    echo "::group::Install agecrypt"
    R CMD INSTALL --preclean .
    echo "::endgroup::"

    # CRAN refuses compiled code that can end R or write past its console,
    # vendored code included. The install leaves its objects in src/.
    echo "::group::No forbidden symbols in the compiled objects"
    bad="$(find src -name '*.o' -exec nm -u {} + |
      awk '{print $NF}' | sed 's/@.*//' |
      grep -Ex '_?(exit|_exit|_Exit|abort|printf|vprintf|puts|putchar|fprintf|vfprintf|fputs|fputc|fwrite|perror|rand|srand|random|srandom|stdout|stderr)' |
      sort -u || true)"
    if [ -n "$bad" ]; then
      echo "forbidden symbols: $bad" >&2
      exit 1
    fi
    find src -name '*.o' | wc -l | xargs echo "objects scanned:"
    echo "::endgroup::"

    # Reference age must read the ciphertext and key files agecrypt writes.
    # AGECRYPT_INTEROP_LIVE=true makes a missing CLI fail instead of skip.
    echo "::group::Reference age reads agecrypt output"
    AGECRYPT_INTEROP_LIVE=true Rscript -e '
      library(testthat); library(agecrypt)
      res <- as.data.frame(test_file(
        "tests/testthat/test-interop-live.R",
        reporter = "summary", package = "agecrypt", load_package = "installed"
      ))
      stopifnot(sum(res$failed) == 0, !any(res$error), sum(res$skipped) == 0)
    '
    echo "::endgroup::"

    # The whole suite in a random order (#66), as `devtools::test(shuffle =
    # TRUE)` runs it locally. testthat shuffles with sample(), so the printed
    # seed replays a failing order: AGECRYPT_SHUFFLE_SEED=<seed>.
    echo "::group::Whole suite, shuffled"
    NOT_CRAN=true Rscript -e '
      library(testthat); library(agecrypt)
      seed <- Sys.getenv("AGECRYPT_SHUFFLE_SEED")
      seed <- if (nzchar(seed)) as.integer(seed) else sample.int(1e6, 1L)
      cat("shuffle seed:", seed, "\n")
      set.seed(seed)
      res <- as.data.frame(test_dir(
        "tests/testthat",
        reporter = "summary", package = "agecrypt", load_package = "installed",
        shuffle = TRUE, stop_on_failure = FALSE
      ))
      cat("expectations:", sum(res$nb), "\n")
      stopifnot(sum(res$nb) > 1000, sum(res$failed) == 0, !any(res$error))
    '
    echo "::endgroup::"
    ;;
  *)
    echo "no per-OS checks for $os"
    ;;
esac
