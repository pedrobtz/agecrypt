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

    echo "::group::Install agecrypt"
    R CMD INSTALL --preclean .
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
    ;;
  *)
    echo "no per-OS checks for $os"
    ;;
esac
