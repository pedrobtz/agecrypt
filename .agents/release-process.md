# Release process

Use this checklist for a CRAN-facing release. Routine development does not need
every release-only check.

## 1. Confirm release metadata

- Update `DESCRIPTION` version and metadata as appropriate.
- Add user-facing changes to `NEWS.md`; do not add bullets for internal
  refactors or small documentation-only edits.
- Update `cran-comments.md` with the current submission status, environments,
  and check results.
- Verify `LICENSE`, `LICENSE.md`, and `inst/COPYRIGHTS`.
- If vendored sources changed, complete
  [vendoring-agec.md](vendoring-agec.md) first and record both the upstream base
  and immutable vendor snapshot.

## 2. Regenerate derived package files

```sh
air format .
Rscript -e 'devtools::document()'
```

Review changes to `NAMESPACE` and `man/`. If public documentation topics changed,
also check the pkgdown reference index:

```sh
Rscript -e 'pkgdown::check_pkgdown()'
```

## 3. Run local verification

```sh
Rscript -e 'pkgbuild::compile_dll()'
Rscript -e 'devtools::test()'
Rscript -e 'devtools::check()'
```

Investigate every error, warning, note, sanitizer diagnostic, or unexpected
skip. Record justified CRAN notes in `cran-comments.md`.

For protocol-facing or native parser changes, also follow the vector,
interoperability, and fuzzing checks in [testing.md](testing.md).

## 4. Run CRAN-specific extra checks

After `devtools::check()` is clean, run the repository's CRAN extra-check
workflow. Review at least:

- `DESCRIPTION` fields and spelling;
- URLs and third-party provenance;
- examples and package documentation;
- compiled-code portability and prohibited calls;
- bundled-source licensing and copyright notices;
- file writes, temporary files, and user-library behavior.

The r-actions `--as-cran` R CMD check is the pre-submission check and replaces
win-builder, the macOS builder and R-hub. A full run (`full-ci` label on the
release pull request, or `gh workflow run R-CMD-check.yaml --ref main`) covers
Windows, macOS and Ubuntu devel/release/oldrel, plus the R-hub-style
containers. List those CI legs as the test environments in `cran-comments.md`.

## 5. Review generated and bundled artifacts

- Confirm committed interoperability fixtures are intentional and contain no
  real secrets.
- Regenerate fixtures only when the reference outputs themselves need updating.
- Confirm the C2SP fixture provenance remains accurate in `inst/COPYRIGHTS`.
- Ensure compiled objects, shared libraries, fuzz corpora, and crash reproducers
  are not included in the source package.
- Build from a clean source tree when performing the final release check.

## 6. Final review

- Re-read root [`AGENTS.md`](../AGENTS.md) and this checklist for drift.
- Confirm CI is green on the release commit.
- Check that `cran-comments.md` matches the final check output.
- Inspect the source-package contents before submission.

Release issue creation and repository publication are separate actions. Perform
them only when explicitly requested.

## 7. Submit and close out

- Submit with `devtools::submit_cran()`. It writes `CRAN-SUBMISSION`, which
  records the version and the submitted commit.
- Commit `CRAN-SUBMISSION` and merge it to `main` through a pull request. The
  push runs `cran-release.yaml`: it tags the submitted commit with the bare
  version (`0.1.2`, not `v0.1.2`), publishes the GitHub release from
  `NEWS.md`, and opens the `post-release-<version>` pull request with the
  `.9000` bump. A resubmission rewrites `CRAN-SUBMISSION`; committing it moves
  the tag.
- Merge the bump pull request only after CRAN publishes the version, then run
  `pkg-post-cran` to close the version issue, open the next one, move the
  board card and open the six-week reminder.
