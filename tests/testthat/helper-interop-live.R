# Helpers for test-interop-live.R.

# The reference CLI pair on PATH, keyed by the names the tests use: `age` and
# `age-keygen`, else `rage` and `rage-keygen` (#66). NULL when neither is.
reference_age <- function() {
  for (pair in list(c("age", "age-keygen"), c("rage", "rage-keygen"))) {
    if (all(nzchar(Sys.which(pair)))) {
      return(stats::setNames(pair, c("age", "age-keygen")))
    }
  }
  NULL
}

skip_unless_reference_age <- function() {
  have <- !is.null(reference_age())
  if (identical(Sys.getenv("AGECRYPT_INTEROP_LIVE"), "true")) {
    if (!have) {
      stop(
        "AGECRYPT_INTEROP_LIVE=true but neither age/age-keygen nor ",
        "rage/rage-keygen is on PATH"
      )
    }
    return(invisible())
  }
  skip_on_cran()
  skip_if_not(have, "reference age or rage not on PATH")
}

# Run the reference CLI; stop on a non-zero exit, with its stderr.
run_age <- function(cmd, args) {
  cmd <- reference_age()[[cmd]]
  err <- withr::local_tempfile()
  out <- suppressWarnings(
    system2(Sys.which(cmd), args, stdout = TRUE, stderr = err)
  )
  st <- attr(out, "status")
  if (!is.null(st) && st != 0L) {
    stop(sprintf(
      "%s %s failed (exit %s): %s",
      cmd,
      paste(args, collapse = " "),
      st,
      paste(readLines(err), collapse = "\n")
    ))
  }
  out
}

# Decrypt `ct` (raw) with reference age and the key file `key`; raw plaintext.
age_decrypts <- function(ct, key) {
  cf <- withr::local_tempfile()
  pf <- withr::local_tempfile()
  writeBin(ct, cf)
  run_age("age", c("-d", "-i", shQuote(key), "-o", shQuote(pf), shQuote(cf)))
  readBin(pf, "raw", file.size(pf) + 1)
}

interop_key <- test_path("fixtures", "interop", "key.txt")
