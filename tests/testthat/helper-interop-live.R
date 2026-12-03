# Helpers for test-interop-live.R.

skip_unless_reference_age <- function() {
  have <- nzchar(Sys.which("age")) && nzchar(Sys.which("age-keygen"))
  if (identical(Sys.getenv("AGECRYPT_INTEROP_LIVE"), "true")) {
    if (!have) {
      stop("AGECRYPT_INTEROP_LIVE=true but age/age-keygen are not on PATH")
    }
    return(invisible())
  }
  skip_on_cran()
  skip_if_not(have, "reference age not on PATH")
}
# Run the reference CLI; stop on a non-zero exit, with its stderr.
run_age <- function(cmd, args) {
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
