# Helpers for test-testkit.R.

# Base R has `%||%` only from 4.4.0; the package supports R >= 3.5.0 (#56).
`%||%` <- function(x, y) if (is.null(x)) y else x

testkit_dir <- test_path("fixtures", "testkit")
testkit_body <- function(v) {
  body <- v$body
  if (identical(v$meta$compressed, "zlib")) {
    body <- memDecompress(body, type = "gzip")
  }
  body
}
testkit_decrypt <- function(v) {
  body <- testkit_body(v)
  if (!is.null(v$meta$passphrase)) {
    # One passphrase per call: try each, as a multi-passphrase caller would.
    last <- NULL
    for (pw in v$meta$passphrase) {
      res <- tryCatch(
        age_decrypt_raw_passphrase(body, passphrase = pw),
        age_error = function(e) e
      )
      if (!inherits(res, "condition")) {
        return(res)
      }
      last <- res
    }
    stop(last)
  }
  ids <- v$meta$identity %||% character()
  ids <- ids[!startsWith(ids, "AGE-SECRET-KEY-PQ-")]
  if (length(ids) == 0L) {
    # vectors such as `empty` name no identity; any identity must fail
    return(age_decrypt_raw(body, identities = age_keygen()))
  }
  age_decrypt_raw(body, identities = ids)
}
sha256_hex <- function(x) paste0(openssl::sha256(x))
