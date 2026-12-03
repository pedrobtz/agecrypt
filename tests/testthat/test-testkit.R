# The complete C2SP CCTV age testkit (fixtures/testkit/, all vectors at a
# pinned commit; see fixtures/README.md). Every vector states its expected
# outcome; this compares agecrypt against all of them.
#
# Mapping onto agecrypt's API:
# - `success`: decrypts, and the plaintext's SHA-256 equals `payload`.
# - every failure kind (`header`, `armor`, `payload`, `HMAC`, `no match`):
#   raises age_error_decrypt. agecrypt is all-or-nothing, so a `payload
#   failure` releases no plaintext at all, which the testkit permits.
# - post-quantum hybrid identities (`AGE-SECRET-KEY-PQ-1`) are out of scope:
#   parsing one raises age_error_identity. A vector that also names an X25519
#   identity is run with those alone, and must then either fail with
#   age_error_decrypt or decrypt to the expected payload.

test_that("the testkit is complete and every vector has an expectation", {
  files <- list.files(testkit_dir)
  expect_gte(length(files), 143L)
  kinds <- c(
    "success",
    "no match",
    "HMAC failure",
    "header failure",
    "payload failure",
    "armor failure"
  )
  for (f in files) {
    v <- read_vector(file.path(testkit_dir, f))
    expect_true(v$meta$expect %in% kinds, info = f)
  }
})

test_that("agecrypt matches every X25519 and scrypt testkit vector", {
  skip_if_not_installed("openssl")
  n <- 0L
  for (f in list.files(testkit_dir)) {
    v <- read_vector(file.path(testkit_dir, f))
    ids <- v$meta$identity %||% character()
    if (any(startsWith(ids, "AGE-SECRET-KEY-PQ-"))) {
      next # covered by the hybrid test below
    }
    n <- n + 1L
    if (identical(v$meta$expect, "success")) {
      got <- testkit_decrypt(v)
      expect_identical(sha256_hex(got), v$meta$payload, info = f)
    } else {
      expect_error(
        testkit_decrypt(v),
        class = "age_error_decrypt",
        info = paste(f, "expects", v$meta$expect)
      )
    }
  }
  expect_gte(n, 120L)
})

test_that("hybrid vectors: PQ identities are refused, X25519 ones still hold", {
  skip_if_not_installed("openssl")
  for (f in list.files(testkit_dir)) {
    v <- read_vector(file.path(testkit_dir, f))
    ids <- v$meta$identity %||% character()
    pq <- startsWith(ids, "AGE-SECRET-KEY-PQ-")
    if (!any(pq)) {
      next
    }
    expect_error(age_identity(ids[pq]), class = "age_error_identity", info = f)
    if (any(!pq)) {
      res <- tryCatch(testkit_decrypt(v), age_error = function(e) e)
      if (inherits(res, "condition")) {
        expect_s3_class(res, "age_error_decrypt")
      } else {
        expect_identical(v$meta$expect, "success", info = f)
        expect_identical(sha256_hex(res), v$meta$payload, info = f)
      }
    }
  }
})
