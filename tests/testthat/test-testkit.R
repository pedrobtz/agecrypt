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
        expect_true(inherits(res, "age_error_decrypt"), info = f)
      } else {
        expect_identical(v$meta$expect, "success", info = f)
        expect_identical(sha256_hex(res), v$meta$payload, info = f)
      }
    }
  }
})

test_that("the base-R SHA-256 fallback is right", {
  # sha256_hex() uses it below R 4.5.0, so the payload oracle never skips
  # (#66). FIPS 180-2 vectors, then agreement with tools::sha256sum().
  expect_identical(
    sha256_r(raw(0)),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  )
  expect_identical(
    sha256_r(charToRaw("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  )
  expect_identical(
    sha256_r(charToRaw(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    )),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
  )
  skip_if_not(has_tools_sha256(), "tools::sha256sum() needs R >= 4.5.0")
  withr::local_seed(66)
  for (n in c(1L, 55L, 56L, 63L, 64L, 65L, 128L, 500L)) {
    x <- as.raw(sample(0:255, n, replace = TRUE))
    expect_identical(sha256_r(x), sha256_hex(x), info = n)
  }
})
