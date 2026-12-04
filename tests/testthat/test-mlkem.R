# The vendored mlkem-native ML-KEM-768 (src/mlkem/, built by src/mlkem768.c)
# against known answers, through the test-only entry points in src/binding.c.
#
# Oracles, all for final FIPS 203 (provenance in fixtures/mlkem/README.md):
# - NIST ACVP vectors: key generation, encapsulation, decapsulation
#   (including modified ciphertexts) and both key checks.
# - C2SP CCTV vectors whose answers did not change between the FIPS 203
#   draft and the final standard: strcmp, unlucky sampling, modulus.
#   CCTV's key-generation and accumulated values follow the draft and are
#   not used.
# - Go's crypto/mlkem accumulated test: 10 000 seeded key generations,
#   encapsulations and decapsulations hashed with SHAKE-128.

test_that("key generation matches the NIST ACVP vectors byte for byte", {
  v <- read_mlkem_tsv("acvp-keygen-768.tsv")
  expect_equal(nrow(v), 25L)
  for (i in seq_len(nrow(v))) {
    res <- mlkem_keygen(c(hex_raw(v$d[i]), hex_raw(v$z[i])))
    expect_identical(res[[1L]], "", info = v$tcId[i])
    expect_identical(res[[2L]][[1L]], hex_raw(v$ek[i]), info = v$tcId[i])
    expect_identical(res[[2L]][[2L]], hex_raw(v$dk[i]), info = v$tcId[i])
  }
})

test_that("encapsulation matches the NIST ACVP vectors byte for byte", {
  v <- read_mlkem_tsv("acvp-encaps-768.tsv")
  expect_equal(nrow(v), 25L)
  for (i in seq_len(nrow(v))) {
    res <- mlkem_encaps(hex_raw(v$ek[i]), hex_raw(v$m[i]))
    expect_identical(res[[1L]], "", info = v$tcId[i])
    expect_identical(res[[2L]][[1L]], hex_raw(v$c[i]), info = v$tcId[i])
    expect_identical(res[[2L]][[2L]], hex_raw(v$k[i]), info = v$tcId[i])
  }
})

test_that("decapsulation gives the ACVP key, implicit rejection included", {
  v <- read_mlkem_tsv("acvp-decaps-768.tsv")
  expect_setequal(v$reason, c("valid decapsulation", "modified ciphertext"))
  for (i in seq_len(nrow(v))) {
    res <- mlkem_decaps(hex_raw(v$dk[i]), hex_raw(v$c[i]))
    expect_identical(res[[1L]], "", info = v$tcId[i])
    expect_identical(res[[2L]], hex_raw(v$k[i]), info = v$tcId[i])
  }
})

test_that("encapsulation refuses the ACVP keys that fail the modulus check", {
  v <- read_mlkem_tsv("acvp-ekcheck-768.tsv")
  expect_true(any(v$testPassed == "True") && any(v$testPassed == "False"))
  m <- as.raw(seq_len(32L))
  for (i in seq_len(nrow(v))) {
    res <- mlkem_encaps(hex_raw(v$ek[i]), m)
    want <- if (v$testPassed[i] == "True") "" else "recipient"
    expect_identical(res[[1L]], want, info = v$tcId[i])
  }
})

test_that("decapsulation refuses the ACVP keys whose H(ek) was modified", {
  v <- read_mlkem_tsv("acvp-dkcheck-768.tsv")
  expect_true(any(v$testPassed == "True") && any(v$testPassed == "False"))
  ct <- raw(1088L)
  for (i in seq_len(nrow(v))) {
    res <- mlkem_decaps(hex_raw(v$dk[i]), ct)
    if (v$testPassed[i] == "True") {
      expect_identical(res[[1L]], "", info = v$tcId[i])
      expect_length(res[[2L]], 32L)
    } else {
      expect_identical(res[[1L]], "identity", info = v$tcId[i])
      expect_type(res[[2L]], "character")
    }
  }
})

test_that("every CCTV modulus vector is refused as an encapsulation key", {
  con <- gzfile(test_path("fixtures", "mlkem", "cctv-modulus-768.txt.gz"))
  keys <- readLines(con)
  close(con)
  expect_length(keys, 780L)
  m <- raw(32L)
  status <- vapply(
    keys,
    function(k) mlkem_encaps(hex_raw(k), m)[[1L]],
    character(1),
    USE.NAMES = FALSE
  )
  expect_true(all(status == "recipient"))
})

test_that("decapsulation compares whole ciphertexts (CCTV strcmp vector)", {
  v <- read_mlkem_cctv("cctv-strcmp-768.txt")
  res <- mlkem_decaps(v$dk, v$c)
  expect_identical(res[[1L]], "")
  expect_identical(res[[2L]], v$K)
})

test_that("an unlucky encapsulation key encapsulates and decapsulates", {
  # The key needs more than 575 bytes of SHAKE-128 to sample its matrix.
  v <- read_mlkem_cctv("cctv-unlucky-768.txt")
  enc <- mlkem_encaps(v$ek, v$m)
  expect_identical(enc[[1L]], "")
  expect_identical(enc[[2L]][[1L]], v$c)
  expect_identical(enc[[2L]][[2L]], v$K)
  dec <- mlkem_decaps(v$dk, v$c)
  expect_identical(dec[[2L]], v$K)
})

test_that("10 000 seeded round trips hash to Go's accumulated value", {
  # Go 1.24+, src/crypto/mlkem/mlkem_test.go, TestAccumulated: the same
  # SHAKE-128 stream and order, so the same 32 bytes. 100 is its -short value.
  acc <- function(n) {
    res <- .Call(C_age_c_mlkem768_accumulated, n)
    expect_identical(res[[1L]], "")
    paste(as.character(res[[2L]]), collapse = "")
  }
  expect_identical(
    acc(100L),
    "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
  )
  skip_on_cran() # about 2 s
  expect_identical(
    acc(10000L),
    "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"
  )
})
