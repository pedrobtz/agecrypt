# Regression tests for the native binding hardening pass.
#
# Several of these call the registered symbols directly. That is not how the
# package is used, but the invariant is that C never crashes, leaks, or reaches
# undefined behaviour on bad input -- the R layer is defence in depth, not the
# only guard -- so the entry points are exercised without it here.

test_that("key files with many identities are read in order", {
  kf1 <- withr::local_tempfile()
  kf2 <- withr::local_tempfile()
  age_keygen(kf1)
  age_keygen(kf2)
  combined <- withr::local_tempfile()
  writeLines(c(readLines(kf1), readLines(kf2)), combined)

  keys <- age_pubkey(age_identity(combined))
  expect_length(keys, 2L)
  expect_identical(keys[1], age_pubkey(age_identity(kf1)))
  expect_identical(keys[2], age_pubkey(age_identity(kf2)))
})

test_that("inline keys and key-file paths can be mixed, keeping order", {
  kf <- withr::local_tempfile()
  age_keygen(kf)
  other <- age_keygen()
  secret <- grep("^AGE-SECRET-KEY-1", readLines(kf), value = TRUE)

  # inline first, then the same key via its file: two entries, both valid
  keys <- age_pubkey(age_identity(c(secret, kf)))
  expect_length(keys, 2L)
  expect_true(all(keys == age_pubkey(age_identity(kf))))
  expect_no_match(keys, "^$")
  expect_false(any(keys == age_pubkey(other)))
})

test_that("the C key-file reader tolerates CRLF and trailing whitespace", {
  kf <- withr::local_tempfile()
  age_keygen(kf)
  expected <- age_pubkey(age_identity(kf))

  crlf <- withr::local_tempfile()
  writeBin(
    charToRaw(paste0(paste(readLines(kf), collapse = "\r\n"), "  \r\n")),
    crlf
  )
  expect_identical(age_pubkey(age_identity(crlf)), expected)
})

test_that("the C key-file reader rejects malformed and oversized files", {
  # a line that looks like a key but does not decode
  bad <- withr::local_tempfile()
  writeLines("AGE-SECRET-KEY-1NOTAVALIDKEYNOTAVALIDKEY", bad)
  expect_error(age_identity(bad), class = "age_error_identity")

  # Refuse to slurp something enormous rather than reading it all. The valid
  # key comes first, so without the cap this file would parse successfully --
  # the error can only come from the size limit.
  kf <- withr::local_tempfile()
  age_keygen(kf)
  big <- withr::local_tempfile()
  writeLines(c(readLines(kf), strrep("#", 2e6)), big)
  expect_error(age_identity(big), class = "age_error_identity")
  expect_error(age_identity(big), "too large")
})

test_that("key-file secrets are not read into R strings", {
  # Secrets loaded from disk must stay in C: R interns every string it creates
  # in a global cache that is effectively never released, so reading a key file
  # with readLines() would leave the secret in session memory for the life of
  # the process. Lock the invariant at the only place that could regress.
  src <- paste(deparse(as_age_identity), collapse = " ")
  expect_no_match(src, "readLines")
  expect_no_match(src, "readBin")
  expect_false(exists("read_keyfile_secrets", envir = asNamespace("agecrypt")))

  # and the functional behaviour still works
  kf <- withr::local_tempfile()
  age_keygen(kf)
  expect_match(age_pubkey(age_identity(kf)), "^age1")
})

test_that("the key-file size cap sits at 1 MiB, straddled byte for byte", {
  # KEYFILE_MAX is 1024 * 1024 bytes: a file must be shorter than that. The
  # valid key comes first and the rest is a comment, so each file parses
  # unless the cap refuses it.
  kf <- withr::local_tempfile()
  age_keygen(kf)
  key <- readBin(kf, "raw", file.size(kf))
  sized_keyfile <- function(n) {
    path <- withr::local_tempfile(.local_envir = parent.frame())
    pad <- n - length(key) - 2L # "#" ... "\n"
    writeBin(
      c(key, charToRaw("#"), rep(charToRaw("x"), pad), as.raw(0x0a)),
      path
    )
    expect_identical(file.size(path), as.double(n))
    path
  }
  cap <- 1024L * 1024L
  expect_s3_class(age_identity(sized_keyfile(cap - 1L)), "age_identity")
  for (n in c(cap, cap + 1L)) {
    expect_error(
      age_identity(sized_keyfile(n)),
      class = "age_error_identity",
      info = paste("n =", n)
    )
  }
  expect_error(age_identity(sized_keyfile(cap)), "too large")
})

test_that("the scrypt work factor is bounded in C, not only in R", {
  # agec computes `1 << cost` on an int, so an out-of-range cost reaching the
  # backend is undefined behaviour. The R layer checks first; C must too.
  for (bad in list(NA_integer_, 0L, 1L, 99L, .Machine$integer.max)) {
    res <- .Call(C_age_c_encrypt_passphrase, charToRaw("x"), "pw", FALSE, bad)
    expect_identical(res[[1L]], "encrypt")
    expect_match(res[[2L]], "work factor out of range")
  }
  # 23, one past the bound, without a passphrase: the bound is checked before
  # the passphrase is read, so a bound loosened by one fails at once on the
  # NULL instead of starting an 8 GiB scrypt that hangs the suite (#64).
  res <- .Call(C_age_c_encrypt_passphrase, charToRaw("x"), NULL, FALSE, 23L)
  expect_identical(res[[1L]], "encrypt")
  expect_match(res[[2L]], "work factor out of range")
  # in-range factors still work, the lower bound included; 22 is the upper
  # bound but costs 4 GiB of scrypt memory, so it is covered by the 23 reject
  # here and the scrypt_work_factor_23 vector on decrypt
  for (ok in c(2L, 3L, 8L)) {
    res <- .Call(C_age_c_encrypt_passphrase, charToRaw("x"), "pw", FALSE, ok)
    expect_identical(res[[1L]], "", info = paste("log_n =", ok))
    expect_type(res[[2L]], "raw")
  }
})

test_that("the file passphrase entry point bounds the work factor too", {
  f <- withr::local_tempfile()
  writeBin(charToRaw("x"), f)
  res <- .Call(
    C_age_c_encrypt_path_passphrase,
    f,
    withr::local_tempfile(),
    "pw",
    FALSE,
    99L,
    FALSE
  )
  expect_identical(res[[1L]], "encrypt")
  expect_match(res[[2L]], "work factor out of range")
})

test_that("recipient parsing type-checks before allocating", {
  # STRING_ELT() on a non-character vector raises an R error; if that happened
  # after the recipient array was malloc'd, the longjmp would leak it.
  res <- .Call(C_age_c_encrypt, charToRaw("x"), 1L, FALSE)
  expect_identical(res[[1L]], "recipient")
  expect_match(res[[2L]], "character vector")

  res <- .Call(C_age_c_encrypt, charToRaw("x"), NA_character_, FALSE)
  expect_identical(res[[1L]], "recipient")

  res <- .Call(C_age_c_encrypt, charToRaw("x"), character(0), FALSE)
  expect_identical(res[[1L]], "recipient")
})

test_that("identity parsing type-checks its arguments", {
  expect_identical(.Call(C_age_c_identity_parse, 1L, TRUE)[[1L]], "identity")
  expect_identical(.Call(C_age_c_identity_parse, "x", "x")[[1L]], "identity")
  # mismatched lengths must not read past the logical vector. Two valid inline
  # keys, so the length check is the only thing that can reject them (#64).
  kf <- withr::local_tempfile()
  keys <- vapply(
    1:2,
    function(i) {
      age_keygen(kf, overwrite = TRUE)
      grep("^AGE-SECRET-KEY-1", readLines(kf), value = TRUE)
    },
    ""
  )
  ok <- .Call(C_age_c_identity_parse, keys, c(FALSE, FALSE))
  expect_identical(ok[[1L]], "") # sanity: the same keys, lengths matching
  # isfile shorter than items: without the check this reads past the vector
  # (ASan sees it); longer: without the check the call succeeds outright
  expect_identical(
    .Call(C_age_c_identity_parse, keys, FALSE)[[1L]],
    "identity"
  )
  expect_identical(
    .Call(C_age_c_identity_parse, keys[1], c(FALSE, TRUE))[[1L]],
    "identity"
  )
  expect_identical(
    .Call(C_age_c_identity_parse, character(0), logical(0))[[1L]],
    "identity"
  )
  expect_identical(
    .Call(C_age_c_identity_parse, NA_character_, FALSE)[[1L]],
    "identity"
  )
})

test_that("repeated failures do not exhaust the in-memory stream table", {
  # memtab holds only MEMFD_MAX slots. A slot leaked on an error path would
  # wedge the backend after a handful of failures, so hammer the error paths
  # and confirm the next real operation still works.
  p <- new_pair()
  ct <- age_encrypt_raw(charToRaw("canary"), recipients = p$rec)
  other <- age_keygen()
  for (i in seq_len(50)) {
    expect_error(
      age_decrypt_raw(ct, identities = other),
      class = "age_error_decrypt"
    )
    expect_error(
      age_decrypt_raw(as.raw(c(1, 2, 3)), identities = p$id),
      class = "age_error_decrypt"
    )
  }
  expect_identical(rawToChar(age_decrypt_raw(ct, identities = p$id)), "canary")
})

test_that("each failure reports its own cause, not a stale one", {
  # agec keeps one process-global message buffer that it never clears; every
  # entry point resets it so a message cannot survive into the next operation.
  p <- new_pair()
  ct <- age_encrypt_raw(charToRaw("x"), recipients = p$rec)

  m_decrypt <- tryCatch(
    age_decrypt_raw(ct, identities = age_keygen()),
    age_error = conditionMessage
  )
  m_garbage <- tryCatch(
    age_decrypt_raw(as.raw(c(0xff, 0x00, 0x11)), identities = p$id),
    age_error = conditionMessage
  )
  m_again <- tryCatch(
    age_decrypt_raw(ct, identities = age_keygen()),
    age_error = conditionMessage
  )

  expect_false(identical(m_decrypt, m_garbage))
  # the same failure reports the same thing regardless of what preceded it
  expect_identical(m_decrypt, m_again)
})

test_that("the ML-KEM-768 entry points refuse bad types and lengths", {
  # Each size at its length - 1 and + 1, empty, and as a non-raw vector of
  # the right length: C checks type and length before RAW() or the library
  # sees the input, and answers with a status, not an R error or a crash.
  bad_for <- function(len) {
    list(
      NULL,
      raw(0L),
      raw(len - 1L),
      raw(len + 1L),
      integer(len),
      rep("a", len),
      NA
    )
  }
  ok <- list(seed = raw(64L), m = raw(32L))
  ek <- mlkem_keygen(ok$seed)[[2L]][[1L]]
  dk <- mlkem_keygen(ok$seed)[[2L]][[2L]]
  ct <- mlkem_encaps(ek, ok$m)[[2L]][[1L]]
  refused <- function(res) {
    expect_identical(res[[1L]], "internal")
    expect_type(res[[2L]], "character")
  }

  for (b in bad_for(64L)) refused(mlkem_keygen(b))
  for (b in bad_for(1184L)) refused(mlkem_encaps(b, ok$m))
  for (b in bad_for(32L)) refused(mlkem_encaps(ek, b))
  for (b in bad_for(2400L)) refused(mlkem_decaps(b, ct))
  for (b in bad_for(1088L)) refused(mlkem_decaps(dk, b))
  for (b in list(NULL, NA_integer_, -1L, c(1L, 2L), 1, "1")) {
    refused(.Call(C_age_c_mlkem768_accumulated, b))
  }

  # the right inputs still work, and round-trip
  expect_identical(mlkem_decaps(dk, ct)[[2L]], mlkem_encaps(ek, ok$m)[[2L]][[2L]])
  expect_identical(.Call(C_age_c_mlkem768_accumulated, 0L)[[1L]], "")
})
