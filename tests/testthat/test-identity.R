test_that("age_keygen returns an identity whose print hides the secret", {
  id <- age_keygen()
  expect_s3_class(id, "age_identity")
  out <- paste(capture.output(print(id)), collapse = "\n")
  expect_match(out, "public key: age1")
  expect_no_match(out, "AGE-SECRET-KEY")
})

test_that("age_pubkey is a 62-char age1 string and is deterministic", {
  id <- age_keygen()
  rec <- age_pubkey(id)
  expect_type(rec, "character")
  expect_length(rec, 1L)
  expect_match(rec, "^age1[0-9a-z]{58}$")
  expect_identical(age_pubkey(id), rec)
})

test_that("age_keygen(path) writes a readable key file and honours overwrite", {
  kf <- withr::local_tempfile()
  id <- age_keygen(kf)
  expect_true(file.exists(kf))
  lines <- readLines(kf)
  expect_true(any(startsWith(lines, "# public key: age1")))
  expect_true(any(startsWith(lines, "AGE-SECRET-KEY-1")))

  # same public key when re-read from disk
  expect_identical(age_pubkey(age_identity(kf)), age_pubkey(id))

  # refuses to clobber unless overwrite = TRUE
  expect_error(age_keygen(kf), class = "age_error_io")
  expect_silent(age_keygen(kf, overwrite = TRUE))
})

test_that("age_identity accepts inline secret keys and existing files", {
  kf <- withr::local_tempfile()
  age_keygen(kf)
  secret <- grep("^AGE-SECRET-KEY-1", readLines(kf), value = TRUE)

  from_inline <- age_identity(secret)
  from_file <- age_identity(kf)
  expect_identical(age_pubkey(from_inline), age_pubkey(from_file))
})

test_that("age_identity_free scrubs the key and later use errors", {
  id <- age_keygen()
  rec <- age_pubkey(id)
  ct <- age_encrypt_raw(charToRaw("z"), recipients = rec)
  expect_null(age_identity_free(id))
  expect_error(
    age_decrypt_raw(ct, identities = id),
    class = "age_error_identity"
  )
})

test_that("file decryption refuses a freed identity (#65)", {
  id <- age_keygen()
  f <- withr::local_tempfile()
  writeBin(age_encrypt_raw(charToRaw("z"), recipients = age_pubkey(id)), f)
  age_identity_free(id)
  out <- withr::local_tempfile()
  expect_error(
    age_decrypt_file(f, output = out, identities = id),
    class = "age_error_identity"
  )
  expect_false(file.exists(out))
})

test_that("key-file lines may carry surrounding whitespace and comments (#65)", {
  kf <- withr::local_tempfile()
  age_keygen(kf)
  secret <- grep("^AGE-SECRET-KEY-1", readLines(kf), value = TRUE)
  rec <- age_pubkey(age_identity(secret))
  ct <- age_encrypt_raw(charToRaw("ws"), recipients = rec)
  for (pad in c(" ", "\t", " \t ")) {
    padded <- withr::local_tempfile()
    writeBin(
      charToRaw(paste0(
        pad,
        "# a comment\n",
        "\n",
        pad,
        secret,
        pad,
        "\r\n"
      )),
      padded
    )
    id <- age_identity(padded)
    expect_identical(age_pubkey(id), rec, info = deparse(pad))
    expect_identical(
      age_decrypt_raw(ct, identities = id),
      charToRaw("ws"),
      info = deparse(pad)
    )
  }
  # comments and blank lines only, however indented, hold no identity
  only <- withr::local_tempfile()
  writeLines(c("  # one", "\t# two", "   "), only)
  expect_error(age_identity(only), class = "age_error_identity")
})

test_that("more identities than the key buffer's first allocation all work (#63)", {
  # the native key buffer starts at 4 keys and doubles: 9 keys grow it twice
  dir <- withr::local_tempdir()
  secrets <- character(9L)
  recs <- character(9L)
  for (i in seq_len(9L)) {
    kf <- file.path(dir, paste0("k", i))
    recs[i] <- age_pubkey(age_keygen(kf))
    secrets[i] <- grep("^AGE-SECRET-KEY-1", readLines(kf), value = TRUE)
  }
  all <- file.path(dir, "all.txt")
  writeLines(secrets, all)
  from_file <- age_identity(all)
  from_inline <- age_identity(secrets)
  for (i in seq_len(9L)) {
    ct <- age_encrypt_raw(as.raw(i), recipients = recs[i])
    expect_identical(age_decrypt_raw(ct, identities = from_file), as.raw(i))
    expect_identical(age_decrypt_raw(ct, identities = from_inline), as.raw(i))
  }
})

test_that("an unrecognised identity is reported by position, never echoed", {
  # A string that is neither a key nor a file may still be a secret: a
  # post-quantum key, a lowercased or indented one. The message must not
  # carry it, or printing the error would expose the key.
  kf <- withr::local_tempfile()
  age_keygen(kf)
  sk <- substring(
    "AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQY",
    17L
  )
  secrets <- c(
    paste0("AGE-SECRET-KEY-PQ-1", sk),
    tolower(paste0("AGE-SECRET-KEY-1", sk)),
    paste0(" AGE-SECRET-KEY-1", sk)
  )
  for (s in secrets) {
    for (ids in list(s, c(kf, s))) {
      e <- expect_error(age_identity(ids), class = "age_error_identity")
      shown <- paste(conditionMessage(e), format(conditionCall(e)))
      expect_false(grepl(sk, shown, ignore.case = TRUE), info = s)
      expect_match(
        conditionMessage(e),
        sprintf("`identities[[%d]]`", length(ids)),
        fixed = TRUE,
        info = s
      )
      expect_error(
        age_decrypt_raw(as.raw(1), identities = ids),
        class = "age_error_identity"
      )
    }
  }
})
