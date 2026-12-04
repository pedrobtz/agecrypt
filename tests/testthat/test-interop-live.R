# Reference `age` reads what agecrypt writes: ciphertext (binary and armored,
# one and two recipients) and key files. The committed fixtures only cover the
# other direction, so this runs the reference CLI. It is a test oracle only,
# never a runtime backend.
#
# Runs `age`/`age-keygen`, or `rage`/`rage-keygen` when only those are on
# PATH; skipped on CRAN and when neither is. CI's `platforms` job installs
# `age` and sets AGECRYPT_INTEROP_LIVE=true, which turns a missing CLI into a
# failure rather than a silent skip.

test_that("reference age decrypts agecrypt ciphertext across the size edges", {
  skip_unless_reference_age()
  rec <- readLines(test_path("fixtures", "interop", "key.pub"))
  sizes <- c(
    0L,
    1L,
    34L,
    35L,
    8191L,
    8192L,
    8193L,
    12287L,
    12288L,
    12289L,
    65535L,
    65536L,
    65537L,
    65536L + 8192L,
    131072L
  )
  for (n in sizes) {
    pt <- as.raw(seq_len(n) %% 251L)
    for (armor in c(FALSE, TRUE)) {
      ct <- age_encrypt_raw(pt, recipients = rec, armor = armor)
      expect_identical(
        age_decrypts(ct, interop_key),
        pt,
        info = paste("n =", n, "armor =", armor)
      )
    }
  }
})

test_that("reference age decrypts agecrypt ciphertext for every recipient", {
  skip_unless_reference_age()
  ref_rec <- readLines(test_path("fixtures", "interop", "key.pub"))
  ours <- withr::local_tempfile()
  age_keygen(ours)
  recs <- c(age_pubkey(age_identity(ours)), ref_rec)
  pt <- charToRaw("two recipients, either decrypts")
  ct <- age_encrypt_raw(pt, recipients = recs)
  expect_identical(age_decrypts(ct, interop_key), pt)
  expect_identical(age_decrypts(ct, ours), pt)
})

test_that("reference age decrypts agecrypt file-path ciphertext", {
  skip_unless_reference_age()
  rec <- readLines(test_path("fixtures", "interop", "key.pub"))
  for (n in c(8192L, 65536L, 65536L + 8192L)) {
    pt <- as.raw(seq_len(n) %% 251L)
    src <- withr::local_tempfile()
    writeBin(pt, src)
    for (armor in c(FALSE, TRUE)) {
      enc <- age_encrypt_file(
        src,
        output = withr::local_tempfile(),
        recipients = rec,
        armor = armor
      )
      ct <- readBin(enc, "raw", file.size(enc))
      expect_identical(
        age_decrypts(ct, interop_key),
        pt,
        info = paste("n =", n, "armor =", armor)
      )
    }
  }
})

test_that("reference age reads key files age_keygen writes", {
  skip_unless_reference_age()
  kf <- withr::local_tempfile()
  age_keygen(kf)
  id <- age_identity(kf)

  # the recipient both implementations derive from the file agrees
  ref_pub <- run_age("age-keygen", c("-y", shQuote(kf)))
  expect_identical(age_pubkey(id), trimws(ref_pub[1]))

  # reference age encrypts to it and decrypts with our key file
  pf <- withr::local_tempfile()
  cf <- withr::local_tempfile()
  writeBin(charToRaw("key file interop"), pf)
  run_age(
    "age",
    c("-e", "-r", age_pubkey(id), "-o", shQuote(cf), shQuote(pf))
  )
  ct <- readBin(cf, "raw", file.size(cf))
  expect_identical(age_decrypts(ct, kf), charToRaw("key file interop"))
  expect_identical(
    rawToChar(age_decrypt_raw(ct, identities = id)),
    "key file interop"
  )
})

test_that("age_pubkey agrees with age-keygen -y on fresh reference keys", {
  skip_unless_reference_age()
  for (i in 1:5) {
    kf <- withr::local_tempfile()
    run_age("age-keygen", c("-o", shQuote(kf)))
    expect_identical(
      age_pubkey(age_identity(kf)),
      trimws(run_age("age-keygen", c("-y", shQuote(kf)))[1])
    )
  }
})

test_that("armor whitespace is accepted and refused as reference age does (#62)", {
  skip_unless_reference_age()
  # Go age only: rage bounds armor whitespace differently (no leading
  # whitespace, unlimited trailing), and agecrypt follows age.
  skip_if_not(nzchar(Sys.which("age")), "Go age not on PATH")
  ver <- regmatches(
    run_age("age", "--version")[1],
    regexpr("[0-9]+[.][0-9]+[.][0-9]+", run_age("age", "--version")[1])
  )
  rec <- readLines(test_path("fixtures", "interop", "key.pub"))
  id <- age_identity(interop_key)
  pt <- charToRaw("whitespace interop")
  ct <- rawToChar(age_encrypt_raw(pt, recipients = rec, armor = TRUE))
  cases <- list(
    "trailing 1023" = paste0(ct, strrep(" ", 1023L)),
    "trailing 1024" = paste0(ct, strrep(" ", 1024L)),
    "trailing \\v \\f" = paste0(ct, "\v\f\r\n"),
    "trailing junk" = paste0(ct, " x"),
    "space before BEGIN, same line" = paste0(" ", ct)
  )
  # Before 1.4.0 the CLI took input as armor only when BEGIN is its first
  # byte, so leading whitespace lines, which its armor reader (and the C2SP
  # testkit) accept, reached the binary parser. Compare them from 1.4.0.
  if (length(ver) == 1L && numeric_version(ver) >= "1.4.0") {
    cases <- c(
      cases,
      list(
        "leading 1024" = paste0(strrep(" ", 1023L), "\n", ct),
        "leading 1025" = paste0(strrep(" ", 1024L), "\n", ct),
        "leading CRLF 1024" = paste0(strrep(" ", 1023L), "\r\n", ct),
        "leading \\v \\f" = paste0("\v\f\n", ct)
      )
    )
  }
  decrypts <- function(f) {
    tryCatch(identical(f(), pt), error = function(e) FALSE)
  }
  ours <- theirs <- logical(0)
  for (nm in names(cases)) {
    x <- charToRaw(cases[[nm]])
    ours[nm] <- decrypts(function() age_decrypt_raw(x, identities = id))
    theirs[nm] <- decrypts(function() age_decrypts(x, interop_key))
  }
  expect_identical(ours, theirs)
  # both outcomes occur, so the comparison is not vacuous
  expect_true(any(theirs) && !all(theirs))
})
