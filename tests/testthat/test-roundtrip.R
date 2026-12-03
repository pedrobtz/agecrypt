test_that("raw round-trips for empty, tiny, and multi-chunk payloads", {
  p <- new_pair()
  for (msg in list("", "x", "hello world", strrep("A", 200000))) {
    ct <- age_encrypt_raw(charToRaw(msg), recipients = p$rec)
    expect_type(ct, "raw")
    pt <- age_decrypt_raw(ct, identities = p$id)
    expect_identical(rawToChar(pt), msg)
  }
})

test_that("armored output is PEM and returns raw, round-trips", {
  p <- new_pair()
  ct <- age_encrypt_raw(
    charToRaw("armored secret"),
    recipients = p$rec,
    armor = TRUE
  )
  expect_type(ct, "raw")
  expect_match(rawToChar(ct), "^-----BEGIN AGE ENCRYPTED FILE-----")
  expect_identical(
    rawToChar(age_decrypt_raw(ct, identities = p$id)),
    "armored secret"
  )
})

test_that("age_decrypt_raw accepts an armored character scalar", {
  p <- new_pair()
  ct <- age_encrypt_text("via string", recipients = p$rec)
  # split into lines and drop the trailing newline, as readLines() would
  lines <- strsplit(sub("\n$", "", ct), "\n", fixed = TRUE)[[1]]
  expect_identical(
    rawToChar(age_decrypt_raw(lines, identities = p$id)),
    "via string"
  )
})

test_that("text round-trips and preserves UTF-8", {
  p <- new_pair()
  msg <- "café ☃ \U0001F510"
  ct <- age_encrypt_text(msg, recipients = p$rec)
  expect_type(ct, "character")
  out <- age_decrypt_text(ct, identities = p$id)
  expect_identical(out, msg)
  expect_identical(Encoding(out), "UTF-8")
})

test_that("age_decrypt_text rejects binary / non-UTF-8 payloads", {
  p <- new_pair()
  # embedded NUL
  ct1 <- age_encrypt_raw(as.raw(c(1, 0, 2)), recipients = p$rec)
  expect_error(
    age_decrypt_text(ct1, identities = p$id),
    class = "age_error_decrypt"
  )
  # invalid UTF-8 byte sequence
  ct2 <- age_encrypt_raw(as.raw(c(0xff, 0xfe, 0x41)), recipients = p$rec)
  expect_error(
    age_decrypt_text(ct2, identities = p$id),
    class = "age_error_decrypt"
  )
})

test_that("file round-trip with default suffixes", {
  p <- new_pair()
  f <- withr::local_tempfile()
  writeBin(charToRaw("file contents here"), f)
  enc <- age_encrypt_file(f, recipients = p$rec)
  expect_identical(enc, paste0(f, ".age"))
  dec <- age_decrypt_file(
    enc,
    output = withr::local_tempfile(),
    identities = p$id
  )
  expect_identical(readBin(dec, "raw", 100), charToRaw("file contents here"))
})

test_that("multiple recipients can each decrypt", {
  a <- new_pair()
  b <- new_pair()
  ct <- age_encrypt_raw(charToRaw("shared"), recipients = c(a$rec, b$rec))
  expect_identical(rawToChar(age_decrypt_raw(ct, identities = a$id)), "shared")
  expect_identical(rawToChar(age_decrypt_raw(ct, identities = b$id)), "shared")
})

test_that("decrypt scans a multi-identity set for a match", {
  # Build a key file holding two identities; encrypt only to the second.
  kf1 <- withr::local_tempfile()
  kf2 <- withr::local_tempfile()
  age_keygen(kf1)
  age_keygen(kf2)
  combined <- withr::local_tempfile()
  writeLines(c(readLines(kf1), readLines(kf2)), combined)

  rec2 <- age_pubkey(age_identity(kf2))
  ct <- age_encrypt_raw(charToRaw("for the second key"), recipients = rec2)

  ids <- age_identity(combined) # holds both keys as one C-side array
  expect_identical(
    rawToChar(age_decrypt_raw(ct, identities = ids)),
    "for the second key"
  )
})

# Regression: bwrite() in src/agec/io.c truncated its output when a write
# landed exactly on the 8 KiB Obuf boundary. On encrypt this silently produced
# a short, undecryptable ciphertext; on decrypt it silently returned a short
# plaintext with no error at all. Both are data loss, so sweep the boundary.
test_that("round-trips across the 8 KiB output-buffer boundary", {
  p <- new_pair()
  # encrypt side: header + payload nonce + final chunk crossing IOBUFSIZE
  for (n in c(7990L, 7992L, 8000L, 8176L, 8191L, 8192L, 8193L, 8208L)) {
    pt <- as.raw(rep.int(65L, n))
    ct <- age_encrypt_raw(pt, recipients = p$rec)
    expect_identical(
      age_decrypt_raw(ct, identities = p$id),
      pt,
      info = paste("binary n =", n)
    )
  }
  # decrypt side: a final STREAM chunk decrypting to exactly IOBUFSIZE bytes
  for (n in c(65536L + 8191L, 65536L + 8192L, 65536L + 8193L)) {
    pt <- as.raw(rep.int(66L, n))
    ct <- age_encrypt_raw(pt, recipients = p$rec)
    expect_identical(
      age_decrypt_raw(ct, identities = p$id),
      pt,
      info = paste("multi-chunk n =", n)
    )
  }
})

test_that("armored round-trips across the output-buffer boundaries", {
  p <- new_pair()
  for (n in c(8192L, 12287L, 12288L, 12289L, 65536L + 8192L)) {
    pt <- as.raw(rep.int(67L, n))
    ct <- age_encrypt_raw(pt, recipients = p$rec, armor = TRUE)
    expect_identical(
      age_decrypt_raw(ct, identities = p$id),
      pt,
      info = paste("armored n =", n)
    )
  }
})

test_that("raw round-trips straddle the 64 KiB STREAM chunk edge", {
  p <- new_pair()
  # 65536 is exactly one full chunk; the final-chunk flag moves at the edge.
  for (n in c(65535L, 65536L, 65537L, 131071L, 131072L, 131073L)) {
    pt <- as.raw(seq_len(n) %% 251L)
    for (armor in c(FALSE, TRUE)) {
      ct <- age_encrypt_raw(pt, recipients = p$rec, armor = armor)
      expect_identical(
        age_decrypt_raw(ct, identities = p$id),
        pt,
        info = paste("n =", n, "armor =", armor)
      )
    }
  }
})

test_that("the file path straddles the 8 KiB buffer and 64 KiB chunk edges", {
  p <- new_pair()
  # The file APIs stream through fileio.c, not memio.c, so they get their own
  # straddle. Each file ciphertext must also decrypt through the raw path, and
  # each raw ciphertext through the file path: the two framings must agree.
  sizes <- c(
    8191L,
    8192L,
    8193L,
    65535L,
    65536L,
    65537L,
    65536L + 8192L,
    131071L,
    131072L,
    131073L
  )
  for (n in sizes) {
    pt <- as.raw(seq_len(n) %% 251L)
    for (armor in c(FALSE, TRUE)) {
      info <- paste("n =", n, "armor =", armor)
      src <- withr::local_tempfile()
      writeBin(pt, src)

      enc <- age_encrypt_file(
        src,
        output = withr::local_tempfile(),
        recipients = p$rec,
        armor = armor
      )
      dec <- age_decrypt_file(
        enc,
        output = withr::local_tempfile(),
        identities = p$id
      )
      expect_identical(file.size(dec), as.double(n), info = info)
      expect_identical(readBin(dec, "raw", n + 1L), pt, info = info)
      ct_file <- readBin(enc, "raw", file.size(enc))
      expect_identical(
        age_decrypt_raw(ct_file, identities = p$id),
        pt,
        info = info
      )

      raw_ct <- withr::local_tempfile()
      writeBin(age_encrypt_raw(pt, recipients = p$rec, armor = armor), raw_ct)
      dec2 <- age_decrypt_file(
        raw_ct,
        output = withr::local_tempfile(),
        identities = p$id
      )
      expect_identical(readBin(dec2, "raw", n + 1L), pt, info = info)
    }
  }
})

test_that("plaintext that looks like armor is encrypted as is (#55)", {
  # Encryption must be byte-transparent. The armor probe once ran on the
  # plaintext too, so an armored age file (or text starting with the BEGIN
  # line) was de-armored before encryption, or refused.
  p <- new_pair()
  inner <- age_encrypt_raw(charToRaw("inner"), recipients = p$rec, armor = TRUE)
  begin <- "-----BEGIN AGE ENCRYPTED FILE-----\n"
  plaintexts <- list(
    "armored age file" = inner,
    "armored, leading whitespace" = c(charToRaw("  \n\t"), inner),
    "armored, CRLF" = charToRaw(gsub("\n", "\r\n", rawToChar(inner))),
    "BEGIN line then prose" = charToRaw(paste0(begin, "notes about armor\n")),
    "BEGIN line only" = charToRaw(begin)
  )
  for (nm in names(plaintexts)) {
    pt <- plaintexts[[nm]]
    for (armor in c(FALSE, TRUE)) {
      info <- paste(nm, armor)
      ct <- age_encrypt_raw(pt, recipients = p$rec, armor = armor)
      expect_identical(age_decrypt_raw(ct, identities = p$id), pt, info = info)

      ct <- age_encrypt_raw_passphrase(
        pt,
        passphrase = "pw",
        armor = armor,
        log_n = test_log_n
      )
      expect_identical(
        age_decrypt_raw_passphrase(ct, passphrase = "pw"),
        pt,
        info = info
      )

      dir <- withr::local_tempdir()
      f <- file.path(dir, "plain")
      writeBin(pt, f)
      enc <- age_encrypt_file(f, recipients = p$rec, armor = armor)
      dec <- age_decrypt_file(
        enc,
        output = file.path(dir, "back"),
        identities = p$id
      )
      expect_identical(readBin(dec, "raw", length(pt) + 1L), pt, info = info)

      encp <- age_encrypt_file_passphrase(
        f,
        output = file.path(dir, "plain.pw.age"),
        passphrase = "pw",
        armor = armor,
        log_n = test_log_n
      )
      decp <- age_decrypt_file_passphrase(
        encp,
        output = file.path(dir, "back.pw"),
        passphrase = "pw"
      )
      expect_identical(readBin(decp, "raw", length(pt) + 1L), pt, info = info)
    }
  }
  txt <- paste0(begin, "notes about armor\n")
  expect_identical(
    age_decrypt_text(age_encrypt_text(txt, recipients = p$rec), p$id),
    txt
  )
})
