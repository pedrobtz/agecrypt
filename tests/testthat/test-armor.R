# The armor reader's own edges, beyond the testkit's armor_* vectors: LF and
# CRLF line endings, the whitespace allowance on either side (AWHITEMAX, 1024
# bytes), the END line straddling the 8190-byte read buffer, and body lines in
# the wrong place. Each variant is built from agecrypt's own armored output,
# so the expected plaintext is known.

test_that("CRLF armor decrypts, on the raw and file paths", {
  p <- new_pair()
  for (n in c(0L, 1L, 47L, 48L, 49L, 8192L, 70000L)) {
    pt <- as.raw(seq_len(n) %% 251L)
    ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
    crlf <- charToRaw(gsub("\n", "\r\n", ct, fixed = TRUE))
    expect_identical(age_decrypt_raw(crlf, identities = p$id), pt, info = n)
    f <- withr::local_tempfile()
    writeBin(crlf, f)
    dec <- age_decrypt_file(
      f,
      output = withr::local_tempfile(),
      identities = p$id
    )
    expect_identical(readBin(dec, "raw", n + 1L), pt, info = n)
  }
})

test_that("whitespace around the armor is allowed up to 1024 bytes", {
  p <- new_pair()
  pt <- charToRaw("whitespace")
  ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
  ws <- function(k) strrep(" ", k)
  for (k in c(0L, 1L, 1023L, 1024L)) {
    expect_identical(
      age_decrypt_raw(charToRaw(paste0(ws(k), ct)), identities = p$id),
      pt,
      info = paste("leading", k)
    )
    expect_identical(
      age_decrypt_raw(charToRaw(paste0(ct, ws(k))), identities = p$id),
      pt,
      info = paste("trailing", k)
    )
  }
  expect_error(
    age_decrypt_raw(charToRaw(paste0(ws(1025L), ct)), identities = p$id),
    class = "age_error_decrypt"
  )
  expect_error(
    age_decrypt_raw(charToRaw(paste0(ct, ws(1025L))), identities = p$id),
    class = "age_error_decrypt"
  )
})

test_that("the END line may lack its newline but nothing may follow it", {
  p <- new_pair()
  pt <- charToRaw("tail")
  ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
  expect_identical(
    age_decrypt_raw(charToRaw(sub("\n$", "", ct)), identities = p$id),
    pt
  )
  for (tail in c("x", "\n-----END AGE ENCRYPTED FILE-----\n", "\nAAAA\n")) {
    expect_error(
      age_decrypt_raw(charToRaw(paste0(ct, tail)), identities = p$id),
      class = "age_error_decrypt",
      info = tail
    )
  }
})

test_that("the END line straddling the read buffer is still checked", {
  # 8190 raw bytes per read: sweep plaintext sizes whose armor puts the END
  # line across that boundary, with LF and CRLF, intact and with a corrupted
  # END line.
  p <- new_pair()
  hits <- 0L
  for (n in seq(5600L, 6150L, by = 3L)) {
    pt <- as.raw(seq_len(n) %% 251L)
    ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
    for (eol in c("\n", "\r\n")) {
      txt <- gsub("\n", eol, ct, fixed = TRUE)
      # reads land at file offsets 8190, 16380, ...: does END cross one?
      end_len <- nchar("-----END AGE ENCRYPTED FILE-----")
      end_from <- nchar(txt) - nchar(eol) - end_len
      if (
        any(end_from < c(8190L, 16380L) & end_from + end_len > c(8190L, 16380L))
      ) {
        hits <- hits + 1L
      }
      expect_identical(
        age_decrypt_raw(charToRaw(txt), identities = p$id),
        pt,
        info = paste(n, eol == "\r\n")
      )
      bad <- sub("-----END AGE", "-----END AGX", txt, fixed = TRUE)
      expect_error(
        age_decrypt_raw(charToRaw(bad), identities = p$id),
        class = "age_error_decrypt",
        info = paste(n, eol == "\r\n")
      )
    }
  }
  expect_gt(hits, 0L) # the sweep did reach the straddle
})

test_that("body lines out of place are rejected", {
  p <- new_pair()
  pt <- as.raw(seq_len(200L) %% 251L)
  lines <- strsplit(
    armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE)),
    "\n",
    fixed = TRUE
  )[[1]]
  n <- length(lines)
  rebuild <- function(x) charToRaw(paste0(paste(x, collapse = "\n"), "\n"))
  # sanity: the unmodified lines decrypt
  expect_identical(age_decrypt_raw(rebuild(lines), identities = p$id), pt)
  cases <- list(
    "empty line before END" = append(lines, "", after = n - 1L),
    "empty line inside body" = append(lines, "", after = 2L),
    "short line not last" = {
      x <- lines
      x[2] <- substr(x[2], 1L, 60L)
      x
    },
    "65-column line" = {
      x <- lines
      x[2] <- paste0(x[2], "A")
      x
    },
    "no END line" = lines[-n],
    "no body" = lines[c(1L, n)]
  )
  for (nm in names(cases)) {
    expect_error(
      age_decrypt_raw(rebuild(cases[[nm]]), identities = p$id),
      class = "age_error_decrypt",
      info = nm
    )
  }
})
