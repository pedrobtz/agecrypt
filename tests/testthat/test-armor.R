# The armor reader's own edges (#52), beyond the testkit's armor_* vectors:
# LF and CRLF line endings, the whitespace allowance on either side (AWHITEMAX,
# 1024 bytes), the END line straddling the 8190-byte read buffer, and body
# lines in the wrong place. Each variant is built from agecrypt's own armored
# output, so the expected plaintext is known.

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

test_that("whitespace around the armor is bounded as reference age bounds it", {
  # age 1.4.0 (armor/armor.go, #62): before BEGIN, whole lines of whitespace,
  # at most 1024 bytes counted without the CR of a CRLF; after END, fewer than
  # 1024 bytes. Whitespace is space, \t, \n, \v, \f and \r.
  p <- new_pair()
  pt <- charToRaw("whitespace")
  ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
  ok <- function(x) {
    expect_identical(age_decrypt_raw(charToRaw(x), identities = p$id), pt)
  }
  bad <- function(x) {
    expect_error(
      age_decrypt_raw(charToRaw(x), identities = p$id),
      class = "age_error_decrypt"
    )
  }
  # leading: one line of k counted bytes, LF and CRLF (the CR is not counted)
  for (k in c(1L, 2L, 1023L, 1024L)) {
    ok(paste0(strrep(" ", k - 1L), "\n", ct))
    ok(paste0(strrep(" ", k - 1L), "\r\n", ct))
  }
  bad(paste0(strrep(" ", 1024L), "\n", ct))
  bad(paste0(strrep(" ", 1024L), "\r\n", ct))
  # the same count spread over many lines
  ok(paste0(strrep(" \t\n", 341L), "\n", ct)) # 341 * 3 + 1 = 1024
  bad(paste0(strrep(" \t\n", 341L), " \n", ct)) # 1025
  # whitespace before BEGIN on its own line is not armor
  for (ws in c(" ", "\t", "\n ", "\n\t")) {
    bad(paste0(ws, ct))
  }
  # trailing, after the END line's newline
  for (k in c(0L, 1L, 1023L)) {
    ok(paste0(ct, strrep(" ", k)))
  }
  bad(paste0(ct, strrep(" ", 1024L)))
  bad(paste0(ct, strrep(" ", 1025L)))
  # \v and \f are whitespace on either side; a non-breaking space is not
  for (ws in c("\v", "\f", "\v\f\r")) {
    ok(paste0(ws, "\n", ct, ws))
  }
  bad(paste0("\u00a0\n", ct))
  bad(paste0(ct, "\u00a0"))
})

test_that("character input gets no newline appended (#62)", {
  # 1023 trailing spaces are allowed; an appended newline would make 1024
  p <- new_pair()
  ct <- age_encrypt_text("tail", recipients = p$rec)
  expect_identical(
    age_decrypt_text(paste0(ct, strrep(" ", 1023L)), p$id),
    "tail"
  )
  expect_identical(
    age_decrypt_raw(paste0(ct, strrep(" ", 1023L)), identities = p$id),
    charToRaw("tail")
  )
  # readLines() output, without a final newline, still decrypts
  lines <- strsplit(sub("\n$", "", ct), "\n", fixed = TRUE)[[1]]
  expect_identical(age_decrypt_raw(lines, identities = p$id), charToRaw("tail"))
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

test_that("a padded line before the last body line is rejected (#58)", {
  p <- new_pair()
  pt <- as.raw(seq_len(300L) %% 251L)
  ct <- age_encrypt_raw(pt, recipients = p$rec)
  # 47 bytes encode to exactly 64 columns ending in "=": a full-width line
  # that is nevertheless padded, so it must be the last one.
  first <- b64(ct[1:47])
  expect_identical(nchar(first), 64L)
  expect_match(first, "=$")
  rest <- wrap64(b64(ct[-(1:47)]))
  # sanity: the same bytes, canonically armored, decrypt
  expect_identical(
    age_decrypt_raw(armor_lines(wrap64(b64(ct))), identities = p$id),
    pt
  )
  bad <- armor_lines(c(first, rest))
  expect_error(
    age_decrypt_raw(bad, identities = p$id),
    class = "age_error_decrypt"
  )
  f <- withr::local_tempfile()
  writeBin(bad, f)
  out <- withr::local_tempfile()
  expect_error(
    age_decrypt_file(f, output = out, identities = p$id),
    class = "age_error_decrypt"
  )
  expect_false(file.exists(out))
})

test_that("an armor error just after a decoded refill fails cleanly (#54)", {
  # The armor reader hands back 170 lines (8160 decoded bytes) per refill.
  # When a STREAM chunk ends exactly on such an edge, the next refill comes
  # from bpeek() (the end-of-payload probe), which once took the reader's
  # format-error status for a buffer size and read 64 KiB past the buffer.
  # 13 X25519 recipients give a 70 + 98 * 13 = 1344-byte header; with the
  # 16-byte nonce, chunk 25 then ends at decoded offset 1344 + 16 + 25 * 65552,
  # a multiple of 8160.
  id <- age_keygen()
  recs <- c(
    age_pubkey(id),
    vapply(1:12, function(i) age_pubkey(age_keygen()), "")
  )
  pt <- as.raw(seq_len(25L * 65536L + 5000L) %% 251L)
  ct <- age_encrypt_raw(pt, recipients = recs)
  # the header ends with "\n--- " + 43-character MAC + "\n"
  hdr_len <- grepRaw("\n--- ", ct[1:4096], fixed = TRUE) + 48L
  expect_identical(hdr_len, 1344L)
  edge <- hdr_len + 16L + 25L * 65552L
  expect_identical(edge %% 8160L, 0L)
  body <- wrap64(b64(ct))
  at <- edge %/% 48L # body lines before the edge
  cases <- list(
    "bad line after the edge" = replace(body, at + 2L, "!!!!"),
    "truncated after the edge" = body[seq_len(at + 3L)]
  )
  # The message is asserted, not only the class: without the fix and outside
  # ASan the over-read usually lands on stack bytes that then fail the payload
  # MAC, raising the same class. "armor format error" proves the armor reader
  # refused.
  for (nm in names(cases)) {
    x <- if (grepl("truncated", nm)) {
      charToRaw(paste0(
        "-----BEGIN AGE ENCRYPTED FILE-----\n",
        paste(cases[[nm]], collapse = "\n"),
        "\n"
      ))
    } else {
      armor_lines(cases[[nm]])
    }
    expect_error(
      age_decrypt_raw(x, identities = id),
      "armor format error",
      class = "age_error_decrypt",
      info = nm
    )
    dir <- withr::local_tempdir()
    f <- file.path(dir, "in.age")
    writeBin(x, f)
    out <- file.path(dir, "out.bin")
    expect_error(
      age_decrypt_file(f, output = out, identities = id),
      "armor format error",
      class = "age_error_decrypt",
      info = nm
    )
    # nothing delivered: no output and no temp file beside it
    expect_identical(list.files(dir), "in.age", info = nm)
  }
  # sanity: the untouched armor decrypts
  expect_identical(age_decrypt_raw(armor_lines(body), identities = id), pt)
})

test_that("a BEGIN line ending in a bare CR is not armor (#65)", {
  p <- new_pair()
  pt <- charToRaw("cr")
  ct <- armor_text(age_encrypt_raw(pt, recipients = p$rec, armor = TRUE))
  # sanity: CR LF after BEGIN is accepted
  crlf <- sub("FILE-----\n", "FILE-----\r\n", ct, fixed = TRUE)
  expect_identical(age_decrypt_raw(charToRaw(crlf), identities = p$id), pt)
  bad <- list(
    "CR then body" = sub("FILE-----\n", "FILE-----\r", ct, fixed = TRUE),
    "CR at end of input" = "-----BEGIN AGE ENCRYPTED FILE-----\r"
  )
  for (nm in names(bad)) {
    expect_error(
      age_decrypt_raw(charToRaw(bad[[nm]]), identities = p$id),
      class = "age_error_decrypt",
      info = nm
    )
  }
})
