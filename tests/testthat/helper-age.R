# Shared helpers for the test suite.

# A fresh identity and its recipient string.
new_pair <- function() {
  id <- age_keygen()
  list(id = id, rec = age_pubkey(id))
}

# Parse a CCTV-style vector fixture: `key: value` metadata lines, a blank
# line, then the raw ciphertext body.
read_vector <- function(path) {
  raw <- readBin(path, "raw", file.size(path))
  pair <- which(raw[-length(raw)] == as.raw(0x0a) & raw[-1L] == as.raw(0x0a))
  idx <- pair[1]
  meta_txt <- rawToChar(raw[seq_len(idx)])
  body <- if (idx + 2L <= length(raw)) raw[(idx + 2L):length(raw)] else raw[0]
  kv <- list()
  for (ln in strsplit(meta_txt, "\n", fixed = TRUE)[[1]]) {
    if (!grepl(": ", ln, fixed = TRUE)) {
      next
    }
    k <- sub(": .*", "", ln)
    # keys such as `identity` and `passphrase` may repeat: keep every value
    kv[[k]] <- c(kv[[k]], sub("^[^:]*: ", "", ln))
  }
  list(meta = kv, body = body)
}

# Hex string to raw vector, for the ML-KEM fixtures.
hex_raw <- function(h) {
  i <- seq.int(1L, nchar(h), by = 2L)
  as.raw(strtoi(substring(h, i, i + 1L), 16L))
}

# Read a fixtures/mlkem/ TSV file (NIST ACVP vectors, one row per test).
read_mlkem_tsv <- function(name) {
  utils::read.delim(
    test_path("fixtures", "mlkem", name),
    colClasses = "character"
  )
}

# Read a CCTV ML-KEM file of `name = hex` lines into a named list of raws.
read_mlkem_cctv <- function(name) {
  lines <- readLines(test_path("fixtures", "mlkem", name))
  lines <- lines[nzchar(lines)]
  vals <- lapply(sub("^[^=]* = ", "", lines), hex_raw)
  stats::setNames(vals, sub(" = .*", "", lines))
}

# The test-only ML-KEM-768 entry points; each returns the (status, payload)
# pair, so a test sees exactly what C returned.
mlkem_keygen <- function(seed) .Call(C_age_c_mlkem768_keygen, seed)
mlkem_encaps <- function(ek, m) .Call(C_age_c_mlkem768_encaps, ek, m)
mlkem_decaps <- function(dk, ct) .Call(C_age_c_mlkem768_decaps, dk, ct)
