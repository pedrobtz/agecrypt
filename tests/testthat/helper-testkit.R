# Helpers for test-testkit.R.

# Base R has `%||%` only from 4.4.0; the package supports R >= 3.5.0 (#56).
`%||%` <- function(x, y) if (is.null(x)) y else x

testkit_dir <- test_path("fixtures", "testkit")
testkit_body <- function(v) {
  body <- v$body
  if (identical(v$meta$compressed, "zlib")) {
    body <- memDecompress(body, type = "gzip")
  }
  body
}
testkit_decrypt <- function(v) {
  body <- testkit_body(v)
  if (!is.null(v$meta$passphrase)) {
    # One passphrase per call: try each, as a multi-passphrase caller would.
    last <- NULL
    for (pw in v$meta$passphrase) {
      res <- tryCatch(
        age_decrypt_raw_passphrase(body, passphrase = pw),
        age_error = function(e) e
      )
      if (!inherits(res, "condition")) {
        return(res)
      }
      last <- res
    }
    stop(last)
  }
  ids <- v$meta$identity %||% character()
  ids <- ids[!startsWith(ids, "AGE-SECRET-KEY-PQ-")]
  if (length(ids) == 0L) {
    # vectors such as `empty` name no identity; any identity must fail
    return(age_decrypt_raw(body, identities = age_keygen()))
  }
  age_decrypt_raw(body, identities = ids)
}

# SHA-256 of a raw vector as lowercase hex: the testkit's payload oracle. It
# must not skip (#66), so it needs no package: tools::sha256sum() from R 4.5.0,
# and below that sha256_r(), which test-testkit.R checks against it.
sha256_hex <- function(x) {
  if (has_tools_sha256()) {
    return(unname(tools::sha256sum(bytes = x)))
  }
  sha256_r(x)
}

has_tools_sha256 <- function() {
  "bytes" %in% names(formals(tools::sha256sum))
}

# FIPS 180-4 SHA-256 in base R. Words are doubles in [0, 2^32), since R
# integers are signed 32-bit: additions are reduced mod 2^32, and bitwise
# operations work on 16-bit halves.
sha256_r <- function(x) {
  m32 <- 2^32
  # bitwise operations on the two 16-bit halves, which fit an R integer
  halves <- function(f) {
    function(a, b) {
      hi <- f(as.integer(a %/% 65536), as.integer(b %/% 65536))
      lo <- f(as.integer(a %% 65536), as.integer(b %% 65536))
      hi * 65536 + lo
    }
  }
  xor <- halves(bitwXor)
  and <- halves(bitwAnd)
  not <- function(a) m32 - 1 - a
  rotr <- function(v, n) v %/% 2^n + (v %% 2^n) * 2^(32 - n)
  shr <- function(v, n) v %/% 2^n
  k <- c(
    0x428a2f98,
    0x71374491,
    0xb5c0fbcf,
    0xe9b5dba5,
    0x3956c25b,
    0x59f111f1,
    0x923f82a4,
    0xab1c5ed5,
    0xd807aa98,
    0x12835b01,
    0x243185be,
    0x550c7dc3,
    0x72be5d74,
    0x80deb1fe,
    0x9bdc06a7,
    0xc19bf174,
    0xe49b69c1,
    0xefbe4786,
    0x0fc19dc6,
    0x240ca1cc,
    0x2de92c6f,
    0x4a7484aa,
    0x5cb0a9dc,
    0x76f988da,
    0x983e5152,
    0xa831c66d,
    0xb00327c8,
    0xbf597fc7,
    0xc6e00bf3,
    0xd5a79147,
    0x06ca6351,
    0x14292967,
    0x27b70a85,
    0x2e1b2138,
    0x4d2c6dfc,
    0x53380d13,
    0x650a7354,
    0x766a0abb,
    0x81c2c92e,
    0x92722c85,
    0xa2bfe8a1,
    0xa81a664b,
    0xc24b8b70,
    0xc76c51a3,
    0xd192e819,
    0xd6990624,
    0xf40e3585,
    0x106aa070,
    0x19a4c116,
    0x1e376c08,
    0x2748774c,
    0x34b0bcb5,
    0x391c0cb3,
    0x4ed8aa4a,
    0x5b9cca4f,
    0x682e6ff3,
    0x748f82ee,
    0x78a5636f,
    0x84c87814,
    0x8cc70208,
    0x90befffa,
    0xa4506ceb,
    0xbef9a3f7,
    0xc67178f2
  )
  h <- c(
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
  )
  bits <- length(x) * 8
  pad <- (55L - length(x)) %% 64L
  len <- as.raw(floor(bits / 256^(7:0)) %% 256)
  b <- as.integer(c(x, as.raw(0x80), raw(pad), len))
  for (blk in seq_len(length(b) / 64L)) {
    o <- (blk - 1L) * 64L
    w <- numeric(64L)
    for (t in 1:16) {
      w[t] <- sum(b[o + (t - 1L) * 4L + 1:4] * 256^(3:0))
    }
    for (t in 17:64) {
      s0 <- xor(xor(rotr(w[t - 15], 7), rotr(w[t - 15], 18)), shr(w[t - 15], 3))
      s1 <- xor(xor(rotr(w[t - 2], 17), rotr(w[t - 2], 19)), shr(w[t - 2], 10))
      w[t] <- (w[t - 16] + s0 + w[t - 7] + s1) %% m32
    }
    v <- h
    for (t in 1:64) {
      e <- v[5]
      a <- v[1]
      s1 <- xor(xor(rotr(e, 6), rotr(e, 11)), rotr(e, 25))
      ch <- xor(and(e, v[6]), and(not(e), v[7]))
      t1 <- (v[8] + s1 + ch + k[t] + w[t]) %% m32
      s0 <- xor(xor(rotr(a, 2), rotr(a, 13)), rotr(a, 22))
      maj <- xor(xor(and(a, v[2]), and(a, v[3])), and(v[2], v[3]))
      t2 <- (s0 + maj) %% m32
      v <- c((t1 + t2) %% m32, v[1:3], (v[4] + t1) %% m32, v[5:7])
    }
    h <- (h + v) %% m32
  }
  hi <- as.integer(h %/% 65536)
  lo <- as.integer(h %% 65536)
  paste(sprintf("%04x%04x", hi, lo), collapse = "")
}
