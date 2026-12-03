# Helpers for test-armor.R.

# Armored ciphertext (raw) as a single string.
armor_text <- function(ct) rawToChar(ct)

# Standard base64 with padding, independent of the package and of openssl.
b64 <- function(x) {
  abc <- strsplit(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    ""
  )[[1]]
  pad <- (3L - length(x) %% 3L) %% 3L
  v <- as.integer(c(x, as.raw(rep(0L, pad))))
  g <- matrix(v, nrow = 3L)
  n <- g[1L, ] * 65536L + g[2L, ] * 256L + g[3L, ]
  idx <- rbind(n %/% 262144L, n %/% 4096L %% 64L, n %/% 64L %% 64L, n %% 64L)
  out <- abc[as.vector(idx) + 1L]
  if (pad > 0L) {
    out[(length(out) - pad + 1L):length(out)] <- "="
  }
  paste(out, collapse = "")
}

# Armor raw ciphertext from a list of body lines.
armor_lines <- function(body) {
  charToRaw(paste0(
    "-----BEGIN AGE ENCRYPTED FILE-----\n",
    paste(body, collapse = "\n"),
    "\n-----END AGE ENCRYPTED FILE-----\n"
  ))
}

# Wrap a base64 string at 64 columns.
wrap64 <- function(s) {
  if (!nzchar(s)) {
    return(character())
  }
  starts <- seq(1L, nchar(s), by = 64L)
  substring(s, starts, pmin(starts + 63L, nchar(s)))
}
