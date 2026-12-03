# Workload for the alloc-failure sweep (.github/workflows/alloc-failure.yaml).
# The sweep reruns this once per allocation, failing a different one each
# time. It must stay short, reach every native entry point, and check its own
# results: a failure absorbed into a wrong answer is only visible here.
library(agecrypt)

# both identity constructors (#49): keygen with no file, and parse
id0 <- age_keygen()
stopifnot(startsWith(age_pubkey(id0), "age1"))
age_identity_free(id0)

kf <- tempfile()
id <- age_keygen(kf)
rec <- age_pubkey(id)
id2 <- age_identity(c(kf, kf))

msg <- as.raw(seq_len(70000L) %% 251L) # crosses 8 KiB and 64 KiB
for (armor in c(FALSE, TRUE)) {
  ct <- age_encrypt_raw(msg, recipients = rec, armor = armor)
  stopifnot(identical(age_decrypt_raw(ct, identities = id2), msg))
}

ct <- age_encrypt_raw_passphrase(msg[1:100], passphrase = "pw", log_n = 2)
stopifnot(identical(
  age_decrypt_raw_passphrase(ct, passphrase = "pw"),
  msg[1:100]
))

src <- tempfile()
writeBin(msg, src)
enc <- age_encrypt_file(src, output = tempfile(), recipients = rec)
dec <- age_decrypt_file(enc, output = tempfile(), identities = id)
stopifnot(identical(readBin(dec, "raw", length(msg) + 1L), msg))

enc <- age_encrypt_file(src, output = tempfile(), recipients = rec, armor = TRUE)
dec <- age_decrypt_file(enc, output = tempfile(), identities = id)
stopifnot(identical(readBin(dec, "raw", length(msg) + 1L), msg))

encp <- age_encrypt_file_passphrase(
  src,
  output = tempfile(),
  passphrase = "pw",
  log_n = 2
)
decp <- age_decrypt_file_passphrase(encp, output = tempfile(), passphrase = "pw")
stopifnot(identical(readBin(decp, "raw", length(msg) + 1L), msg))

txt <- age_encrypt_text("text \u00e9", recipients = rec)
stopifnot(identical(age_decrypt_text(txt, identities = id), "text \u00e9"))

# error paths allocate too
bad <- tryCatch(
  age_decrypt_raw(as.raw(1:3), identities = id),
  age_error = function(e) "ok"
)
stopifnot(identical(bad, "ok"))
age_identity_free(id)
