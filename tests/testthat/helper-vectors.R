# Helpers for test-vectors.R.

vector_dir <- test_path("fixtures", "vectors")
# decrypt a parsed vector in whichever mode its metadata implies
decrypt_vector <- function(v) {
  if (!is.null(v$meta$passphrase)) {
    age_decrypt_raw_passphrase(v$body, passphrase = v$meta$passphrase)
  } else {
    age_decrypt_raw(v$body, identities = v$meta$identity)
  }
}
