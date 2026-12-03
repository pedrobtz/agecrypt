# Helpers for test-file-safety.R.

temp_siblings <- function(path) {
  list.files(dirname(path), pattern = "\\.age-[0-9a-f]{16}$", full.names = TRUE)
}
