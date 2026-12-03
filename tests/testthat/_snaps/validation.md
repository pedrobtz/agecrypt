# R guards report their own messages (#57)

    Code
      age_encrypt_raw_passphrase(as.raw(1), "pw", log_n = 1)
    Condition
      Error in `check_log_n()`:
      ! `log_n` must be between 2 and 22
    Code
      age_encrypt_raw_passphrase(as.raw(1), "pw", log_n = 23)
    Condition
      Error in `check_log_n()`:
      ! `log_n` must be between 2 and 22

---

    Code
      age_decrypt_raw(character(), identities = p$id)
    Condition
      Error in `as_ciphertext_raw()`:
      ! `x` must not be empty or contain NA
    Code
      age_decrypt_raw(NA_character_, identities = p$id)
    Condition
      Error in `as_ciphertext_raw()`:
      ! `x` must not be empty or contain NA

---

    Code
      age_identity("not-a-key-or-a-file")
    Condition
      Error in `as_age_identity()`:
      ! not an inline secret key or an existing key file: not-a-key-or-a-file

---

    Code
      age_encrypt_raw(as.raw(1), recipients = c(p$rec, NA))
    Condition
      Error in `as_recipients()`:
      ! `recipients` must not contain NA

---

    Code
      age_encrypt_file(input, output = existing, recipients = p$rec)
    Condition
      Error in `guard_output()`:
      ! output already exists: <tmp>/taken.age (pass overwrite = TRUE to replace it)
    Code
      age_keygen(existing)
    Condition
      Error in `age_keygen()`:
      ! file already exists: <tmp>/taken.age (pass overwrite = TRUE to replace it)

---

    Code
      age_encrypt_text("x", recipients = p$rec, armor = FALSE)
    Condition
      Error in `age_encrypt_text()`:
      ! `age_encrypt_text()` always produces armored text; use `age_encrypt_raw()` for unarmored binary output

---

    Code
      age_encrypt_file_passphrase(file.path(dir, "nope"), passphrase = "pw")
    Condition
      Error in `age_encrypt_file_passphrase()`:
      ! input file does not exist: <tmp>/nope
    Code
      age_decrypt_file_passphrase(file.path(dir, "nope.age"), passphrase = "pw")
    Condition
      Error in `age_decrypt_file_passphrase()`:
      ! input file does not exist: <tmp>/nope.age
    Code
      age_decrypt_file_passphrase(plain, passphrase = "pw")
    Condition
      Error in `age_decrypt_file_passphrase()`:
      ! cannot infer output path: input does not end in .age; pass `output` explicitly

