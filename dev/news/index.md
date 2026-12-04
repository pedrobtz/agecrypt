# Changelog

## agecrypt (development version)

## agecrypt 0.1.2

### Security

- Decrypting a malformed or truncated ASCII-armored file no longer
  crashes R. When an armor error fell just after an internal buffer
  refill, the reader copied past the end of its buffer, and the file
  functions could leave part of the plaintext in a temporary file beside
  the output. 0.1.1 is affected too. Such input now fails with an
  `age_error_decrypt` and delivers nothing
  ([\#54](https://github.com/pedrobtz/agecrypt/issues/54)).

- [`age_keygen()`](https://pedrobtz.github.io/agecrypt/dev/reference/age_keygen.md)
  and
  [`age_identity()`](https://pedrobtz.github.io/agecrypt/dev/reference/age_identity.md)
  no longer leave secret keys unscrubbed in memory when R fails to
  allocate the identity object. The object is now allocated before any
  key is parsed
  ([\#49](https://github.com/pedrobtz/agecrypt/issues/49)).

- Growing an internal buffer that holds secret keys, key-file contents
  or plaintext no longer leaves the old copy unscrubbed in freed memory.
  This affected identities with more than four keys, key files over 4
  KB, and in-memory encryption and decryption output. A failed key
  generation also scrubs the partial key it drew
  ([\#63](https://github.com/pedrobtz/agecrypt/issues/63)).

- An identity string that is neither a secret key nor an existing key
  file is now reported by its position in `identities`, not quoted in
  the error message. A post-quantum, lowercased or indented secret key
  passed by mistake was printed in full
  ([\#75](https://github.com/pedrobtz/agecrypt/issues/75)).

### Bug fixes

- ASCII-armored ciphertext is now read as the age specification allows.
  Files with CRLF line endings, whitespace before or after the armor, or
  no newline after the END line no longer fail to decrypt, and an
  armored file with an empty last line is now refused instead of
  decrypted. Found by running the complete C2SP age test suite
  ([\#52](https://github.com/pedrobtz/agecrypt/issues/52)).

- Whitespace around ASCII armor is now accepted and refused as the
  reference `age` implementation does: before the BEGIN line only whole
  lines of whitespace, at most 1024 bytes; after the END line fewer than
  1024 bytes; vertical tab and form feed count as whitespace. A
  character ciphertext no longer gets a newline appended, which made the
  text functions refuse armor that the raw and file functions accepted
  ([\#62](https://github.com/pedrobtz/agecrypt/issues/62)).

- Encryption no longer alters plaintext that looks like age armor. A raw
  vector, string or file that was itself an ASCII-armored age file (or
  began with its BEGIN line) was de-armored before it was encrypted, so
  decryption returned different bytes, or encryption failed with “armor
  format error”. Ciphertexts made by 0.1.0 or 0.1.1 from such plaintexts
  decrypt to the binary form of the inner age file instead of its
  armored text. That binary form is a valid age file with the same
  content; re-encrypt from the original where the exact bytes matter
  ([\#55](https://github.com/pedrobtz/agecrypt/issues/55)).

## agecrypt 0.1.1

CRAN release: 2026-10-21

### Bug fixes

- Fixed silent data loss at the 8 KiB output-buffer boundary. Encrypting
  a payload of about 8 KB (7992 to 8192 bytes) produced a truncated
  ciphertext that could not be decrypted, and decrypting a file whose
  final chunk was exactly 8 KiB (for example, a 73728-byte plaintext)
  returned truncated plaintext. Both reported success. Ciphertexts of
  about 8 KB that were created with 0.1.0 may be unrecoverable;
  decrypt-and-compare any you rely on.

- Error messages now describe the failure that happened. Previously a
  failure could report the message of an earlier, unrelated operation.

### Security

- Identity files are read, parsed, and scrubbed in native code.
  Previously the secret key lines passed through
  [`readLines()`](https://rdrr.io/r/base/readLines.html), which kept
  them in R’s global string cache for the rest of the session.

- The vendored ‘agec’ library is updated to version 1.0.0. Headers are
  now parsed more strictly, as the age specification requires: stanzas
  with malformed bodies are rejected, including those of unrecognized
  types.

- The payload nonce counter now spans all 11 bytes that the age
  specification defines, and a counter overflow is reported instead of
  reusing a nonce. No reachable payload size is affected.

- The native code no longer leaks internal buffers, or leaves a decoded
  secret on the stack, when an operation fails part way.

### Other changes

- agecrypt now requires R 3.5.0 or later.

## agecrypt 0.1.0

CRAN release: 2026-08-05

- Initial version.
