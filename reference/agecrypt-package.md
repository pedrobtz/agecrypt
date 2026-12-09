# agecrypt: File Encryption with the age Format

A dependency-free implementation of the
[age](https://c2sp.org/age@v1.0.0) v1 file encryption format, backed by
a vendored copy of the C implementation `agec`. Encrypts to one or more
X25519 recipients or with a passphrase, with optional ASCII armor.
SSH-key recipients and plugins are not supported.

## See also

Useful links:

- <https://github.com/pedrobtz/agecrypt>

- <https://pedrobtz.github.io/agecrypt/>

- Report bugs at <https://github.com/pedrobtz/agecrypt/issues>

## Author

**Maintainer**: Pedro Baltazar <pedrobtz@gmail.com> \[copyright holder\]

Authors:

- Pedro Baltazar <pedrobtz@gmail.com> \[copyright holder\]

Other contributors:

- agec authors (Authors of the vendored 'agec' C implementation,
  https://git.sr.ht/~min/agec) \[contributor, copyright holder\]

- The age Authors (C2SP age test vectors bundled in
  tests/testthat/fixtures/testkit/) \[copyright holder\]

- Wei Zhicheng (Public-domain base64 code, src/agec/base64.c)
  \[contributor\]

- Pascal S. de Kloe (Public-domain bech32 code, src/agec/bech32.c)
  \[contributor\]

- Loup Vaillant ('Monocypher', source of
  src/agec/crypto/chacha20poly1305.c and curve25519.c) \[contributor\]

- Andrew Moon ('scrypt-jane', source of src/agec/crypto/scrypt.c)
  \[contributor\]

- The mlkem-native project authors (Authors of the vendored
  'mlkem-native' C library, src/mlkem/) \[contributor, copyright
  holder\]
