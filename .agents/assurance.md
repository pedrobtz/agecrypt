# Assurance

How this package meets the shared `assurance.md` rules. CI checks this
file (r-actions `assurance.yml`), so keep the headings and table
columns as they are.

- **Statuses:** a cell is a fact, `gap #<issue>` or `n/a: <reason>`.

## Kinds

`compiled` `untrusted-input` `spec` `lifecycle` `emits`

Evidence, in the order above: C sources under src/, with the vendored agec
core under src/agec/; decryption of attacker-supplied ciphertext (binary and
armored) and parsing of key files; the age v1 format
(age-encryption.org/v1); age_identity objects, external pointers that
outlive the call that made them; ciphertext and key files that other age
implementations read.

## Required checks

`Where` names the workflow file under `.github/workflows/` that runs the
check. Add `(own)` when that workflow is the package's own rather than a
call to r-actions.

| Check         | Status    | Where              |
| ------------- | --------- | ------------------ |
| sanitizers    | done      | native-checks.yaml |
| valgrind      | done      | native-checks.yaml |
| rchk          | done      | native-checks.yaml |
| gctorture     | done      | native-checks.yaml |
| analyzers     | done      | native-checks.yaml |
| alloc-failure | done      | alloc-failure.yaml |
| mutation      | gap #45 |                    |
| fuzz          | gap #46 | fuzz.yaml (own)    |
| fuzz-reach    | gap #47 |                    |

`fuzz.yaml` runs both decrypt harnesses under ASan and UBSan, but they fail
only on a crash or sanitizer report. Neither compares its output with
anything, so the row stays a gap until each harness has an oracle.

## Boundaries

One row per boundary the package crosses. An oracle knows the answer:

- a conformance suite or test vectors;
- a reference implementation;
- a round trip;
- equivalent inputs compared;
- the bytes the other side received.

"No crash" is not an oracle.

<!-- markdownlint-disable MD013 -->
| Boundary                                  | Oracle                                                                                      | Carried by                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| age v1 decrypt, X25519 recipient          | C2SP CCTV testkit; reference `age` ciphertexts, including a size sweep across 8 and 64 KiB  | tests/testthat/test-testkit.R, tests/testthat/test-interop-fixtures.R |
| age v1 decrypt, scrypt passphrase         | C2SP CCTV testkit scrypt vectors, including a bad tag and work factor 23                    | tests/testthat/test-testkit.R                                      |
| ASCII armor decode                        | C2SP CCTV testkit armor vectors; reference `age -a` ciphertexts                             | tests/testthat/test-testkit.R, tests/testthat/test-interop-fixtures.R |
| age v1 header, payload and armor (every testkit vector) | the complete C2SP CCTV age testkit at a pinned commit: expected outcome and payload SHA-256 | tests/testthat/test-testkit.R |
| ASCII armor variants (CRLF, outer whitespace, no final EOL, empty last line) | C2SP testkit `armor_*` vectors, and variants of agecrypt's own armor with a known plaintext | tests/testthat/test-testkit.R, tests/testthat/test-armor.R |
| age v1 encrypt, X25519, binary and armor | reference `age` decrypts agecrypt output across the 8, 12 and 64 KiB edges, raw and file paths, two recipients | tests/testthat/test-interop-live.R (platforms.yaml installs `age`) |
| age v1 encrypt, scrypt passphrase         | round trip only; no independent implementation decrypts agecrypt output                     | gap #38                                                          |
| identity key file read                    | reference `age-keygen` key file decrypts reference ciphertext                               | tests/testthat/test-interop-fixtures.R                             |
| identity key file line format (comments, blank lines, surrounding spaces and tabs, CRLF, comment-only files) | the same key given inline: its recipient and the plaintext it decrypts; a comment-only file must hold no identity | tests/testthat/test-identity.R, tests/testthat/test-validation.R |
| identity key file write (`age_keygen`) | reference `age` decrypts with, and `age-keygen -y` reads, a key file agecrypt wrote | tests/testthat/test-interop-live.R |
| ML-KEM-768 key generation, encapsulation, decapsulation (vendored mlkem-native, FIPS 203) | NIST ACVP FIPS 203 vectors (key generation, encapsulation, decapsulation of valid and modified ciphertexts, both key checks); C2SP CCTV strcmp, unlucky and modulus vectors; Go `crypto/mlkem` accumulated hashes over 100 and 10 000 seeded cases | tests/testthat/test-mlkem.R |
| recipient derivation (`age_pubkey`) | `age-keygen -y` output: committed for the fixture key, live for fresh keys | tests/testthat/test-interop-fixtures.R, tests/testthat/test-interop-live.R |
<!-- markdownlint-enable MD013 -->

## Objects

One row per object that outlives the call that made it. "Sequences" is
the test of its out-of-order use (abort then read, use after end, use
after free). The guard columns name the test, or say why the guard
cannot apply.

<!-- markdownlint-disable MD013 -->
| Object                              | Sequences                                                                                              | Fork                                                                | Unwind    | Owner                                                                                  |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------- |
| `age_identity` (external pointer) | free then use, double free, forged and foreign pointers: tests/testthat/test-identity.R, tests/testthat/test-native-safety.R | n/a: heap memory only, no descriptor, process or PID-bound state | no R allocation while secrets are held: pointer and finalizer are made first (`id_new()`, #49); alloc-failure.yaml sweeps both constructors | the finalizer or `age_identity_free()` scrubs and frees; the tag check refuses foreign pointers |
<!-- markdownlint-enable MD013 -->

## Limits

One row per limit the package enforces. "Straddled by" is the test of
`limit - 1`, `limit` and `limit + 1` on every path that reaches it.

<!-- markdownlint-disable MD013 -->
| Limit                                          | Unit                      | Straddled by                                                                          |
| ---------------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------- |
| `IOBUFSIZE` output buffer (8 KiB) | plaintext/ciphertext bytes | tests/testthat/test-roundtrip.R (raw and file), tests/testthat/test-passphrase.R (file) |
| armor buffer `IOABUFRAWSIZE` (12288)           | raw bytes before base64   | tests/testthat/test-roundtrip.R                                                       |
| STREAM chunk `CHUNKLEN` (64 KiB) | plaintext bytes | tests/testthat/test-roundtrip.R (raw and file, binary and armored, 65535 to 65537 and 131071 to 131073) |
| scrypt work factor `log_n` 2..22, R and C | log2 of N | tests/testthat/test-passphrase.R (R: 1, 2, 23), tests/testthat/test-binding-hardening.R (C: 0 to 3, 8, 23); accepting 22 costs 4 GiB, so the 23 reject stands in |
| key file size `KEYFILE_MAX` (1 MiB) | file bytes | tests/testthat/test-binding-hardening.R (1048575 accepted, 1048576 and 1048577 refused) |
| stanza body line length (64 columns) | base64 characters | tests/testthat/test-testkit.R (testkit stanza and armor line vectors) |
| armor whitespace before BEGIN and after END (`AWHITEMAX`, 1024), as reference age 1.4.0 bounds it | bytes: leading counted per whole line without the CR of a CRLF; trailing after the END line's newline | tests/testthat/test-armor.R (leading 1023 and 1024 accepted, 1025 refused, LF and CRLF, one line and many; trailing 1023 accepted, 1024 and 1025 refused; character input at 1023 too); tests/testthat/test-interop-live.R compares the trailing edge, and from age 1.4.0 the leading one, with reference `age` |
| armor read buffer (`IOABUFREADSIZE`, 8190) | raw armor bytes | tests/testthat/test-armor.R (END line straddling each read, LF and CRLF, intact and corrupted) |
| armor decoded refill (170 lines, 8160 bytes) | decoded bytes | tests/testthat/test-armor.R (a STREAM chunk ending exactly on an 8160 multiple, then a bad line or truncation in the next refill, raw and file, #54; the edge itself, not one byte either side, since a chunk boundary one byte off the edge does not refill from bpeek()) |
| ML-KEM-768 entry-point input sizes (seed 64, encapsulation key 1184, randomness 32, decapsulation key 2400, ciphertext 1088) | bytes | tests/testthat/test-binding-hardening.R (each at length - 1, length + 1 and 0, and as non-raw vectors, refused; the exact length accepted) |
| in-memory stream table `MEMFD_MAX` (8)         | concurrent streams        | n/a: one operation at a time uses at most two slots; tests/testthat/test-binding-hardening.R checks slots are released on error |
<!-- markdownlint-enable MD013 -->
