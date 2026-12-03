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
| alloc-failure | gap #44 |                    |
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
| age v1 decrypt, X25519 recipient          | C2SP CCTV vectors; reference `age` ciphertexts, including a size sweep across 8 and 64 KiB  | tests/testthat/test-vectors.R, tests/testthat/test-interop-fixtures.R |
| age v1 decrypt, scrypt passphrase         | C2SP CCTV scrypt vectors, including a bad tag and work factor 23                            | tests/testthat/test-vectors.R                                      |
| ASCII armor decode                        | C2SP CCTV armor vectors; reference `age -a` ciphertexts                                     | tests/testthat/test-vectors.R, tests/testthat/test-interop-fixtures.R |
| age v1 header parse (malformed input)     | C2SP CCTV malformed vectors, a curated 11-vector subset of the testkit                      | gap #41                                                          |
| age v1 encrypt, X25519, binary and armor  | round trip only; no reference implementation decrypts agecrypt output                       | gap #37                                                          |
| age v1 encrypt, scrypt passphrase         | round trip only; no independent implementation decrypts agecrypt output                     | gap #38                                                          |
| identity key file read                    | reference `age-keygen` key file decrypts reference ciphertext                               | tests/testthat/test-interop-fixtures.R                             |
| identity key file write (`age_keygen`)    | round trip only; reference `age` never reads a key file agecrypt wrote                      | gap #39                                                          |
| recipient derivation (`age_pubkey`)       | format regex and determinism only; not compared with `age-keygen -y`                        | gap #40                                                          |
<!-- markdownlint-enable MD013 -->

## Objects

One row per object that outlives the call that made it. "Sequences" is
the test of its out-of-order use (abort then read, use after end, use
after free). The guard columns name the test, or say why the guard
cannot apply.

<!-- markdownlint-disable MD013 -->
| Object                              | Sequences                                                                                              | Fork                                                                | Unwind    | Owner                                                                                  |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------- |
| `age_identity` (external pointer)   | free then use, double free, forged and foreign pointers: tests/testthat/test-identity.R, tests/testthat/test-native-safety.R | n/a: heap memory only, no descriptor, process or PID-bound state     | gap #49 | the finalizer or `age_identity_free()` scrubs and frees; the tag check refuses foreign pointers |
<!-- markdownlint-enable MD013 -->

## Limits

One row per limit the package enforces. "Straddled by" is the test of
`limit - 1`, `limit` and `limit + 1` on every path that reaches it.

<!-- markdownlint-disable MD013 -->
| Limit                                          | Unit                      | Straddled by                                                                          |
| ---------------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------- |
| `IOBUFSIZE` output buffer (8 KiB)              | plaintext/ciphertext bytes | raw path: tests/testthat/test-roundtrip.R; file path not straddled: gap #42       |
| armor buffer `IOABUFRAWSIZE` (12288)           | raw bytes before base64   | tests/testthat/test-roundtrip.R                                                       |
| STREAM chunk `CHUNKLEN` (64 KiB)               | plaintext bytes           | gap #42                                                                             |
| scrypt work factor `log_n` 2..22, R and C      | log2 of N                 | gap #43                                                                             |
| key file size `KEYFILE_MAX` (1 MiB)            | file bytes                | gap #48                                                                             |
| stanza body line length (64 columns)           | base64 characters         | gap #41                                                                             |
| in-memory stream table `MEMFD_MAX` (8)         | concurrent streams        | n/a: one operation at a time uses at most two slots; tests/testthat/test-binding-hardening.R checks slots are released on error |
<!-- markdownlint-enable MD013 -->
