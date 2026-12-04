# ADR 003: Support post-quantum `mlkem768x25519` recipients

- **Status:** Proposed
- **Recorded:** 2026-12-04
- **Extends:** [001](001-native-agec-backend.md) and
  [002](002-public-api-shape.md), which put post-quantum recipients out of
  scope. Once accepted, the post-quantum line of their out-of-scope lists is
  superseded by this record. Everything else they list stays out.
- **Tracks:** [#79](https://github.com/pedrobtz/agecrypt/issues/79), release
  [v0.2.0 (#81)](https://github.com/pedrobtz/agecrypt/issues/81)

## Context

age added a hybrid post-quantum recipient type in v1.3.0 (December 2025). Its
stanza is `mlkem768x25519`, its public keys are `age1pq1…` and its secret keys
are `AGE-SECRET-KEY-PQ-1…`. age v1.4.0 and rage 0.13.0 generate these keys by
default and warn when X25519 keys are used. The
[announcement](https://age-encryption.org/pq-warning) also says that future
versions will refuse to encrypt to X25519 keys by default
(`AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT`). Decrypting stays allowed.

agecrypt supports only X25519 and scrypt. This causes two problems:

1. **Interoperability.** Users increasingly receive `age1pq1` recipients that
   agecrypt refuses.
2. **Long-term confidentiality.** X25519 ciphertext recorded now can be
   decrypted by a future quantum computer. Only the passphrase mode (scrypt)
   is already post-quantum.

The vendored backend, agec, has had no upstream commit since 1.0.0 (August
2026). It has none of the primitives the new stanza needs: ML-KEM-768,
SHA3-256 and SHAKE256, and HPKE. agec already has X25519, HKDF-SHA256 and
ChaCha20-Poly1305.

Reference age is built in three layers:

1. a small stanza file, `pq.go`;
2. its author's `filippo.io/hpke` library, whose `MLKEM768X25519()` KEM is
   X-Wing from draft-ietf-hpke-pq;
3. Go's standard `crypto/mlkem`, `crypto/sha3` and `crypto/ecdh`.

The stanza wraps the file key with one base-mode HPKE seal. It uses
HKDF-SHA256, ChaCha20-Poly1305 and the info string
`age-encryption.org/mlkem768x25519`. The stanza also carries a `postquantum`
label, so a file cannot mix it with recipients that are not post-quantum.

## Decision

agecrypt implements `mlkem768x25519` natively in three layers, mirroring age.

1. **ML-KEM-768 is vendored, never written.** It comes from
   [mlkem-native](https://github.com/pq-code-package/mlkem-native):
   - It is portable C90 and licensed under Apache-2.0 OR ISC OR MIT.
   - Its C code is proved memory-safe and type-safe.
   - It ships FIPS 202 (SHA-3 and SHAKE).
   - We use only the portable C backend and the ML-KEM-768 parameter set,
     not the assembly backends.
   - It goes in `src/mlkem/`, beside `src/agec/`, with the same provenance
     discipline: a pinned release, an update script, and records in
     `inst/COPYRIGHTS` and `DESCRIPTION`.
   - Its randomness comes from `src/platform.c`, which uses the operating
     system's random number generator.
2. **HPKE and the hybrid KEM are package-owned code.**
   - Only what age uses is implemented: base mode, the MLKEM768-X25519 KEM
     (X-Wing), HKDF-SHA256 and ChaCha20-Poly1305.
   - It is built on agec's primitives and layer 1.
   - It is checked against the draft's test vectors and RFC 9180's.
3. **The stanza lives in the agec fork.**
   - It goes on its own branch of `pedrobtz/agec`, written in agec's style
     next to `x25519.c`, and is offered upstream
     ([#78](https://github.com/pedrobtz/agecrypt/issues/78)).
   - It is imported as a `vendor-*` tag in the usual way.
   - Layers 1 and 2 are placed so that agec can take them too.

The R API extends the existing functions and adds no parallel set:

- `recipients=` accepts `age1pq1…` strings alongside `age1…` ones.
- `identities=` and `age_identity()` accept `AGE-SECRET-KEY-PQ-1…` inline and
  in key files.
- `age_pubkey()` returns `age1pq1…` for post-quantum identities.
- Encrypting to post-quantum and X25519 recipients together is refused with
  `age_error_recipient`, as age refuses it. The age spec's `postquantum`
  label rule requires this.
- Only documentation marks X25519 as not post-quantum. Like the Go and Rust
  libraries, agecrypt prints no runtime warning.
- The error classes are unchanged.

Secrecy rules carry over to the new key type. Post-quantum secret keys are
held in the same opaque native allocation and scrubbed in the same way. Key
files are still read in C. No message, print method or coercion shows them.

## Open questions

The maintainer decides these before Stage 4. Each one has a recommendation.

1. **`age_keygen()` key type and default.**
   - *Recommendation:* add a `post_quantum = TRUE` argument and make
     post-quantum the default, as age 1.4.0 did. `post_quantum = FALSE` gives
     X25519.
   - *Why the change is acceptable:* existing calls keep working and return a
     valid identity.
   - *What changes:* the recipient string becomes much longer (about 1,950
     characters, for a 1,216-byte public key), and age before 1.3.0 cannot
     encrypt to it. Both go under `## Breaking changes` in `NEWS.md`.
2. **Waiting for upstream.**
   - *Recommendation:* do not block on agec upstream. Build layer 3 on the
     fork either way.
   - If upstream answers #78 with its own plan before Stage 3, follow it
     instead.

## Consequences

- agecrypt gains a second vendored C library, with its own updates, licence
  records and compiled-code checks. The CRAN rule against `printf`, `abort`,
  `exit` and system RNGs applies to it as well.
- The package owns the HPKE and hybrid KEM code, a new piece of cryptographic
  code. Its only oracles are published test vectors and reference age. These
  are required in its stage, with fuzzing and the full native check set.
- Interop tests need reference age 1.3.0 or later. CI installs a pinned
  release binary in place of Ubuntu's age 1.1.1.
- Files encrypted to `age1pq1` recipients by agecrypt can be read only by age
  1.3.0 or later, rage 0.13.0 or later, or another implementation with the
  stanza.

## Rejected alternatives

- **Write ML-KEM ourselves.** Implementing it correctly and in constant time
  is a specialist task. A verified, maintained implementation exists.
- **liboqs.** Too large for a vendored CRAN dependency, and it brings much
  more than one KEM.
- **PQClean.** Public domain and simple, but its own documentation says it is
  not production code, and it is less actively maintained than mlkem-native.
- **Call the age CLI.** ADR 001 and the package `CLAUDE.md` allow the CLI as a
  test oracle only, never as a runtime backend.
- **Wait for agec upstream.** Its last commit is 1.0.0. Meanwhile age has
  already made post-quantum keys the default.
- **Hardware and tag recipients** (`age1tagpq1`, `mlkem768p256tag`). These
  stay out of scope with hardware and plugin recipients.
