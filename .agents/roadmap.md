# Roadmap

Released versions are recorded in [`NEWS.md`](../NEWS.md). This file covers
work after them. Each stage is one pull request with its own issue, under the
version's parent issue. [package-design.md](package-design.md#planned-work)
describes the target behaviour, and
[ADR 003](decisions/003-post-quantum-recipients.md) gives the reasons.

## v0.2.0: post-quantum recipients

Parent issue: [#81](https://github.com/pedrobtz/agecrypt/issues/81). A minor
release: it adds a recipient and identity type, and the
[ADR 003](decisions/003-post-quantum-recipients.md#decisions)
makes post-quantum keys the `age_keygen()` default.

**Gate.** Met 2026-12-04: ADR 003 accepted (closes
[#79](https://github.com/pedrobtz/agecrypt/issues/79)), with
`post_quantum = TRUE` as the `age_keygen()` default.

Every stage adds native code, so every stage runs at the `full` CI tier with
the `full-ci` label. gctorture is a job of `native-checks.yaml` here, not a
caller of its own, and the full profile runs it at step 20, so each stage's
pull request gets the step-20 run with the rest of the full set (recorded
2026-12-04; there is no separate daily schedule to switch on). Each stage
also adds its [assurance.md](assurance.md) rows in the same pull request.

### Stage 1 — ML-KEM-768 backend

Issue [#82](https://github.com/pedrobtz/agecrypt/issues/82). CI: full
(new vendored library). Done 2026-12-04 in [#89](https://github.com/pedrobtz/agecrypt/pull/89).

Vendor mlkem-native at a pinned release (v2.1.0 or later):

- the portable C backend and FIPS 202 only, configured for ML-KEM-768 with a
  package namespace prefix;
- under `src/mlkem/`, with its `LICENSE`;
- randomness supplied by `src/platform.c`;
- every object listed explicitly in `src/Makevars` and `src/Makevars.win`.

Exit criteria:

- `tools/update-vendored-mlkem.sh <tag> <sha>` imports it reproducibly. A new
  `.agents/vendoring-mlkem.md` records the procedure.
- `inst/COPYRIGHTS` and `DESCRIPTION` (`Copyright:`, `Authors@R`) cover it.
- `nm -u` on the built objects shows no `printf`, `abort`, `exit`,
  standard-stream or system-RNG symbols. Any debug code is excluded through
  configuration, never through diagnostic-suppressing pragmas.
- Internal (unexported) native entry points expose key generation from a
  seed, encapsulation with a given randomness, and decapsulation. They exist
  for tests only and follow the `(status, payload)` contract.
- `devtools::check()` 0/0/0 on every R CMD check leg, and the full native
  set is green.

**Tests.**

| Behaviour | Oracle | Test file |
| --- | --- | --- |
| keygen, encaps and decaps byte-exact | NIST ACVP FIPS 203 vectors, ML-KEM-768 groups, committed with provenance | `test-mlkem.R` |
| decaps of a modified ciphertext gives the implicit-rejection key | ACVP modified-ciphertext vectors; CCTV strcmp vector | `test-mlkem.R` |
| encapsulation and decapsulation key checks | ACVP key-check vectors; all 780 CCTV modulus vectors | `test-mlkem.R` |
| rejection sampling past 575 XOF bytes | CCTV unlucky vector (encaps and decaps) | `test-mlkem.R` |
| many seeded keys, random ciphertexts | Go `crypto/mlkem` accumulated hashes, 100 and 10 000 iterations | `test-mlkem.R` |
| bad lengths and types never crash | binding-hardening style direct `.Call`s, each size at length - 1 and + 1 | `test-binding-hardening.R` |

**Deviation, 2026-12-04.** The C2SP CCTV ML-KEM key-generation and
accumulated vectors were planned as the main oracle, but they follow the
FIPS 203 draft: its key generation hashes `d` where the final standard
hashes `d || k`, so a correct final implementation cannot match them.
NIST's ACVP vectors for final FIPS 203 replace them, with Go's accumulated
hashes for breadth. CCTV's strcmp, unlucky and modulus answers did not
change and are kept.

### Stage 2 — HPKE with MLKEM768-X25519

Issue [#83](https://github.com/pedrobtz/agecrypt/issues/83). CI: full
(package-owned cryptographic code).

Package-owned `src/hpke.c`:

- base-mode HPKE seal and open (RFC 9180) with HKDF-SHA256 and
  ChaCha20-Poly1305;
- the MLKEM768-X25519 (X-Wing) KEM from draft-ietf-hpke-pq, with its SHA3-256
  combiner and SHAKE256 key derivation from a 32-byte seed;
- built on agec's X25519, HKDF and ChaCha20-Poly1305 and Stage 1's ML-KEM and
  SHA-3;
- secrets scrubbed on every path; allocation failures return errors.

Exit criteria:

- Byte-exact against the draft's test vectors for this KEM and suite, and
  against `filippo.io/hpke`'s test data where it covers the same suite.
- Internal entry points for tests only, as in Stage 1.
- Alloc-failure sweep (`tools/alloc-exercise.R`) extended to the new paths.
- Full native set green.

**Tests.**

| Behaviour | Oracle | Test file |
| --- | --- | --- |
| X-Wing keygen, encap, decap | draft-ietf-hpke-pq vectors | `test-hpke.R` |
| HPKE seal and open, key schedule | draft vectors; RFC 9180 vectors for the shared HKDF/ChaCha20-Poly1305 key schedule | `test-hpke.R` |
| tampered enc or ciphertext fails, delivers nothing | vector with one byte flipped at each position class | `test-hpke.R` |

### Stage 3 — mlkem768x25519 stanza

Issue [#84](https://github.com/pedrobtz/agecrypt/issues/84). CI: full
(vendored code and a new untrusted-input parser). Includes
[#78](https://github.com/pedrobtz/agecrypt/issues/78), asking agec upstream
first.

On a branch of the agec fork (`feat/mlkem768x25519`), merged and tagged
`vendor-*`, then imported:

- the `mlkem768x25519` stanza: wrap with HPKE info
  `age-encryption.org/mlkem768x25519`, unwrap with strict argument and body
  checks;
- the `age1pq1` and `AGE-SECRET-KEY-PQ-1` Bech32 encodings, including key
  files;
- the `postquantum` label rule: post-quantum and other recipients are not
  mixed in one file.

Exit criteria:

- Every C2SP `hybrid*` vector passes as the testkit expects. The PQ skip in
  `test-testkit.R` and `helper-testkit.R` is removed.
- The fuzz harnesses decrypt with a post-quantum identity too, seeded from the
  hybrid vectors.
- `inst/COPYRIGHTS` and `.agents/vendoring-agec.md` record the new tag.
- Full native set and fuzz green.

**Tests.**

| Behaviour | Oracle | Test file |
| --- | --- | --- |
| hybrid vectors, every expectation | C2SP CCTV age testkit | `test-testkit.R` |
| ciphertext from age >= 1.3.0 decrypts | committed fixtures made by reference age, provenance recorded | `test-interop-fixtures.R` |
| a header mixing PQ and X25519 stanzas is handled as the testkit says | `hybrid_and_x25519` vector | `test-testkit.R` |
| stanza at body-length and argument-count boundaries | testkit plus straddle cases | `test-pq.R` |

### Stage 4 — R interface and reference interop

Issue [#85](https://github.com/pedrobtz/agecrypt/issues/85). CI: full (last
code stage). Includes
[#76](https://github.com/pedrobtz/agecrypt/issues/76) and
[#77](https://github.com/pedrobtz/agecrypt/issues/77).

- `recipients=`, `identities=`, `age_identity()` and `age_pubkey()` take
  post-quantum keys. Mixed post-quantum and X25519 recipients raise
  `age_error_recipient`.
- `age_keygen()` gains `post_quantum = TRUE`, the default (ADR 003,
  decision 1); `post_quantum = FALSE` gives X25519.
- Documentation: roxygen for the key functions and the README say which keys
  are post-quantum and that passphrase mode already is. `NEWS.md` has `## New features` and `## Breaking changes`
  for the new `age_keygen()` default.
- `tools/ci/platform.sh` installs a pinned, checksum-verified reference age
  release binary (>= 1.4.0) in place of the apt package.
  `test-interop-live.R` covers post-quantum in both directions, and the
  leading-whitespace armor cases are then compared too.
- `run_age()` sets `AGE_PQC_REQUIRED=ALLOW_INSECURE` and silences the CLI's
  warnings (#77).

**Tests.**

| Behaviour | Oracle | Test file |
| --- | --- | --- |
| reference age decrypts agecrypt's PQ ciphertext; agecrypt decrypts age's | reference age >= 1.4.0, both directions | `test-interop-live.R` |
| `age_pubkey()` agrees with `age-keygen -y` on PQ key files | reference age | `test-interop-live.R` |
| PQ secret never printed, coerced or echoed in errors | string search on output and conditions | `test-identity.R` |
| mixed recipients refused; error classes | classed conditions plus snapshots | `test-recipients.R`, `test-validation.R` |

### v0.2.0 — Review

Issue [#86](https://github.com/pedrobtz/agecrypt/issues/86).
`pkg-critical-review` on the diff since `0.1.2`, then `pkg-cran-review`, then
the release pull request at the full tier.

### Not in v0.2.0

- Encrypted R-object helpers, connection streaming and `age_version()`
  ([package-design.md](package-design.md#planned-work)) are new API unrelated
  to post-quantum, and wait for a later minor. `age_version()` may be worth
  pulling in once two vendored libraries carry versions.
- [#45](https://github.com/pedrobtz/agecrypt/issues/45) mutation,
  [#46](https://github.com/pedrobtz/agecrypt/issues/46) fuzz oracle and
  [#47](https://github.com/pedrobtz/agecrypt/issues/47) fuzz reach are CI
  projects, not release blockers. #47 becomes more useful once Stage 3 adds
  the new parser.
- Hardware and tag recipients (`age1tagpq1`, `mlkem768p256tag`), SSH and
  plugins stay out of scope.
