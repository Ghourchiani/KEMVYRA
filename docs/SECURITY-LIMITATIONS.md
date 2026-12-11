# Security limitations and non-goals

This document states what KEMVYRA **does not** protect against and where its
assurance ends. It is part of the honest interface of the project.

## 1. Not a validated cryptographic module

- KEMVYRA uses the RustCrypto implementations of ML-KEM-768 (FIPS 203),
  ML-DSA-65 (FIPS 204), X25519 (RFC 7748), HKDF-SHA-256 (RFC 5869), AES-256-GCM
  (SP 800-38D) and Argon2id (RFC 9106).
- **No CMVP / FIPS 140-3 validation is claimed for this codebase.** "Implements
  a FIPS algorithm" is not the same as "is a validated module." If you need
  validation, use a validated product.
- The hybrid combiner is **KEMVYRA-defined and experimental**. It has not had
  independent cryptographic review.

## 2. Side channels

- The RustCrypto primitives are written with constant-time goals where the
  authors could, but KEMVYRA does not claim side-channel resistance under a
  shared-cache, branch-predictor or power adversary.
- Argon2id, AES-GCM and the KEM/DSA implementations may have data-dependent
  memory access in ways documented by their upstream authors.
- Do not run this on hardware you do not trust with the plaintext or the keys.

## 3. Zeroization is best-effort

- Secret material is wrapped in `zeroize::Zeroizing` where practical, but copies
  may exist in the allocator, in kernel buffers, in swap, or inside the
  third-party primitive. Rust does not guarantee erasure of every copy.
- On Windows, pagefile contents are outside the project's control.
- Keys written to disk as raw bytes are only as protected as the file
  permissions and the disk encryption underneath.

## 4. Metadata

- The `.kvy` header is **not encrypted**. It reveals the format version, suite
  (pqc vs hybrid), KEM ciphertext length, salt length, chunk count and chunk
  size. It is authenticated during decryption, but it is visible before that.
- File **lengths** are observable and reveal approximate plaintext size.
- Key file headers reveal the key kind, protection scheme and Argon2 parameters.

## 5. Key management is file-based

- There is no HSM, smartcard, TPM sealing, cloud KMS or threshold scheme in v1.
- A stolen secret key file, or a stolen password, is game over for the data it
  protects.
- Password-based protection depends on password entropy. Argon2id slows offline
  guessing; it does not make a weak password strong.
- The CLI reads passwords from `--password` or `KEMVYRA_PASSWORD`. Both can leak
  through shell history, process listings or environment inspection on a
  compromised host.

## 6. Operational assumptions

- The recipient public key you encrypt to is the right one. KEMVYRA does not
  provide a PKI, trust-on-first-use store or key transparency log.
- The system clock, OS CSPRNG and filesystem behave. A broken RNG breaks
  everything; KEMVYRA surfaces RNG errors but cannot detect a subtly biased one.
- Decryption of an untrusted envelope is bounded by the header limits, but a
  hostile file can still cause CPU/IO work proportional to its declared size.

## 7. Out of scope for v1

Quantum simulators, QPUs, Silq/Q#, web dashboard, cloud KMS/HSM, blockchain,
IoT/PLC, multi-recipient envelopes, distributed KMS, microservices and database
backends are explicitly out of scope. See `PROJECT_CHARTER.md`.

## 8. What would raise assurance

Independent cryptographic review of the hybrid combiner and the envelope
construction, a third-party audit of the FFI boundary, reproducible builds,
fuzzing at scale, and a CMVP-validated backend if regulated deployment is
required. None of these are claimed today.
