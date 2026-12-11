# Introducing KEMVYRA: a Rust-native post-quantum cryptography toolkit

Post-quantum cryptography (PQC) is the practical answer to a simple problem:
the public-key algorithms we rely on today - RSA, ECDH, ECDSA - depend on
math that a sufficiently large quantum computer running Shor's algorithm
could solve. The hardware does not exist yet at that scale, but the threat
already shapes what we should build: encrypted traffic recorded today can be
decrypted later once the hardware arrives. This is the "harvest now, decrypt
later" problem, and it means migration starts before the quantum computer.

NIST finalized the first PQC standards in 2024: FIPS 203 (ML-KEM), FIPS 204
(ML-DSA) and FIPS 205 (SLH-DSA). Good implementations already exist in the Rust
ecosystem - notably RustCrypto's `ml-kem` and `ml-dsa` crates. So why another
project?

Because implementing an algorithm is only half of using cryptography. A
developer who wants to protect files, exchange keys or sign artifacts needs
the rest of the stack:

- container formats that are versioned and authenticated,
- hybrid key exchange so a new algorithm can be combined with a proven one,
- key storage with sensible defaults,
- a command-line tool and a C ABI so non-Rust code can participate,
- documentation that is honest about what is and is not proven.

KEMVYRA is that composition layer, written in Rust. It packages ML-KEM-768,
ML-DSA-65, X25519, a hybrid X25519 + ML-KEM-768 exchange, AES-256-GCM
streaming file encryption in a `.kvy` format, Argon2id-protected key files, a
CLI, a Rust API and a C ABI in one small workspace of eight crates.

What it is not:

- It is not a quantum computer simulator or a quantum programming framework.
  It is classical cryptography for the post-quantum transition.
- It is not production-ready. Version 0.1.0 is experimental, has not been
  independently audited, and the hybrid combiner is a KEMVYRA-defined
  construction that still needs external review.
- It does not claim FIPS validation. Using a standardized algorithm is not the
  same as being a validated module.

If you are a Rust developer, a security engineer or someone migrating a
system, the repository is organized so you can use one crate or the whole
toolkit: `kemvyra` re-exports everything behind feature flags, and the C ABI
lets non-Rust code use the same primitives.

The project is looking for exactly the kind of feedback that a young
cryptographic library needs: code review, test vectors, format critique and
independent analysis. If that is you, start with the README and the security
limitations document - they are written to be read before the code.

*KEMVYRA 0.1.0 is experimental and has not undergone a complete independent
cryptographic security audit.*
