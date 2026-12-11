# Inside KEMVYRA: architecture of a Rust-native PQC toolkit

KEMVYRA is eight crates in one workspace, layered so each layer only depends on
the ones below it:

```
kemvyra-core        ids, sizes, errors, configuration
kemvyra-kem         ML-KEM-768, X25519, hybrid combiner
kemvyra-signatures  ML-DSA-65, KSIG signature files
kemvyra-encryption  AES-GCM, HKDF, .kvy header, streaming
kemvyra-keystore    KKEY key files (Argon2id optional)
kemvyra-ffi         C ABI (the only unsafe crate)
kemvyra-cli         the kemvyra binary
kemvyra             facade with feature flags
```

The algorithm layer wraps RustCrypto implementations - no cryptography is
written from scratch. What KEMVYRA owns is composition.

**ML-KEM-768 (FIPS 203).** Key encapsulation: a recipient's encapsulation key
(1184 bytes) produces a ciphertext (1088 bytes) and a shared secret; the
decapsulation seed (64 bytes) recovers the same secret. Decapsulation uses
implicit rejection for invalid ciphertexts, so authenticity must come from the
AEAD that consumes the secret.

**ML-DSA-65 (FIPS 204).** Signatures over arbitrary messages, with a 1952-byte
verifying key and a 3309-byte signature. Keys are handled as 32-byte seeds
(the FIPS 204 preferred serialization).

**Hybrid X25519 + ML-KEM-768.** The combiner builds a transcript from both
ciphertexts and both public keys, hashes it into an HKDF salt, and derives a
32-byte key from both shared secrets with a labeled HKDF-SHA-256 expansion.
Both secrets are required - there is no fallback path - and the transcript
binding means substituting any component changes the derived key. It is a
KEMVYRA-defined construction and is marked experimental; standardized
alternatives such as X-Wing (also X25519 + ML-KEM-768) are tracked in the
research docs.

**The `.kvy` envelope.** A versioned header (magic, suite, KEM material, salt,
nonce, chunking parameters, a SHA-256 digest of the header) followed by chunk
records. Each chunk is AES-256-GCM with AAD binding the header digest, chunk
index, total count and plaintext length; a final record authenticates the
count and digest. Reordering, truncation and header substitution therefore
fail authentication rather than producing wrong plaintext. File helpers write
to a temporary file and rename only after everything authenticates.

**Keys.** `KKEY` files carry a kind, a protection scheme, optional Argon2id
parameters and an AES-256-GCM-wrapped payload, all bound by a digest. Unix
secret files get mode 0600; Windows ACL hardening is a documented gap.

**The C ABI.** Every exported function validates pointer/length pairs, catches
panics so nothing unwinds into C, and uses explicit ownership: Rust allocates
output buffers and the caller frees them exactly once.

**Verification.** 80 tests (unit, integration, property, negative, CLI
process, FFI), fuzz targets for envelope parsing, decryption and signature
verification, Miri on the core crate, AddressSanitizer on the encryption crate,
and a Criterion benchmark suite. Official KAT coverage is incomplete
(X25519 RFC 7748 vectors are checked; ML-KEM/ML-DSA ACVP vectors are not yet
wired in).

**What is not proven.** No independent audit, no FIPS validation, no
side-channel review. The architecture is designed to be reviewed - versioned
formats, bounded parsers, explicit errors - but design intent is not
evidence.

*Sources: FIPS 203, FIPS 204, RFC 7748, RFC 5869, SP 800-38D, RFC 9106, and
the RustCrypto `ml-kem`/`ml-dsa` crates.*
