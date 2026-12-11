# KEMVYRA v0.1.0 - Release Notes

First public release of the KEMVYRA post-quantum cryptography toolkit.
Experimental software: see the disclaimer at the end.

## Highlights

- Post-quantum KEM and signatures in one Rust workspace, with a CLI, a Rust
  API and a C ABI.
- Authenticated streaming file encryption in a versioned `.kvy` format.
- Docker-first reproducible build and test profiles.

## Supported algorithms

| Purpose | Algorithm | Standard |
|---------|-----------|----------|
| Key encapsulation | ML-KEM-768 | FIPS 203 |
| Signatures | ML-DSA-65 | FIPS 204 |
| Classical agreement | X25519 | RFC 7748 |
| Hybrid KEM | X25519 + ML-KEM-768 | KEMVYRA-defined, experimental |
| KDF | HKDF-SHA-256 | RFC 5869 |
| AEAD | AES-256-GCM | SP 800-38D |
| Password KDF | Argon2id | RFC 9106 |

## CLI

`kemvyra` with `version`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`,
`inspect` and `benchmark`; human or `--json` output; documented exit codes;
overwrite protection.

## Rust API

Eight crates: `kemvyra-core`, `kemvyra-kem`, `kemvyra-signatures`,
`kemvyra-encryption`, `kemvyra-keystore`, `kemvyra-ffi`, `kemvyra-cli` and the
`kemvyra` facade with feature flags (`kem`, `encryption`, `signatures`,
`keystore`, `full`).

## File encryption

`.kvy` envelopes: versioned header, authenticated metadata, per-chunk
AES-256-GCM with index/order/truncation detection, final authentication
record, atomic temp-file rename. Chunk size 4 KiB to 16 MiB (default 1 MiB).

## FFI

C ABI (`cdylib` + `staticlib`) with `kemvyra.h`, validated pointer/length
pairs, panic containment, explicit buffer ownership and stable numeric error
codes. The C example under `examples/c` compiles and runs.

## Verification (this release)

- 80 tests pass (`cargo test --workspace`), 0 failures.
- clippy at `-D warnings`, rustfmt and rustdoc at `-D warnings`: clean.
- `cargo audit` / `cargo deny`: no known vulnerabilities; policies pass.
- Fuzz smoke: three targets, bounded runs, no crashes.
- `cargo package --list`: succeeds for all eight crates.
- Miri on `kemvyra-core` and AddressSanitizer on `kemvyra-encryption`:
  clean.

## Known limitations

- No independent cryptographic or security audit.
- The hybrid combiner is experimental and unreviewed.
- KAT and differential testing are incomplete; long fuzzing campaigns are
  future work.
- Windows key-file ACL protection is not implemented.
- Side-channel resistance is not comprehensively established.
- No FIPS validation.

## Disclaimer

KEMVYRA v0.1.0 is an experimental cryptographic toolkit. It has not undergone
a complete independent cryptographic security audit and must not be relied
upon as the sole protection for production-critical or highly sensitive data.

Dual-licensed MIT OR Apache-2.0. Nothing is published to any registry by this
project without explicit operator approval.
