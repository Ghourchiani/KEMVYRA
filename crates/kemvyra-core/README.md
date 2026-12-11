# kemvyra-core

Shared vocabulary for the [KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA) post-quantum
cryptography toolkit: algorithm and suite identifiers, key kinds, byte-size
constants, envelope configuration and the common error type.

This crate contains **no cryptographic implementation**. It exists so that
`kemvyra-kem`, `kemvyra-signatures`, `kemvyra-encryption`, `kemvyra-keystore`,
`kemvyra-ffi` and `kemvyra-cli` agree on the exact identifiers and limits that
are written to disk and passed across the C ABI.

## What is in the box

- `KemAlgorithm` — `MlKem768` (`0x01`).
- `SignatureAlgorithm` — `MlDsa65` (`0x01`).
- `Mode` — `Pqc` (`0x01`), `Hybrid` (`0x02`).
- `KeyKind` — six stable key identifiers with `is_secret()`.
- `sizes` — ML-KEM-768, ML-DSA-65, X25519 and AES-GCM byte lengths.
- `EnvelopeConfig` — validated chunk size (4 KiB ..= 16 MiB, default 1 MiB).
- `Error` / `Result` — one error enum with a stable numeric `code()`.

Every identifier maps to a fixed byte written into key files and `.kvy`
envelopes. Changing a value is a format breaking change.

## Example

```rust
use kemvyra_core::{EnvelopeConfig, KeyKind, Mode};

assert_eq!(Mode::Hybrid.suite_id(), 0x02);
assert!(KeyKind::KemDecapsulation.is_secret());
assert_eq!(EnvelopeConfig::default().chunk_size, 1024 * 1024);
assert!(EnvelopeConfig::new(1).is_err()); // below the 4 KiB floor
```

## Stability

Pre-1.0. Identifiers are treated as frozen format constants regardless of
crate version. Do not serialize these values outside the formats documented in
`docs/`.

License: MIT OR Apache-2.0.
