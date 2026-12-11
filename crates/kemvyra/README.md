# kemvyra

Facade crate for [KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA), the
post-quantum cryptography toolkit. Depend on one crate and enable only the
features you use; the individual crates are also published separately.

```toml
[dependencies]
kemvyra = { version = "0.1", default-features = false, features = ["encryption", "kem"] }
```

## Features

| Feature | Enables | Crate |
|---------|---------|-------|
| `kem` | ML-KEM-768, X25519, hybrid | `kemvyra-kem` |
| `signatures` | ML-DSA-65 | `kemvyra-signatures` |
| `encryption` | `.kvy` envelopes | `kemvyra-encryption` |
| `keystore` | protected key files | `kemvyra-keystore` |
| `full` / default | all of the above | — |

`kemvyra-core` is always available as `kemvyra::core`.

## Example

```rust
use kemvyra::core::{EnvelopeConfig, Mode};
use kemvyra::encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use kemvyra::kem;

let keys = kem::kem_keygen();
let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
let (envelope, _) = encrypt_bytes(b"hello", &recipient, EnvelopeConfig::default())
    .expect("encrypt");
let identity = IdentitySecret::new(Mode::Pqc, keys.secret, zeroize::Zeroizing::new(Vec::new()))
    .expect("identity");
let (plaintext, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
assert_eq!(plaintext, b"hello");
```

The `prelude` re-exports the common types and functions:

```rust
use kemvyra::prelude::*;
```

## Underlying crates

- `kemvyra-core` — identifiers, errors, configuration.
- `kemvyra-kem` — ML-KEM-768, X25519, experimental hybrid.
- `kemvyra-signatures` — ML-DSA-65.
- `kemvyra-encryption` — authenticated `.kvy` envelopes.
- `kemvyra-keystore` — versioned key files with Argon2id protection.

## Security status

Pre-1.0. ML-KEM and ML-DSA use the RustCrypto implementations of the final FIPS
203/204 standards and have not been CMVP-validated here. The hybrid combiner is
KEMVYRA-defined and marked experimental. See `SECURITY.md`,
`docs/CRYPTOGRAPHIC-DESIGN.md` and `docs/SECURITY-LIMITATIONS.md`.

License: MIT OR Apache-2.0.
