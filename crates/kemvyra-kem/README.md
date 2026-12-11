# kemvyra-kem

Key establishment for [KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA):
ML-KEM-768 (FIPS 203), X25519 (RFC 7748) and an experimental X25519 + ML-KEM-768
hybrid with an HKDF-SHA-256 combiner.

The cryptographic primitives are the RustCrypto implementations
(`ml-kem 0.3`, `x25519-dalek 3.0`). This crate only performs encoding,
validation, domain separation and secret handling.

## What is in the box

- `kem_keygen()` — ML-KEM-768 keypair (1184-byte encapsulation key, 64-byte
  decapsulation seed).
- `ml_kem::encapsulate` / `ml_kem::decapsulate` — raw ML-KEM-768.
- `x25519::keygen` / `x25519::agree` — X25519 with all-zero shared-secret
  rejection.
- `hybrid_keygen()`, `hybrid::encapsulate`, `hybrid::decapsulate` — X25519 +
  ML-KEM-768, transcript-bound through HKDF-SHA-256.

## Hybrid combiner

The combiner is **KEMVYRA-defined** and marked **experimental**. It derives the
final secret with HKDF-SHA-256 over the concatenated X25519 and ML-KEM shared
secrets, binding both public keys, the ML-KEM ciphertext and the ephemeral
X25519 public key into the transcript. There is no silent fallback: if either
component fails, encapsulation/decapsulation fails. The construction has not had
independent review; see `docs/CRYPTOGRAPHIC-DESIGN.md`.

## Example

```rust
use kemvyra_kem::{hybrid::encapsulate, hybrid_keygen};

let keys = hybrid_keygen();
let e = encapsulate(&keys.kem_public, &keys.x25519_public).expect("encapsulate");
let ss = kemvyra_kem::hybrid::decapsulate(
    &keys.kem_secret,
    &keys.x25519_secret,
    &e.kem_ciphertext,
    &e.ephemeral_public,
)
.expect("decapsulate");
assert_eq!(ss.as_slice(), e.shared_secret.as_slice());
```

## Security notes

- Secrets are returned in `zeroize::Zeroizing` containers where practical;
  zeroization is best-effort against copies made by the allocator or backend.
- ML-KEM decapsulation uses FIPS 203 implicit rejection, so a wrong key does not
  raise an error at this layer; authenticity is proven by the AEAD that consumes
  the secret.
- Not CMVP-validated. See `SECURITY.md`.

License: MIT OR Apache-2.0.
