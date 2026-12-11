# kemvyra-encryption

Authenticated `.kvy` envelope encryption and streaming for
[KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA).

A `.kvy` file is a versioned, self-describing envelope: a KEM (ML-KEM-768, or
the experimental X25519 + ML-KEM-768 hybrid) establishes a secret, HKDF-SHA-256
derives a key-encryption key, AES-256-GCM wraps a random File Encryption Key
(FEK), and AES-256-GCM protects the content in authenticated chunks. A final
record commits to the chunk count and header digest, so truncation, reordering
and header substitution are detected.

## What is in the box

- `encrypt_bytes` / `decrypt_bytes` — in-memory envelopes.
- `encrypt_file` / `decrypt_file` — atomic temp-file-and-rename, never leaves
  partial plaintext, refuses overwrite unless asked.
- `inspect_file` / `inspect_bytes` — read the header without decrypting.
- `RecipientPublic` / `IdentitySecret` — validated key material per mode.
- `streaming::{encrypt_stream, decrypt_stream}` — bounded-memory chunked AEAD.
- `aead`, `kdf`, `envelope` — the building blocks, re-exported for advanced use.

## Example

```rust
use kemvyra_core::{EnvelopeConfig, Mode};
use kemvyra_encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use zeroize::Zeroizing;

let keys = kemvyra_kem::kem_keygen();
let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
let (envelope, info) = encrypt_bytes(b"secret payload", &recipient, EnvelopeConfig::default())
    .expect("encrypt");

let identity =
    IdentitySecret::new(Mode::Pqc, keys.secret, Zeroizing::new(Vec::new())).expect("identity");
let (plaintext, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
assert_eq!(plaintext, b"secret payload");
assert_eq!(info.chunk_count, 1);
```

## Format

The on-disk layout is specified in `docs/ENVELOPE-FORMAT.md`. Header layout:

```
magic | version | suite | flags | reserved |
LP(kem_ct) | LP(ephemeral_pub) | LP(salt) | wrap_nonce |
chunk_count u64 | chunk_size u32 | reserved2 u32 |
digest [32] | wrapped_len u32 | wrapped_fek
```

`LP(x)` is a `u32` big-endian length followed by the bytes. The header digest is
SHA-256 over every byte preceding the digest field. The wrapped-FEK AAD is the
header prefix, the digest and the wrapped length, so any header change breaks
the FEK unwrap.

## Security notes

- The hybrid combiner is experimental and KEMVYRA-defined; see
  `docs/CRYPTOGRAPHIC-DESIGN.md` and `docs/SECURITY-LIMITATIONS.md`.
- ML-KEM implicit rejection means a wrong key surfaces as an AEAD failure, not
  a distinct "wrong key" signal at the KEM layer.
- Nonces are random per chunk; the per-chunk key is derived from the FEK, suite
  and chunk index, so nonce reuse across chunks does not reuse a key.
- Not CMVP-validated. See `SECURITY.md`.

License: MIT OR Apache-2.0.
