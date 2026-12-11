# kemvyra-signatures

ML-DSA-65 (FIPS 204) digital signatures for
[KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA), plus a small `KSIG` detached
signature file container.

The signature primitive is the RustCrypto `ml-dsa 0.1` implementation. Signing
keys are handled as the 32-byte FIPS 204 seed; verifying keys are 1952 bytes and
signatures are 3309 bytes.

## What is in the box

- `keygen()` — ML-DSA-65 keypair (32-byte seed, 1952-byte verifying key).
- `sign(secret, message)`, `verify(public, message, signature)`.
- `public_from_secret(seed)` — deterministic verifying-key derivation.
- `file` module — the `KSIG` container (`sign_file`, `verify_file`,
  `read_signature`, `write_signature`, `decode_signature`) with a SHA-256
  corruption check.

Signing is deterministic, as permitted by FIPS 204. The randomized variant is
not exposed in v1.

## Example

```rust
use kemvyra_signatures::{keygen, sign, verify};

let keys = keygen();
let signature = sign(&keys.secret, b"message").expect("sign");
verify(&keys.public, b"message", &signature).expect("verify");
assert!(verify(&keys.public, b"tampered", &signature).is_err());
```

## Security notes

- Not CMVP-validated. See `SECURITY.md`.
- `verify` returns `Error::AuthenticationFailed` for an invalid signature; a
  malformed signature or key returns a format/key error instead. Callers that
  only care about "valid or not" can treat any error as invalid.
- The `KSIG` container digest is an integrity check, not a signature. The
  signature inside it is what authenticates the message.

License: MIT OR Apache-2.0.
