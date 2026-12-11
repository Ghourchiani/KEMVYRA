# kemvyra-keystore

Versioned key files with optional password protection for
[KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA).

A key file is a small, fully specified binary container (`KKEY` magic) that
stores one key of a known `KeyKind`. Public keys carry a SHA-256 corruption
check. Secret keys are either stored raw (mode `0600` on Unix is the only
protection) or sealed with Argon2id (RFC 9106) and AES-256-GCM (SP 800-38D).

## What is in the box

- `write_secret` / `read_secret` — secret key files, optional password.
- `write_public` / `read_public` — public key files.
- `inspect` — metadata without decrypting (kind, protection, Argon2 params).
- `Argon2Params` — default 19 MiB / 2 iterations / 1 lane (OWASP minimum).
- `Protection` — `None` or `Argon2id`.

## Example

```rust
use kemvyra_core::KeyKind;
use kemvyra_keystore::{read_secret, write_secret};

let dir = tempfile::tempdir().expect("tempdir");
let path = dir.path().join("kem.key");
write_secret(&path, KeyKind::KemDecapsulation, &[7u8; 64], Some("correct horse"))
    .expect("write");
let (kind, key) = read_secret(&path, Some("correct horse")).expect("read");
assert_eq!(kind, KeyKind::KemDecapsulation);
assert_eq!(key.as_slice(), &[7u8; 64]);
```

## Format

```
magic "KKEY" | version u8 | kind u8 | protection u8 | reserved u8 |
[ if protected: salt[16] | m_kib u32 | t u32 | p u32 | nonce[12] ] |
payload_len u32 | payload | digest[32]
```

The digest is SHA-256 over every preceding byte. The AEAD AAD binds the header
prefix including the sealed payload length, so truncation or header edits fail
authentication.

## Security notes

- Argon2id parameters are recorded in the file and validated on read; hostile
  parameters (very large memory cost) are bounded before use.
- Windows ACLs are not modified. On Unix, secret files are created `0600`.
- Passwords are never logged; `KEMVYRA_PASSWORD` is the CLI path.
- Not CMVP-validated. See `docs/SECURITY-LIMITATIONS.md`.

License: MIT OR Apache-2.0.
