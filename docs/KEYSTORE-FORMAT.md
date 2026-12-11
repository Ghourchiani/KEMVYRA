# KEMVYRA key file format (`KKEY`) — v1

> Status: **implemented** in `kemvyra-keystore`. This document and the code are
> kept in the same commit. All integers are big-endian.

## 1. General conventions

- Magic: ASCII `KKEY` (4 bytes) at offset 0.
- `u8/u16/u32/u64`: unsigned big-endian.
- A key file stores exactly one key of a known `KeyKind`.
- Maximum file size 64 KiB; maximum payload 4096 bytes.
- A SHA-256 digest covers every byte before the digest itself.
- Unknown `format_version`, `key_kind` or `protection` are rejected.

## 2. Layout

```
+------------------+--------+-----------------------------------------------+
| field            | size   | notes                                         |
+------------------+--------+-----------------------------------------------+
| magic            | 4      | "KKEY"                                        |
| format_version   | 1      | 0x01                                          |
| key_kind         | 1      | see Section 3                                        |
| protection       | 1      | 0x00 = none, 0x01 = Argon2id + AES-256-GCM    |
| reserved         | 1      | must be zero; reject otherwise               |
+------------------+--------+-----------------------------------------------+
| (protection == 0x01)                                                     |
| salt             | 16     | random per file                               |
| m_kib            | 4      | Argon2 memory cost in KiB                     |
| t                | 4      | Argon2 iterations                             |
| p                | 4      | Argon2 parallelism                            |
| nonce            | 12     | AES-256-GCM nonce for the payload             |
+------------------+--------+-----------------------------------------------+
| payload_len      | 4      | length of `payload`                           |
| payload          | var    | raw key, or ciphertext || tag                 |
| digest           | 32     | SHA-256 over all preceding bytes              |
+------------------+--------+-----------------------------------------------+
```

The fields between `reserved` and `payload_len` exist **only** when
`protection == 0x01`. When `protection == 0x00`, `payload_len` follows
`reserved` directly.

## 3. Key kinds

| Value | Kind | Secret | Typical payload |
|-------|------|--------|-----------------|
| 0x01 | ML-KEM-768 encapsulation key | no | 1184 |
| 0x02 | ML-KEM-768 decapsulation key seed | yes | 64 |
| 0x03 | X25519 public key | no | 32 |
| 0x04 | X25519 secret key | yes | 32 |
| 0x05 | ML-DSA-65 verifying key | no | 1952 |
| 0x06 | ML-DSA-65 signing key seed | yes | 32 |

Public kinds MUST use `protection == 0x00`. A secret kind with
`protection == 0x01` stores `len(key) + 16` bytes (the AES-GCM tag).

## 4. Protection

When `protection == 0x01`:

1. KEK = Argon2id(password, salt, m_kib, t, p, 32 bytes).
2. AAD = every header byte from `magic` through `payload_len` (inclusive).
3. `payload` = AES-256-GCM(KEK, nonce, AAD, raw_key).

The AAD binds the key kind, protection scheme and Argon2 parameters, so an
attacker cannot downgrade a protected key to unprotected without breaking the
tag. The recorded parameters are validated on read against fixed bounds
(memory 8..=1048576 KiB, iterations 1..=64, parallelism 1..=16) before use.

## 5. Write rules

- The file is written to a temporary file in the destination directory, `fsync`ed
  and renamed, so a crash never leaves a truncated key at the destination.
- On Unix, secret key files are created with mode `0600`.
- Existing files are replaced; callers that need a no-overwrite guarantee check
  existence first (the CLI exposes `--force`).

## 6. Read rules

- The digest is verified before any decryption is attempted.
- Trailing bytes after the digest are rejected.
- A wrong password fails AES-GCM authentication; this is reported as
  `AuthenticationFailed`, never as a distinct "wrong password" oracle beyond the
  obvious.
- Protected payloads must be `> 16` and `<= MAX_PAYLOAD` bytes; unprotected
  secret payloads must be `<= 128` bytes.

## 7. Versioning

`format_version = 1` in v1. A new field or protection scheme requires a version
bump; `reserved` stays zero and is rejected when non-zero.
