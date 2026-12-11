# KEMVYRA Envelope Format (`.kvy`) — v1 specification

> Status: **draft target; implementation in Phase 6 must match exactly or this document is updated in the same commit.** All integers are **big-endian** unless stated. All offsets are byte offsets.

## 1. General conventions
- Magic: ASCII `KVY1` (4 bytes) at offset 0.
- `u8/u16/u32/u64`: unsigned big-endian.
- Variable-length fields are length-prefixed with `u32` unless a fixed size is specified.
- Unknown `format_version` or `suite_id` MUST be rejected.
- Trailing bytes after the final record MUST be rejected.
- Maximum sizes are enforced before allocation; see Section 7.

## 2. Envelope layout (PQ mode, v1)

```
+----------------------+-------------+----------------------------------------+
| Field                | Size        | Notes                                  |
+----------------------+-------------+----------------------------------------+
| magic                | 4           | "KVY1"                                 |
| format_version       | 1           | 0x01                                   |
| suite_id             | 1           | 0x01 = ML-KEM-768 + AES-256-GCM        |
|                      |             | 0x02 = Hybrid X25519+ML-KEM-768 + ...   |
| flags                | 1           | bit0=streaming, bit1=has_metadata, ...  |
| reserved             | 1           | must be zero; reject otherwise         |
| kem_ciphertext_len   | 4           | length of kem_ciphertext               |
| kem_ciphertext       | variable    | ML-KEM ciphertext (1088 for 768)       |
| ec_ephemeral_pub_len | 4           | 0 for suite 0x01; 32 for suite 0x02    |
| ec_ephemeral_pub     | variable    | X25519 ephemeral public key            |
| salt_len             | 4           | 16..=64                                |
| salt                 | variable    | random per file                        |
| wrap_nonce           | 12          | AES-GCM nonce for FEK wrap             |
| chunk_count          | 8           | number of plaintext chunks             |
| chunk_plaintext_size | 4           | fixed size for all but last chunk      |
| reserved2            | 4           | zero                                    |
| header_digest        | 32          | SHA-256 over all preceding header bytes|
| wrapped_fek_len      | 4           | 48 for v1 (32-byte FEK + 16-byte tag)  |
| wrapped_fek          | variable    | AES-256-GCM ciphertext||tag            |
+----------------------+-------------+----------------------------------------+
| chunk records ...                                                        |
+----------------------+-------------+----------------------------------------+
| final record                                                             |
+----------------------+-------------+----------------------------------------+
```

Notes:
- `header_digest` covers bytes `[0, header_digest offset)` — i.e., everything before the digest field. It binds version/suite/params into the FEK unwrap AAD and the final record.
- The FEK wrap AAD is the full header bytes including `header_digest` but excluding `wrapped_fek` itself.
- `chunk_plaintext_size` is the plaintext bytes per chunk (implementation default 1 MiB; must be documented and consistent).

## 3. Chunk record (v1)

```
+----------------+--------+--------------------------------------------+
| field          | size   | notes                                      |
+----------------+--------+--------------------------------------------+
| chunk_index    | 8      | 0-based, strictly increasing               |
| plaintext_len  | 4      | bytes in this chunk (last may be smaller)  |
| nonce          | 12     | random per chunk (unique under chunk key)  |
| ciphertext_len | 4      | plaintext_len + 16 (tag)                   |
| ciphertext     | var    | AES-256-GCM ciphertext||tag                |
+----------------+--------+--------------------------------------------+
```

Per-chunk key: `HKDF-Expand(fek, info = "KEMVYRA chunk v1" || suite_id || chunk_index_u64_be, 32)`.
AAD: `magic || format_version || suite_id || chunk_index_u64_be || chunk_count_u64_be || plaintext_len_u32_be || header_digest`.
Rules:
- `chunk_index` MUST equal the expected next index; duplicates/reordering ⇒ reject.
- `plaintext_len` MUST equal `chunk_plaintext_size` for all chunks except the last; last in `1..=chunk_plaintext_size` (empty file ⇒ chunk_count = 0 and no chunks).
- Ciphertext tag verification failure ⇒ abort entire decryption.

## 4. Final record (v1)

```
+----------------+--------+--------------------------------------------------+
| field          | size   | notes                                            |
+----------------+--------+--------------------------------------------------+
| magic_final    | 4      | "KVYF"                                           |
| chunk_count    | 8      | must equal header chunk_count                    |
| header_digest  | 32     | must equal header_digest                         |
| nonce          | 12     | random                                           |
| tag_mac_len    | 4      | 16                                               |
| tag_mac        | 16     | AES-256-GCM tag over empty plaintext with AAD    |
+----------------+--------+--------------------------------------------------+
```

Final key: `HKDF-Expand(fek, info = "KEMVYRA final v1" || suite_id, 32)`.
Final AAD: `"KVYF" || chunk_count_u64_be || header_digest || suite_id`.
A missing or invalid final record ⇒ reject (truncation detection).

## 5. Atomicity and output
- Encrypt/decrypt to `<output>.tmp.<random>` in the destination directory; `fsync` file (and directory on Unix where possible); atomic `rename` on success; delete temp on failure.
- A `.kvy` file is valid only if the entire structure authenticates; partial files are not accepted.

## 6. Empty and large files
- Empty plaintext: `chunk_count = 0`, no chunk records, final record still written.
- Large files: stream chunk-by-chunk; never load full file into memory. `chunk_count` limited by `u64`; practical limits enforced before allocation.

## 7. Limits (v1, enforced)
- `kem_ciphertext_len` ≤ 4096; `ec_ephemeral_pub_len` ∈ {0,32}; `salt_len` ∈ [16,64]; `wrapped_fek_len` = 48; `chunk_plaintext_size` ∈ [4096, 16 MiB] (implementation default 1 MiB); `chunk_count` ≤ 2^40 (practical disk bound); total header ≤ 16 KiB.
- Reject any length that would overflow arithmetic or exceed limits before allocation.

## 8. Versioning
- `format_version = 1` only in v1. Unknown version ⇒ `UnsupportedVersion`.
- `suite_id` values: `0x01` PQ (ML-KEM-768), `0x02` Hybrid (X25519+ML-KEM-768). Unknown ⇒ `UnsupportedSuite`.
- New fields require a format version bump; reserved bytes are zero and rejected if non-zero.

## 9. Inspection (`kemvyra inspect`)
Reads only the header (does not decrypt) and reports: version, suite, flags, sizes, chunk count/size, KEM/ciphertext lengths, and a warning that metadata is authenticated only during decryption.
