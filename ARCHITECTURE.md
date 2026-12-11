# ARCHITECTURE — KEMVYRA (target design; implementation catches up per phase)

## Design goals
- Modular, testable, replaceable crypto backends.
- One direction of dependency: higher-level crates depend on lower-level ones; no cycles.
- No secret material crosses the C FFI boundary except as caller-owned opaque buffers with explicit free.
- Deterministic, versioned serialized formats (keys, signatures, `.kvy` envelope).

## Workspace crates and responsibilities

| Crate | Responsibility |
|-------|----------------|
| `kemvyra-core` | Shared error types, `Algorithm`/`Mode` enums, version constant, config structs, common traits. Base dependency for all others. |
| `kemvyra-kem` | ML-KEM-768 keygen/encapsulate/decapsulate + X25519 + hybrid key establishment (HKDF-based combiner). Exposes typed key wrappers with zeroize on drop. |
| `kemvyra-signatures` | ML-DSA-65 keygen/sign/verify; detached signature format (version + algorithm + signature bytes). |
| `kemvyra-encryption` | AEAD (AES-256-GCM), HKDF, versioned `.kvy` envelope writer/reader, streaming chunk engine with per-chunk auth + final record. |
| `kemvyra-keystore` | File-based key persistence: create/import/export/load/save/validate, permission handling, optional Argon2id password protection. |
| `kemvyra-ffi` | `extern "C"` wrappers, handle table, buffer ownership, error code translation, panic containment (`catch_unwind`). Builds cdylib + staticlib. |
| `kemvyra-cli` | Clap-based `kemvyra` binary; orchestrates crates above; output formatting (human/JSON), exit codes, progress, safe overwrite. |

Dependency flow (top → bottom):

```
kemvyra-cli ──► kemvyra-encryption ──► kemvyra-kem ──► kemvyra-core
     │                 │                  │
     │                 └──► kemvyra-keystore ──┘
     └──► kemvyra-signatures ─────────────┘
kemvyra-ffi ──► (encryption, kem, signatures, keystore, core)
```

## Data flows

### File encryption (hybrid mode)
1. Generate ephemeral X25519 keypair and ML-KEM-768 keypair.
2. Encapsulate against recipient ML-KEM public key → `pq_ss`; X25519 agreement with recipient X25519 public key → `ec_ss` (reject all-zero).
3. Combine secrets with HKDF-SHA-256 with explicit domain separation including algorithm IDs, version, mode, sender/recipient public keys, and ciphertext context. Result = File Encryption Key (FEK) + per-stream base key material (see `docs/CRYPTOGRAPHIC-DESIGN.md` for final construction).
4. Stream plaintext in chunks: AES-256-GCM with chunk-index-derived nonces and AAD binding version, chunk index, message/chunk count, and header fields.
5. Write final authentication record over chunk count/header; publish output atomically only after full verification.

### Sign / verify
1. Sign raw file bytes (or canonical digest if documented) with ML-DSA-65 private key.
2. Detached `.sig` file carries version + algorithm ID + signature bytes; verification parses strictly and rejects unknown versions/algorithms.

### FFI boundary
- Rust owns allocations; C owns its own buffers. Every Rust-allocated buffer freed only via `kemvyra_free_buffer` (or typed free functions) to avoid allocator mismatch. All `extern "C"` functions catch panics and validate pointers/lengths before dereference. Null pointers never dereferenced; integer arithmetic checked.

## Security boundaries
- **Trust anchor:** recipient private keys in keystore; OS CSPRNG; OS file permissions.
- **Untrusted inputs:** any file from disk/network (envelope, signature, key files, FFI pointers) must be validated before crypto operations.
- **Secret lifetime:** private keys and derived secrets in zeroizing containers where feasible; explicit statement in `docs/SECURITY-LIMITATIONS.md` that zeroize is best-effort.

## Implementation status
Target design above; current repo contains bootstrap governance docs only. Update this table as crates land (see `TASKS.md`, `PROGRESS.md`).
