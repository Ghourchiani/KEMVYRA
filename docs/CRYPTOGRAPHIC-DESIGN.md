# Cryptographic Design — KEMVYRA

> Status: **design target; implementation follows Phase 4–6.** Any change here requires a `DECISIONS.md` entry and review. This document is authoritative for the construction; the code must match it or this document must be updated in the same commit.

## 1. Primitives and parameter sets

| Role | Algorithm | Parameters | Standard |
|------|-----------|-----------|----------|
| PQ KEM | ML-KEM | 768 (security category 3) | FIPS 203 (final) |
| Classical ECDH | X25519 | Curve25519 | RFC 7748 |
| Hybrid KEM | X25519 + ML-KEM-768 via HKDF-SHA-256 | — | **KEMVYRA construction (experimental until review)** |
| KDF | HKDF-SHA-256 | extract + expand | RFC 5869 |
| AEAD | AES-256-GCM | 96-bit nonce, 128-bit tag | NIST SP 800-38D |
| PQ Signature | ML-DSA | 65 | FIPS 204 (final) |
| Password KDF | Argon2id | parameters documented per keystore | RFC 9106 |
| RNG | OS CSPRNG (`getrandom`) | — | OS |

**No custom primitives.** ML-KEM is used for key encapsulation only (never as a general-purpose cipher). ML-DSA signs messages; it does not encrypt.

## 2. Key encodings (canonical)
- ML-KEM-768 public key: 1184 bytes; ciphertext: 1088 bytes; decapsulation key encoding per FIPS 203 Section 7.3 (2400 bytes) when serialized raw.
- ML-DSA-65 public key: 1952 bytes; signature: 3309 bytes (FIPS 204 sizes; verify at implementation with the selected crate constants — do not hardcode without a test asserting the crate's constants).
- X25519 public key: 32 bytes; secret: 32 bytes.

All key/signature files carry a versioned header with algorithm ID; loaders reject mismatched algorithm IDs and unknown versions. Raw byte lengths alone are not sufficient validation.

## 3. Hybrid key establishment (X25519 + ML-KEM-768)

### 3.1 Inputs
- Recipient ML-KEM-768 public key `pk_pq` and X25519 public key `pk_ec`.
- Sender generates ephemeral `(sk_ec_e, pk_ec_e)` and encapsulates: `(ct_pq, ss_pq) = Encaps(pk_pq)`.
- Sender computes `ss_ec = X25519(sk_ec_e, pk_ec)`; reject if all-zero.
- `(ct_pq, pk_ec_e)` travel in the envelope.

### 3.2 Combiner (HKDF)
`ikm = ss_ec || ss_pq` (fixed order — documented, not negotiated).
`salt = SHA-256( "KEMVYRA-hybrid-v1" || ct_pq || pk_ec_e || pk_pq || pk_ec )` (binding all public context; length-prefixed fields to avoid ambiguity).
`info = "KEMVYRA hybrid KEM v1" || mode_id || algorithm_suite_id || version`.
`prk = HKDF-Extract(salt, ikm)`; `okm = HKDF-Expand(prk, info, 64)`; split `okm` into `session_key (32)` and `kdf_key (32)` (or derive per-purpose labels: `HKDF-Expand(prk, info || label, len)`; implementation must pick one and document it here).

**Requirements:**
- Both `ss_ec` and `ss_pq` MUST contribute. Omitting either is a protocol violation.
- All-zero `ss_ec` MUST be rejected (low-order point / contributory behavior).
- ML-KEM decapsulation failure MUST abort the operation; no fallback to classical-only.
- Algorithm IDs, mode, and format version are bound into `info` and into AEAD AAD; a downgrade changes the derived key and fails authentication.
- Variable-length inputs are length-prefixed before concatenation.

**Experimental status:** if no standardized hybrid KEM combiner is adopted verbatim, this construction is labeled *experimental, needs external cryptographic review* in `docs/SECURITY-LIMITATIONS.md`, README, and release notes. Do not claim standardization.

### 3.3 Why not naive concatenation
Simply concatenating shared secrets without domain separation/binding allows cross-protocol key reuse and downgrade confusion. HKDF with transcript binding addresses this within the stated model.

## 4. File encryption key schedule (`.kvy`)

Each file gets a fresh random 32-byte **File Encryption Key (FEK)** generated from OS CSPRNG, independent of the KEM (defense in depth and simpler streaming). The hybrid/PQ KEM secret wraps the FEK:

- `wrap_key = HKDF(hybrid_or_pq_secret, salt = envelope_salt, info = "KEMVYRA fek wrap v1" || header_digest, 32)`.
- `wrapped_fek = AES-256-GCM(wrap_key, nonce = wrap_nonce, plaintext = FEK, aad = header_without_wrap)`.

Alternatively FEK is derived directly from the KEM secret; the chosen approach MUST be one of these and is documented with the envelope spec. **Decision pending implementation:** prefer wrap (allows key rotation/re-encryption of header without re-encrypting payload).

### 4.1 Per-chunk AEAD
- `chunk_key_i = HKDF-Expand(file_key_material, info = "KEMVYRA chunk v1" || chunk_index_u64_be, 32)` **or** single key with unique nonces. **Requirement:** nonce uniqueness under a key is mandatory. Chosen scheme: derive a per-chunk key from the FEK with HKDF using the chunk index, and use a fixed nonce of zeros is NOT acceptable unless the per-chunk key is unique and never reused. Safer: per-chunk key derivation + random 96-bit nonce stored in chunk record, with uniqueness enforced by construction (fresh key per chunk makes nonce reuse harmless, but still require random nonce). Implementation must state the exact scheme in `docs/ENVELOPE-FORMAT.md` and test it.
- AAD per chunk binds: magic, version, suite ID, chunk index, total chunk count (or "unknown" flag), and chunk plaintext length.
- Final record: AEAD over (chunk_count, header_digest, last_chunk_tag) with a distinct key/nonce domain, so truncation/reordering is detected even if individual chunks verify.

### 4.2 Failure handling
- Any authentication failure aborts; temp output removed; no partial file is published.
- Decrypt to a temp file in the destination directory, fsync (where supported), then atomic rename on success.
- Interrupted encryption leaves no valid `.kvy` (write to temp, rename at end).

## 5. Digital signatures (ML-DSA-65)
- Sign the exact file bytes (streamed through the signer if the crate supports pre-hash/streaming; otherwise hash-then-sign with a documented domain-separated hash — ML-DSA supports pure or pre-hash modes; the mode MUST be documented and fixed).
- Detached signature file structure: magic `KVYSIG\x01`, version, algorithm ID, flags, signature length, signature bytes, and a trailing checksum? (checksum is not security; optional). Verification enforces exact length and rejects trailing bytes.
- Domain separation string included in signed context if the API allows (`ctx` parameter in ML-DSA); else documented as not used with rationale.

## 6. Password-based keystore protection (Phase 7)
- Argon2id with documented params (e.g., m=64 MiB, t=3, p=1 as a starting point; calibrate and record). Salt 16 bytes random per file; nonce 12 bytes random for AES-256-GCM wrapping of the private key material.
- Password never logged; wrong password yields a generic authentication error.
- The KDF output is used only to wrap key material; never as a general encryption key for files.

## 7. Constant-time and side-channel notes
- Rely on the selected crates' constant-time implementations for X25519, AES-GCM, ML-KEM, ML-DSA.
- Our own code must not branch on secret bytes; comparisons of tags use the crate's verification (constant-time where provided).
- Software cannot guarantee freedom from all side channels; documented in limitations.

## 8. Test vectors and differential testing
- Use official NIST ACVP/KAT vectors where available for ML-KEM/ML-DSA if the selected crates expose deterministic APIs or test hooks; otherwise rely on crate tests and roundtrip/invariant tests, and state the limitation.
- Do not call two wrappers around the same backend "independent differential testing."
