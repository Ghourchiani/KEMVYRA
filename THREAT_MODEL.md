# Threat Model — KEMVYRA (initial; expands with implementation)

## Assets
- Recipient **private keys** (ML-KEM decapsulation key, ML-DSA signing key, X25519 static/ephemeral secrets).
- **Plaintext** files and streams; **File Encryption Key (FEK)** and derived AEAD keys.
- **Signatures** and verification public keys (integrity/authenticity claims).
- **Keystore** files and any password-protected key blobs (password-derived keys, Argon2 parameters, salts).
- **Format integrity**: `.kvy` envelope header/metadata/chunk chain/final record.

## Adversary model
- **Passive attacker:** reads ciphertexts, key files if accessible, network captures (if any transport added later); aims to recover plaintext/keys.
- **Active attacker:** modifies, truncates, reorders, duplicates or replays ciphertext chunks, metadata, signatures, or key files; aims to cause undetected corruption or acceptance of forged data.
- **Local attacker:** has user-level process access on the host; attempts memory disclosure, key file theft, log scraping.
- **Supply-chain attacker:** compromises a dependency version/build pipeline.

## Assumptions
- OS CSPRNG (`getrandom`) is secure and correctly seeded.
- Host OS file permissions are honored; user protects private keys and passwords.
- Vetted crypto crates implement algorithms correctly; this project composes them.
- Hybrid construction is treated as **experimental until documented review** (`DECISIONS.md`, `docs/CRYPTOGRAPHIC-DESIGN.md`).

## Threats and countermeasures (initial)

| Threat | Vector | Mitigation | Residual risk |
|--------|--------|-----------|---------------|
| Key substitution | Attacker swaps recipient public key | CLI displays fingerprint; users must out-of-band verify; algorithm IDs bound into KDF/AAD | User error / compromised endpoint |
| Downgrade | Force classical-only or PQ-only | Explicit mode in envelope; KDF binds mode/version; no silent fallback | Requires policy discipline |
| Replay | Old valid ciphertext presented as new | No global time source in file format; caller must add freshness if needed (documented) | Replay remains possible by design |
| Truncation/reorder | Cut or shuffle chunk stream | Per-chunk index + AAD + final record; reject missing/duplicate/out-of-order | Requires implementation verification |
| File tampering | Flip bytes in header/payload | AEAD tag per chunk + authenticated metadata/final record | Header fields not in AAD are a bug class |
| Malformed input | Malicious `.kvy`/key/signature | Strict parsers, length checks, integer overflow checks, fuzz targets | New parser bugs possible |
| Memory disclosure | Dump process memory | Zeroize key containers where possible; minimize secret clones | Zeroize is best-effort; OS swaps/cores |
| Side channels | Timing/cache/power | Constant-time library primitives; no secret-dependent branching in own code | Software cannot eliminate physical side channels |
| Supply chain | Malicious dependency update | Pin versions via `Cargo.lock`, `cargo audit`, `cargo deny`, CI security workflow | Zero-day in dependency |
| Compromised private keys | Theft of keystore file | File permissions, optional Argon2id password protection (documented params) | Weak passwords, malware |

## Trust boundaries
- CLI ↔ user input (paths, flags): validate.
- FFI ↔ C caller: validate pointers and lengths; no deref before checks.
- Disk ↔ parsers: treat all bytes as hostile.
- Crate API ↔ application: typed results; no panics on caller data.

## Status
Initial model from bootstrapping; final artifact after implementation is `docs/THREAT-MODEL.md` (keep both synchronized — root file is required by project-management spec).
