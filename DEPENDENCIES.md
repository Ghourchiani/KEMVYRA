# DEPENDENCIES - KEMVYRA (root index)

Human-facing policy for third-party code. The canonical inventory is
`docs/DEPENDENCIES.md`; the latest version/advisory review is
`docs/DEPENDENCY_VERSION_AUDIT.md` (2026-12-10). Keep all three synchronized
and record every selection change in `DECISIONS.md`.

## Policy

- **No custom cryptography.** Every primitive comes from a maintained
  implementation; KEMVYRA does encoding, validation, domain separation and
  secret handling only.
- **Pinned minimums.** Direct dependencies are declared once in the root
  `Cargo.toml` `[workspace.dependencies]`; crates inherit with
  `workspace = true`. Caret semantics may resolve newer patch/minor versions;
  `Cargo.lock` records what was actually built and tested.
- **No automatic dependency pull requests.** Dependabot, Renovate and any
  other PR-generating dependency automation stay disabled. Updates are manual,
  reviewed and human-approved.
- **Minimal surface.** A new dependency needs a reason in `DECISIONS.md` and,
  for a primitive, a note in `docs/CRYPTOGRAPHIC-DESIGN.md`.
- **Permissive licenses only** (`MIT OR Apache-2.0` compatible), enforced by
  `deny.toml`.

## Selected stack (minimum pins)

| Area | Crate | Pin |
|------|-------|-----|
| ML-KEM-768 (FIPS 203) | `ml-kem` | 0.3.7 |
| ML-DSA-65 (FIPS 204) | `ml-dsa` | 0.1.2 |
| X25519 (RFC 7748) | `x25519-dalek` | 3.0.0 |
| AES-256-GCM (SP 800-38D) | `aes-gcm` | 0.10.3 |
| HKDF-SHA-256 (RFC 5869) | `hkdf` + `sha2` | 0.12.4 / 0.10.9 |
| Argon2id (RFC 9106) | `argon2` | 0.5.3 |
| OS CSPRNG | `getrandom` | 0.3.4 |
| Secret hygiene | `zeroize` | 1.9.2 |
| CLI | `clap` | 4.6.10 |
| JSON output | `serde` / `serde_json` | 1.0.230 / 1.0.157 |
| Errors | `thiserror` | 2.0.21 |
| Hex encoding | `hex` | 0.4.3 |
| Atomic writes / fixtures | `tempfile` | 3.27.0 |
| Benchmarks | `criterion` | 0.5.1 |
| Property tests | `proptest` | 1.12.0 |
| Fuzzing | `cargo-fuzz` + `libfuzzer-sys` | 0.4 |

## Verification sources

NIST (FIPS 203/204, SP 800-38D), RFC Editor (7748, 5869, 9106), RustSec,
crates.io metadata, and the official crate repositories. Record URLs and
access dates in `docs/DEPENDENCIES.md` / `docs/DEPENDENCY_VERSION_AUDIT.md`.
