# Dependencies — policy and inventory

This file records the direct dependencies of the KEMVYRA workspace, why they are
present, and the policy for changing them. The root `DEPENDENCIES.md` is the
human-facing policy; this copy is the one referenced from `PROJECT_CHARTER.md`.

## 1. Policy

- **No custom cryptography.** Every primitive comes from a maintained
  implementation. KEMVYRA performs encoding, validation, domain separation and
  secret handling only.
- **Pinned versions.** All direct dependencies are pinned in the root
  `Cargo.toml` `[workspace.dependencies]` table. Crates inherit with
  `workspace = true`; versions do not float independently per crate. Pins are
  minimums (caret semantics); `Cargo.lock` records the versions actually built
  and tested. Latest review: `docs/DEPENDENCY_VERSION_AUDIT.md` (2026-12-10).
- **One version per primitive.** Do not allow two versions of `sha2`, `aes-gcm`,
  `ml-kem`, `ml-dsa` or `x25519-dalek` in the graph. `cargo deny` reports
  duplicate versions as warnings; the current graph has ecosystem-inherited
  duplicates of other crates (see the audit), which only a coordinated
  RustCrypto major migration would collapse.
- **Minimal surface.** A new dependency needs a reason recorded in
  `DECISIONS.md` and, for a cryptographic primitive, a note in
  `docs/CRYPTOGRAPHIC-DESIGN.md`.
- **Licenses.** Only permissive licenses compatible with `MIT OR Apache-2.0`
  are allowed (`deny.toml`). Copyleft and unknown licenses fail CI.

## 2. Cryptographic dependencies

| Crate | Version | Used for | Notes |
|-------|---------|----------|-------|
| `ml-kem` | 0.3.7 | ML-KEM-768 (FIPS 203) | RustCrypto; `getrandom`, `zeroize` features |
| `ml-dsa` | 0.1.2 | ML-DSA-65 (FIPS 204) | RustCrypto; deterministic signing |
| `x25519-dalek` | 3.0.0 | X25519 (RFC 7748) | `static_secrets`, `getrandom`, `zeroize` |
| `aes-gcm` | 0.10.3 | AES-256-GCM (SP 800-38D) | `aes`, `alloc` features |
| `hkdf` | 0.12.4 | HKDF-SHA-256 (RFC 5869) | Combiner and chunk-key derivation |
| `sha2` | 0.10.9 | SHA-256 | Header/key digests, HKDF backing |
| `argon2` | 0.5.3 | Argon2id (RFC 9106) | Password-based key protection |
| `getrandom` | 0.3.4 | OS CSPRNG | All randomness enters here |
| `zeroize` | 1.9.2 | Secret erasure | `derive` feature |

The "classic" RustCrypto release line is used deliberately: the newer
pre-release lines change APIs in ways the current code does not track. Mixing
versions in one graph is forbidden. See `DECISIONS.md` DEC-003.

## 3. Runtime dependencies

| Crate | Version | Used for |
|-------|---------|----------|
| `thiserror` | 2.0.21 | `kemvyra-core::Error` |
| `clap` | 4.6.10 | CLI parsing (`derive`) |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | CLI JSON output |
| `hex` | 0.4.3 | Fingerprints and hex output |
| `tempfile` | 3.27.0 | Atomic file writes in encryption and keystore |

## 4. Development-only dependencies

| Crate | Version | Used for |
|-------|---------|----------|
| `criterion` | 0.5.1 | Criterion benchmarks (`html_reports`) |
| `proptest` | 1.12.0 | Property-based tests |
| `tempfile` | 3.27.0 | Test fixtures |
| `libfuzzer-sys` | 0.4 | `fuzz/` targets (separate crate) |

## 5. Supply-chain checks

- `cargo deny check` — licenses, advisories, duplicate versions, sources.
- `cargo audit` — RustSec advisories.
- Both run in the `security` Compose profile and the `security` CI workflow.

## 6. Updating a dependency

1. Change the pin in the root `Cargo.toml`.
2. Run `cargo update -p <crate> --precise <version>` if the lockfile must move.
3. Run `cargo check --workspace --all-targets`, `cargo test --workspace`, and
   `cargo deny check`.
4. Record the reason in `DECISIONS.md` and update this file.
