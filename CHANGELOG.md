# Changelog

All notable changes to this project are documented here.

Format inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the
project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once releases are defined.

## [Unreleased]

Nothing yet.

## [0.1.1] - 2026-12-11

### Changed
- Dependency migration: aes-gcm 0.11.1, hkdf 0.13.0, sha2 0.11.3. No public API change.

Nothing yet.

## [0.1.0] - 2026-12-10

First public release. Everything below shipped in this version; see
`docs/RELEASE_NOTES_v0.1.0.md` for the release summary.

### Added
- Eight-crate Cargo workspace: `kemvyra-core`, `kemvyra-kem`,
  `kemvyra-signatures`, `kemvyra-encryption`, `kemvyra-keystore`,
  `kemvyra-ffi`, `kemvyra-cli`, and the `kemvyra` facade crate.
- ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), X25519 (RFC 7748), and a
  KEMVYRA hybrid X25519 + ML-KEM-768 combiner (HKDF-SHA-256, domain-separated,
  marked experimental).
- AES-256-GCM + HKDF-SHA-256 streaming `.kvy` envelope: versioned header,
  authenticated metadata, per-chunk AEAD, chunk index/order/truncation
  detection, final authentication record, atomic temp-file rename.
- `KKEY` password-protected key files (Argon2id + AES-256-GCM) and `KSIG`
  detached signature files.
- Frozen v1 C ABI (`cdylib` + `staticlib`) with `kemvyra.h`, pointer/length
  validation and panic containment at the boundary.
- CLI with `version`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`,
  `inspect`, `benchmark`; human + JSON output; stable exit codes; `--force`
  overwrite guard.
- Criterion benches (ML-KEM/X25519/hybrid, ML-DSA-65, AES-GCM/HKDF/envelope at
  1 KiB / 1 MiB / 10 MiB / 100 MiB).
- Property, process, integration and FFI tests; `cargo-fuzz` targets under
  `fuzz/` (detached crate).
- Independent unit tests for `kemvyra-core`, `kemvyra-kem` and the AEAD/KDF
  modules (suite grew 49 -> 80 tests); `docs/FINAL_AUDIT.md` audit report.
- Dependency and version audit (`docs/DEPENDENCY_VERSION_AUDIT.md`): minimum
  pins aligned to tested versions, deferred crypto major upgrades recorded, and
  no dependency bot configured.
- `ml-dsa` 0.1.3 security patch applied; `Cargo.lock` tracked for reproducible
  builds; fuzz toolchain pinned to `nightly-2026-12-08`.
- Official X25519 KAT from RFC 7748 Section 5.2; MSRV 1.88 verified in Docker.
- Product readiness report (`docs/PRODUCT_READINESS_REPORT.md`) and three
  technical blog posts under `docs/blog/`.
- Eight future-architecture research documents under `docs/` (design only, no
  code changes).
- Multi-stage `Dockerfile` (builder/runtime/dev/fuzz/security, non-root
  runtime), `docker-compose.yml` with profiles `dev`, `test`, `ffi`, `fuzz`,
  `benchmark`, `security`, `docs`, and a `.devcontainer`.
- CI workflows `ci`, `security`, `ffi`, `fuzz`, `benchmark`, `release-build` —
  build/test only, nothing publishes, tags, or pushes.
- Documentation: `PROJECT_CHARTER.md`, `ARCHITECTURE.md`, `SECURITY.md`,
  `THREAT_MODEL.md`, `TESTING.md`, `BENCHMARKS.md`, `DEPENDENCIES.md`,
  `docs/CRYPTOGRAPHIC-DESIGN.md`, `docs/ENVELOPE-FORMAT.md`, `docs/CLI.md`,
  `docs/KEYSTORE-FORMAT.md`, `docs/FFI-API.md`, `docs/SECURITY-LIMITATIONS.md`,
  `docs/IOT_COMPATIBILITY.md` (future direction only, excluded from v1 scope).
  `docs/CRATES_IO_RELEASE.md`, plus per-crate READMEs.

### Changed
- Reconciled `docs/ENVELOPE-FORMAT.md` header field order and chunk AAD with
  `envelope.rs`.
- `docs/CLI.md` error-code JSON corrected to the string taxonomy from
  `kemvyra_core::Error::code()` (`already_exists`, `authentication_failed`, …),
  distinct from the numeric process exit code.
- CLI process tests fixed to match real output: `version --json` has no `ok`
  field; failure `error.code` is a string.
- Key generation (`kem`, `hybrid`, `signatures`) returns keypairs directly
  instead of a phantom `Result`; `KSIG` parsing and streaming encryption return
  errors instead of `expect`-panicking on validated lengths; private `Header`
  field renamed `total_len`; `write_pair` arguments regrouped into
  `KeyMaterial`. No behavior change: 49 tests pass and
  `cargo clippy --workspace --all-targets -- -D warnings` is clean.

### Security
- No custom cryptography; all primitives from vetted crates (see
  `docs/DEPENDENCIES.md`).
- Secrets use `zeroize`; zeroization documented as best-effort.
- FFI never unwinds into C (`catch_unwind` per entry point).
- No FIPS 140-3 / CMVP validation is claimed.
- Local-only development policy: no remotes, no registry publishing
  (`SECURITY.md`, `DECISIONS.md` DEC-000 / DEC-010).

### Notes
- No tagged releases exist. Do **not** publish crates, Docker images, or Git
  tags/releases without explicit operator approval.
- `cargo publish --dry-run` is intentionally not run online (DEC-010); packaging
  is verified locally with `cargo package`.
