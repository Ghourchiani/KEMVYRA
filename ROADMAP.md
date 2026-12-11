# ROADMAP — KEMVYRA

This roadmap reflects the mission phases and scope control (Section 18). Dates are not promised; phases complete when acceptance criteria in `TASKS.md` and `TESTING.md` evidence are satisfied.

## Scope (in)
- Post-quantum cryptography in practice: ML-KEM / ML-DSA class algorithms via vetted Rust crates (final choices in `docs/DEPENDENCIES.md`).
- Hybrid key establishment: X25519 + ML-KEM-768 (design documented; standard construction preferred; non-standard marked experimental).
- Authenticated file encryption: versioned `.kvy` envelope, streaming chunked AEAD with strict ordering/authentication.
- Digital signatures (ML-DSA-65 target).
- File-based keystore with Argon2id protection option where implemented (documented parameters).
- Rust workspace API, C FFI (`cdylib`/`staticlib`), `kemvyra` CLI, Docker-first dev/test/fuzz/bench/security/docs.
- Benchmarks (Criterion), layered tests, fuzz smoke + dedicated fuzz workflows.

## Scope (out of v1 / roadmap-only, not implemented now)
Quantum simulators/QPUs/Silq/Q#, web dashboard, cloud KMS/HSM, blockchain/crypto-currency, IoT/PLC integration, multi-recipient encryption, distributed KMS, microservices, database backend. Track ideas here only when promoted.

## Phases

### Phase 1 — Research and dependency selection
- Survey ecosystem (RustCrypto, Cryspen/libcrux context, ML-KEM/ML-DSA crates, AES-GCM, HKDF, X25519, Argon2, Zeroize, rand/getrandom, Clap, Criterion, Proptest, cargo-fuzz).
- Publish `docs/DEPENDENCIES.md` and root `DEPENDENCIES.md` with rationale, licenses, maintenance/audit notes, OS notes.
- Record decisions in `DECISIONS.md`.

### Phase 2 — Repository and Docker foundation
- Full tree scaffold, workspace `Cargo.toml`, toolchain/lint configs, Dockerfile/Dockerfile.dev/compose.yaml with profiles (`dev,test,ffi,fuzz,benchmark,security,docs`), scripts, `.devcontainer` if useful.

### Phase 3 — Rust workspace and core architecture
- `kemvyra-core`: errors, version, algorithm/config types, shared abstractions. `ARCHITECTURE.md` kept in sync.

### Phase 4 — ML-KEM-768 and ML-DSA-65
- `kemvyra-kem`, `kemvyra-signatures`: keygen/encap/decap, sign/verify, serialization, validation, tests.

### Phase 5 — X25519 and hybrid key establishment
- X25519 agreement + all-zero rejection. Hybrid construction with HKDF, domain separation, algorithm IDs, downgrade prevention; document any experimental status.

### Phase 6 — Envelope encryption and streaming
- `.kvy` format finalized in `docs/ENVELOPE-FORMAT.md` and implemented in `kemvyra-encryption` (AEAD, HKDF, streaming chunks, ordering/truncation/tamper detection, atomic write strategy where supported).

### Phase 7 — Key management
- `kemvyra-keystore`: file store, validation, permissions, optional Argon2id-protected private key material (documented).

### Phase 8 — CLI (`kemvyra`)
- All commands from mission: `version`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`, `inspect`, `benchmark` (scope of subcommands may evolve but must be documented).

### Phase 9 — C FFI
- `kemvyra-ffi`, `include/kemvyra.h`, cdylib/staticlib, ownership/error model, C example that builds and runs.

### Phase 10 — Testing and fuzzing
- Unit/integration/property/negative/CLI/FFI/stress/miri/sanitizers as feasible; fuzz targets and smoke in CI strategy; `TESTING.md` complete.

### Phase 11 — Benchmarking
- Criterion benches, `BENCHMARKS.md` with real results and environment metadata (no fabricated numbers).

### Phase 12 — CI/CD and security checks
- GitHub Actions: CI, security, FFI, fuzz, benchmark, release workflows (no publish without explicit approval). `cargo audit`/`deny`, docs builds, multi-OS where applicable.

### Phase 13 — Documentation completion
- All `docs/*.md` and root docs accurate, cross-linked, README Docker instructions verified against `compose.yaml`.

### Phase 14 — Final review
- Mission Section 21 acceptance checklist verified with evidence; final report notes in `PROGRESS.md` and summary docs.

## Future IoT Compatibility (informational — excluded from v1 completion)

Not part of the current version and not weighted in `PROGRESS.md`. Details and
the verified per-requirement state are in `docs/IOT_COMPATIBILITY.md`.

- Target: KEMVYRA as cryptography infrastructure for gateways, edge devices and
  industrial systems; device ↔ gateway, with PLCs/controllers behind the gateway.
- Architecture requirements already satisfied: OS-independent core, crypto
  primitives separated from CLI/file encryption.
- Assessed but **not claimed**: `no_std` support, ARM/embedded builds.
- Future measurements: RAM, flash/code size, embedded runtime.
- Not planned: firmware, proprietary IoT protocol, MQTT/CoAP/Modbus/OPC-UA.
- Promotion requires: a concrete deployment target, an ARM/`thumbv*` target with
  a green check, a `no_std` feature-gate design with tests, and a resource
  measurement harness.

## Milestone definition (practical)
A phase is **done** only when: code merged logically in history, relevant tests executed and recorded, docs updated, and `TASKS.md` rows marked DONE with notes.
