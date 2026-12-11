# TESTING — KEMVYRA

## Principles
- Docker is the primary test environment; commands are reproducible from the
  repository root.
- Never report a test as passed unless it was executed and its output recorded
  in `PROGRESS.md`. Unrun layers are labeled **Not Run** below, not implied.
- Security-critical paths (parsers, AEAD, key serialization, the FFI boundary)
  get negative and fuzz coverage.

## Implemented test layers (real locations)

| Layer | Location | What it covers | Status |
|-------|----------|----------------|--------|
| Unit | `crates/*/src/**` `#[cfg(test)]` | ML-KEM, X25519, hybrid, ML-DSA, HKDF/AEAD, envelope header/streaming, keystore, errors | Run — pass |
| Integration | `crates/kemvyra/tests/facade.rs` | Keygen→encrypt→decrypt, hybrid round-trip, sign/verify through the facade | Run — 4 pass |
| CLI (process) | `crates/kemvyra-cli/tests/cli.rs` | Spawns the binary: version JSON, PQC + hybrid round-trip, sign/verify + tamper, overwrite refusal, inspect, missing input, hybrid-without-X25519 rejection | Run — 8 pass |
| Property-based | `crates/kemvyra-encryption/tests/proptest_envelope.rs` | Envelope round-trip and tamper/truncation rejection over generated inputs | Run — 3 pass |
| Negative | inside unit + CLI suites | Wrong key, tampering, truncation, reordering, unknown version/algorithm, overwrite, malformed bytes | Run — pass |
| FFI (Rust side) | `crates/kemvyra-ffi/src/**` tests | Null/length validation, error codes, ownership/free, no panic escape | Run — 4 pass |
| FFI (C side) | `examples/c/example.c` + `Makefile` | Real C program: version → keygen → encrypt → decrypt → sign → verify → free | Build+run via `ffi` profile / `scripts/ffi-test.sh` |
| Fuzz | `fuzz/fuzz_targets/{inspect_envelope,decrypt_envelope,verify_signature}.rs` | Header parse, decrypt, verify never panic on hostile bytes | Targets compile-checked; smoke run via `scripts/fuzz-smoke.sh` / `fuzz` profile |

Total workspace test count recorded in `PROGRESS.md` (currently 49 passed, 0
failed across 18 test binaries — `target/test-final.txt`).

## Not Run (honest gaps)
- **Miri**: not run. `kemvyra-ffi` is the only crate with `unsafe`; Miri on the
  FFI surface is a future task. Other crates are `#![forbid(unsafe_code)]`.
- **Sanitizers (ASan/UBSan/TSan/MSan)**: not run; would need a nightly
  toolchain and a sanitizer-enabled build.
- **Differential/KAT vectors**: not run. The RustCrypto backends are the
  reference; no independent KAT harness has been wired. See
  `docs/CRYPTOGRAPHIC-DESIGN.md`.
- **Long fuzz campaigns**: only the bounded smoke script exists; sustained
  runs are operator-driven.

## Running tests

From the repository root (PowerShell):

```powershell
docker compose run --rm test                    # cargo test --workspace
docker compose run --rm dev cargo test --workspace
docker compose run --rm ffi                      # build + run C example + Rust FFI tests
docker compose run --rm fuzz                     # bounded cargo-fuzz smoke
```

Host equivalents (informational; Docker is primary):

```powershell
cargo test --workspace
cargo test -p kemvyra-cli --test cli
```

## CI mapping (implemented in `.github/workflows/`)
- `ci.yml` — rustfmt, clippy (`-D warnings`), test matrix (ubuntu/windows/macos),
  rustdoc (`-D warnings`).
- `security.yml` — `cargo-deny` and `cargo-audit` (plus weekly schedule).
- `ffi.yml` — build `kemvyra-ffi`, compile+run `examples/c`, Rust-side FFI tests.
- `fuzz.yml` — nightly schedule + manual; bounded target smoke.
- `benchmark.yml` — weekly schedule + manual; `cargo bench --workspace`.
- `release.yml` — builds release artifacts only; never tags, publishes, or pushes.

## Evidence
Every executed run is summarized in `PROGRESS.md` with command, date,
environment, and pass/fail counts. Raw logs are kept under `target/`.
