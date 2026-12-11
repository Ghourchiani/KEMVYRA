# EMBEDDED COMPATIBILITY RESEARCH - KEMVYRA

Research document. No firmware, MQTT, ESP32 or STM32 code is implemented here;
v1 stays frozen. This records architecture and real constraints only.

## 1. Current architecture facts (from the code)

- `kemvyra-core` depends only on `thiserror` and `zeroize`; its only `std`
  usage is the `Io` error variant wrapping `std::io::Error`.
- `kemvyra-kem` and `kemvyra-signatures` primitives contain no filesystem,
  network, process or environment calls (file helpers in signatures are a
  separate module).
- `kemvyra-encryption` uses `getrandom` (OS CSPRNG) and `tempfile` (file
  writes); `kemvyra-keystore` is file-based.
- Workspace crates forbid `unsafe` except the FFI crate.

That separation is exactly what an embedded port needs: a device can link the
primitive crates without the CLI, envelope or keystore.

## 2. Fixed algorithm sizes (from FIPS 203/204 and the code)

| Item | Bytes |
|------|-------|
| ML-KEM-768 encapsulation key | 1184 |
| ML-KEM-768 decapsulation seed | 64 |
| ML-KEM-768 ciphertext | 1088 |
| ML-KEM-768 shared secret | 32 |
| ML-DSA-65 verifying key | 1952 |
| ML-DSA-65 signing seed | 32 |
| ML-DSA-65 signature | 3309 |
| X25519 public / secret | 32 / 32 |
| AES-256-GCM key / nonce / tag | 32 / 12 / 16 |
| `.kvy` chunk size | 4096 to 16 MiB (default 1 MiB) |

A constrained decryptor can use `chunk_size = 4096`, so the envelope working
set is one 4 KiB plaintext buffer plus tag and key material - the header
carries the chunk size, so the reader does not guess.

## 3. `no_std` feasibility

Assessed, not implemented, not verified. Blockers, in order:

1. `kemvyra-core`'s `Io(std::io::Error)` variant and `thiserror`'s default
   `std` feature.
2. `getrandom`'s OS backend in the encryption crate (an embedded target needs
   a custom backend).
3. `tempfile` in the envelope/keystore file helpers (a `core` build would
   exclude them behind a feature).
4. Feature flags of the `ml-kem`/`ml-dsa` dependencies (not yet audited for
   `no_std` combinations).

Proposed feature model (design only):

```
default = ["std"]
std     = ["alloc", "dep:thiserror/std", ...]
alloc   = []
```

Testing strategy for any future implementation: the workspace tests on the
host with `std`, a cross-compiled `cargo check --no-default-features
--features alloc` for `thumbv7em-none-eabihf`, and a QEMU or hardware run
before claiming support. Until that exists, no `no_std` claim is made.

## 4. ARM and Cortex-M

- Reasonable first targets: `thumbv7em-none-eabihf` (Cortex-M4F/M7F) and
  `thumbv8m.main-none-eabihf`.
- The workspace is pure Rust with `unsafe` forbidden, so portability reduces
  to dependency support and integer performance.
- Not attempted: only a 64-bit host target is installed in this environment;
  no ARM build was run, so no ARM support is claimed.

## 5. RAM, flash and CPU - what must be measured

- RAM: peak stack of ML-KEM/ML-DSA operations (unmeasured), heap for the
  envelope chunk buffer (configurable), key material (fixed, table above).
- Flash/code size: per-primitive crate selection matters; a device should be
  able to link only the KEM it uses. Measure with `llvm-size` or `cargo bloat`
  on a cross build.
- CPU: desktop medians are recorded in `BENCHMARKS.md`; Cortex-M performance
  must be measured, never extrapolated into a claim.
- Required harness: stack watermark (fill pattern), counting allocator, size
  report per feature set, cycle counter on hardware.

## 6. Hardware RNG

- Every key generation needs a CSPRNG. On embedded, `getrandom` can be given
  a custom backend, or the API could accept an injected `rand_core` RNG.
- Requirement: the RNG must be a hardware TRNG/CSPRNG with health tests, and
  a failure must be an error - never a fallback to a deterministic source.
- No embedded RNG backend is implemented or tested here.

## 7. Secure key storage

- Options: secure element (for example ATECC/SE050-class parts), MCU flash
  encryption with a device-unique key, or sealed storage in the OS.
- KEMVYRA's key material is small (32-64 byte seeds), which fits secure
  storage well. The `KKEY` format is file-oriented and not embedded-friendly
  today.
- Not implemented; a future `Storage` trait would abstract it.

## 8. Gateway architecture

```
 constrained device          gateway                      backend
 KEM or hybrid  ----------->  terminates session,          .kvy envelopes,
 AES-GCM for its traffic     holds recipient keys,         signatures,
 (no CLI, no .kvy,           runs the full KEMVYRA         long-term storage
  no keystore)               toolkit
```

- The device needs only `kemvyra-core` + `kemvyra-kem` (+ AEAD).
- The gateway owns file encryption, key management and policy.
- Industrial controllers (PLC and similar) stay behind the gateway; no
  KEMVYRA protocol is deployed to field devices.

## 9. Industrial edge considerations

- Long device lifetimes: algorithm ids and format versions must stay
  readable for decades (the versioned format design already supports this).
- Offline operation: no dependency on remote registries or time sources.
- Updates: signed firmware is outside this project's scope.
- Determinism: no dynamic loading, no background threads in the libraries.

## 10. Roadmap (informational, excluded from v1 percentage)

1. Feature-gate `std`/`alloc` and prove a `thumbv7em` check in CI.
2. Add an RNG injection point and a `Storage` trait.
3. Build the measurement harness (stack, heap, size, cycles).
4. Document a gateway reference architecture.
5. Only then discuss a firmware demo.

## 11. Sources

- FIPS 203/204 for sizes; RFC 7748, RFC 5869.
- Rust Embedded documentation (the Embedded Rust Book, `getrandom` custom
  backend docs, `cross` tooling).
- Cortex-M technical reference manuals (ARM).
- `docs/IOT_COMPATIBILITY.md` (earlier assessment, same conclusions).
