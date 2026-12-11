# CRYPTOGRAPHIC VERIFICATION ROADMAP - KEMVYRA

Research document. It separates what exists today from what is planned, and
never marks an unexecuted check as done. v1 stays frozen.

## 1. Status by verification class

| Class | Status | Evidence / gap |
|-------|--------|----------------|
| Unit, integration, property, negative, CLI, FFI tests | Exists | 80 tests passing (`cargo test --workspace`), proptest envelope suite, 8 CLI process tests, 4 FFI tests plus a compiled C example |
| Serialization validation | Partial | Every parser has negative tests (bad magic/version/flags/lengths/digest/trailing bytes); no external corpus |
| Fuzzing | Exists, bounded | 3 cargo-fuzz targets (`inspect_envelope`, `decrypt_envelope`, `verify_signature`); smoke 2000 runs each and 60 s per target, no crashes. No long campaign |
| Known Answer Tests (KAT) | Not done | No NIST ACVP vectors are vendored or executed |
| Differential testing | Not done | No second implementation is wired for comparison |
| Official test vectors | Not done | ACVP (ML-KEM/ML-DSA) and Wycheproof corpora are not imported |
| Memory safety | Partial | Miri on `kemvyra-core` only (13 tests); AddressSanitizer on `kemvyra-encryption` lib plus tests; not the whole workspace |
| Side-channel review | Not done | No timing/power analysis, no review |
| Constant-time considerations | Unverified | Relies on the upstream crates' claims; no measurement or review here |
| Key zeroization | Implemented, best-effort | `Zeroizing` containers and FFI free-path erase; no proof against optimizer elision |
| Cross-platform testing | Configured, not executed | CI workflows target Ubuntu, Windows and macOS; only a Windows host was run locally |

An empty "Evidence" cell is a gap, not a pass.

## 2. Plan

### Phase 1 - Official vectors (highest value)
- Import the NIST ACVP test vectors for ML-KEM-768 and ML-DSA-65 into a
  dedicated test crate (vectors are public data).
- Also import Wycheproof vectors where they exist for the AEAD/HKDF layers.
- Exit criterion: every vector passes, and failures are triaged against the
  upstream crate rather than worked around.

### Phase 2 - Differential testing
- Compare KEM encapsulate/decapsulate and signature sign/verify against a
  second independent implementation (for example a C library through FFI, or
  another Rust implementation) over random inputs.
- Exit criterion: identical outputs for deterministic operations, matching
  accept/reject decisions for signatures over 10k+ random cases; documented
  exceptions.

### Phase 3 - Fuzzing campaign
- Run each target for hours, not seconds, with a corpus preserved.
- Add a target for `KKEY` parsing and for the CLI argument-to-file path.
- Exit criterion: no crash in a multi-hour run, corpus checked in, run
  reproducible.

### Phase 4 - Memory safety breadth
- Extend Miri to the pure-logic crates (core, keystore parsing paths that do
  not use Argon2).
- Run ThreadSanitizer on any future threaded code; continue ASan in Docker
  for the crypto crates.
- Exit criterion: no UB report across the covered crates; coverage list
  documented.

### Phase 5 - Side channels
- Timing measurement (for example dudect-style) on tag comparison, signature
  verification and KEM decapsulation on the envelope path.
- Review of branching on secret data in this workspace (upstream is out of
  scope but its claims are noted).
- Exit criterion: a written report with measured distributions, and either
  no signal or a documented mitigation.

### Phase 6 - Cross-platform
- Execute the existing CI matrix on real hosted runners when GitHub access is
  permitted; until then, local Windows runs only.
- Exit criterion: green on all three OSes.

### Phase 7 - External review
- Independent cryptographic review of the hybrid combiner and the envelope.
- Exit criterion: a written external report, findings triaged.

## 3. Guiding rules

- A check counts only when it has an artifact: log, vector file, report.
- Green tests are not a security proof; they are evidence of behavior.
- Failing vectors are not "worked around" by changing the test.
- Any change to crypto dependencies re-runs the whole verification set.

## 4. Sources

- NIST ACVP / CAVP test vectors (ML-KEM, ML-DSA).
- Project Wycheproof (Google).
- Rust Miri and sanitizer documentation; RUSTSEC advisory database.
- `docs/FINAL_AUDIT.md`, `TESTING.md`, `BENCHMARKS.md`.
