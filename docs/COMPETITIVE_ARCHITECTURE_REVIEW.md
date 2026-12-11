# COMPETITIVE ARCHITECTURE REVIEW - KEMVYRA

Research document. Comparison only; v1 is frozen. Project states below are a
snapshot from public knowledge and MUST be re-verified against each project's
current documentation before any decision. No claim of superiority is made.

## 1. Who is being compared

| Project | What it is |
|---------|-----------|
| KEMVYRA | Rust PQC composition toolkit: RustCrypto primitives, hybrid combiner, `.kvy` envelope, keystore, CLI, C ABI |
| Open Quantum Safe / liboqs | C library implementing many PQC algorithms, with OpenSSL provider integrations |
| BoringSSL | Google's production C++ TLS/crypto library, used by Chrome |
| AWS-LC | C crypto library (BoringSSL/OpenSSL lineage) with a FIPS-validated module, also exposed to Rust via aws-lc-rs |
| RustCrypto | Rust crate ecosystem implementing primitives (the source of KEMVYRA's algorithms) |
| Rust PQC projects | `ml-kem`/`ml-dsa` (RustCrypto), `pqcrypto` (PQClean bindings), oqs bindings, rustls PQC providers |

## 2. Comparison

| Dimension | KEMVYRA | liboqs | BoringSSL | AWS-LC | RustCrypto | Rust PQC projects |
|-----------|---------|--------|-----------|--------|------------|-------------------|
| Language | Rust (+ C ABI) | C | C++ | C | Rust | Rust / bindings |
| Algorithms | ML-KEM-768, ML-DSA-65, X25519, hybrid | Many (KEM, signature) | Selected PQC in TLS | ML-KEM, ML-DSA and others | Primitives per crate | Depends on project |
| API | Opinionated safe API + C ABI | C algorithm enum API | Internal TLS-oriented | OpenSSL-style + Rust bindings | Per-crate traits | Per-crate |
| Crypto agility | Closed set today; design proposed | High (algorithm list) | Internal, not general | High | Per crate | Varies |
| Hybrid support | Yes, KEMVYRA-defined (experimental) | Via integrations | Yes in TLS groups | Yes | Via consumers | Varies |
| TLS integration | None yet (adapter proposed) | OpenSSL provider | Native | Native + rustls via aws-lc-rs | Through rustls providers | rustls providers |
| FFI | First-class C ABI crate | It is C | C API | C API | Rust-native | Varies |
| Embedded support | Not verified (no_std assessed) | Not primary focus | Limited | Some (AWS-LC for embedded) | Some crates no_std | Varies |
| Test coverage | 80 tests, fuzz smoke, Miri/ASan partial | Extensive KAT suites | Large internal | Large internal + FIPS CAVP | Crate-specific | Crate-specific |
| Security review | Not externally reviewed | Mixed, per algorithm | Google-managed | FIPS module + audits | Per crate | Per crate |
| Production maturity | Pre-1.0, not production-ready | Research-oriented | High (TLS) | High (AWS) | Varies by crate | Varies |

## 3. Honest positioning

- KEMVYRA does not implement new cryptography; its algorithm layer is RustCrypto.
  It does not compete with BoringSSL or AWS-LC on TLS maturity, nor with liboqs
  on algorithm breadth.
- Its distinct value is composition: versioned file formats with streaming
  authentication, a documented hybrid construction, a frozen C ABI, a CLI and
  a Docker-reproducible build in one auditable Rust workspace.
- Its weaknesses are equally clear: no external cryptographic review, no KAT
  or differential test suite yet, an experimental hybrid construction, and a
  single-platform verification history.

## 4. Lessons worth adopting

| From | Lesson | Fit for KEMVYRA |
|------|--------|-----------------|
| liboqs | Algorithm registry with metadata | Fits the agility design |
| BoringSSL/AWS-LC | Everything at a protocol boundary must be tested against a real stack | Future TLS adapter |
| AWS-LC | FIPS validation is a process, not a claim | Not pursued; no claims |
| RustCrypto | Small crates with narrow traits compose well | Already the model |
| rustls providers | Integration is a thin adapter over stable traits | Future work |

## 5. What KEMVYRA should not try to become

- A full TLS implementation.
- A general-purpose algorithm zoo (liboqs has that role).
- A FIPS-validated module without a lab process.
- An embedded firmware framework.

## 6. Sources

- Project documentation for liboqs/Open Quantum Safe, BoringSSL, AWS-LC,
  RustCrypto and the Rust PQC crates (verify current state).
- FIPS 203/204; RFC 8446.
- `docs/FUTURE_ARCHITECTURE.md`, `docs/PROTOCOL_INTEGRATION_RESEARCH.md`.
