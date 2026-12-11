# FUTURE ARCHITECTURE - KEMVYRA next generation

Research and design document. No code changes accompany it; v1 stays frozen.

## 1. Purpose

KEMVYRA today is a Rust-native PQC toolkit: ML-KEM-768, ML-DSA-65, X25519,
a hybrid combiner, a streaming `.kvy` envelope, a `KKEY`/`KSIG` key format,
a CLI and a C ABI. This document proposes how that grows into a modular,
extensible foundation for PQC, hybrid key exchange, secure networking and
embedded systems - without becoming a quantum-computing framework, and
without rewriting v1.

The eight documents in this set:

| Document | Question it answers |
|----------|---------------------|
| `FUTURE_ARCHITECTURE.md` (this) | What layers and boundaries should the project have? |
| `CRYPTO_AGILITY_DESIGN.md` | How do new algorithms enter without touching the core? |
| `HYBRID_CRYPTO_RESEARCH.md` | Is the current combiner the right long-term design? |
| `PQC_STANDARDS_TRACKING.md` | What is standardized today, and what is in flight? |
| `PROTOCOL_INTEGRATION_RESEARCH.md` | How does it plug into TLS, X.509, PKI and secure channels? |
| `EMBEDDED_COMPATIBILITY_RESEARCH.md` | What would no_std / ARM / gateway use require? |
| `CRYPTOGRAPHIC_VERIFICATION_ROADMAP.md` | How is the cryptography validated independently? |
| `COMPETITIVE_ARCHITECTURE_REVIEW.md` | Where does it sit next to liboqs, BoringSSL, AWS-LC, RustCrypto? |

## 2. Principles

1. **PQC toolkit, not a quantum framework.** Algorithms are post-quantum
   cryptography; no quantum simulation, QPU or quantum language enters the
   tree.
2. **Standard algorithms, no custom crypto.** Every primitive comes from a
   vetted implementation of a published standard. KEMVYRA adds encoding,
   validation, domain separation and composition only.
3. **Small, acyclic, layered crates.** A crate depends only on lower layers.
4. **Explicit state over implicit behavior.** Versioned formats, explicit
   algorithm identifiers, explicit negotiation, no silent fallback.
5. **The C ABI is a contract.** Numeric error codes, no unwinding into C,
   explicit ownership.
6. **Honest assurance.** No claim beyond the evidence: no FIPS validation,
   no "production ready" without external review.
7. **Local-only by policy.** Nothing in the architecture assumes a hosting
   service.

## 3. Proposed layering

```
layer 4  consumers      kemvyra-cli        kemvyra-ffi        (future) TLS/X.509 adapters
layer 3  composition    kemvyra-encryption (.kvy)   kemvyra-keystore   hybrid combiner
layer 2  primitives     kemvyra-kem (ML-KEM, X25519)   kemvyra-signatures (ML-DSA)
layer 1  vocabulary     kemvyra-core (ids, sizes, errors, config, negotiation types)
layer 0  algorithms     external vetted crates (RustCrypto, dalek)
```

The current workspace already matches this shape. The proposal is not a
rewrite; it is a set of additions:

- **Layer 1 additions:** an algorithm registry and negotiation types
  (`CRYPTO_AGILITY_DESIGN.md`), plus versioned metadata structs shared by all
  formats.
- **Layer 2 additions:** algorithm-agnostic traits implemented by the existing
  wrappers, so a new KEM or signature is a new module plus registry entry.
- **Layer 3 additions:** a hybrid profile registry (named constructions with
  documented provenance) instead of one hard-wired combiner.
- **Layer 4 additions:** protocol adapters that are thin and standards-bound
  (`PROTOCOL_INTEGRATION_RESEARCH.md`), never a home-grown protocol.
- **Layer 0 policy:** no primitive is replaced for novelty; changes require
  the process in `DEPENDENCIES.md`.

## 4. Crate boundary rules

- `kemvyra-core` has no cryptographic implementation and no OS dependency
  beyond an error conversion (`std::io::Error`); a future `no_std` split would
  isolate that conversion behind a feature.
- Primitive crates never read files, parse envelopes or touch the CLI.
- Format crates own their bytes: one module is the single source of truth for
  each on-disk layout, as `envelope.rs` is today.
- `kemvyra-ffi` remains the only crate with `unsafe`.
- The facade re-exports; it contains no logic.

## 5. Crypto agility at the architecture level

The long-term shape (detailed in `CRYPTO_AGILITY_DESIGN.md`):

```
AlgorithmId (u16, registry-validated)
   -> Algorithm descriptor (name, family, sizes, parameters, status)
   -> Capability traits (Kem, Signature, Aead)
   -> Suites (an ordered set of algorithms + combiner profile)
```

Every serialized object carries a suite identifier and a format version.
Negotiation is explicit and authenticated: the suite that was negotiated is
bound into the transcript/key derivation, so a downgrade changes the derived
key and fails authentication.

## 6. Hybrid strategy

Keep the current KEMVYRA-defined combiner as **experimental** until it gets
external review. The architecture should support several named hybrid
profiles, including at least one standardized construction when one applies
to the target protocol (`HYBRID_CRYPTO_RESEARCH.md`). Algorithm choice per
profile is data, not code paths.

## 7. Protocol strategy

KEMVYRA should be a **provider**, not a protocol implementation:

- TLS 1.3: plug in as a key-exchange group and certificate provider once the
  IETF PQC/hybrid drafts are final (`PROTOCOL_INTEGRATION_RESEARCH.md`).
- X.509/PKI: expose keys/signatures in composite or PQC certificate forms
  when the relevant IETF work settles.
- Secure file exchange: the `.kvy` envelope is already a self-contained
  format; a future versioned metadata extension can carry recipients.
- Service-to-service: mTLS with PQC certificates, not a bespoke handshake.

No TLS stack, CA, or protocol is written in this project.

## 8. Embedded direction

`EMBEDDED_COMPATIBILITY_RICH.md`-class work (see
`EMBEDDED_COMPATIBILITY_RESEARCH.md`) would require: feature-gated `no_std` +
`alloc`, an RNG injection point, a storage abstraction, per-primitive crate
selection to control flash size, and a gateway-first deployment model. None of
that is implemented; the sizes are fixed and documented.

## 9. Non-goals (permanent or v1)

- Quantum simulators, QPUs, Silq/Q#.
- A web dashboard, cloud KMS/HSM, blockchain, IoT firmware, MQTT, ESP32/STM32
  runtime, industrial gateway implementation (roadmap only).
- A home-grown TLS or certificate stack.
- FIPS validation claims without a lab.

## 10. Migration path from v1

1. Keep v1 formats frozen (`KVY1`, `KKEY` v1, `KSIG` v1, C ABI v1).
2. Add registry and traits in `kemvyra-core` behind additive APIs.
3. Add new suites as new identifiers; old readers reject unknown suites
   explicitly (they already do).
4. Version any format change; never reinterpret existing bytes.
5. Deprecate algorithms by status in the registry, never by silent removal.

## 11. Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Agility becomes over-abstraction | Complexity, slower audits | Traits only where two real algorithms exist or are imminent |
| Custom hybrid combiner trusted by default | False assurance | Mark experimental; prefer standardized combiner per protocol |
| Homemade protocol creep | Security holes | Adapters to standards only; no bespoke handshakes |
| Premature `no_std` | Testability loss | Feature-gated, CI-tested both ways, only with a real target |
| Dependency churn in the crypto core | Supply-chain risk | Manual, reviewed updates; no bots |

## 12. Sources

- FIPS 203, FIPS 204, FIPS 205 (NIST).
- RFC 7748, RFC 5869, RFC 9106, NIST SP 800-38D.
- IETF drafts for hybrid TLS groups and PQC certificate formats (tracked in
  `PQC_STANDARDS_TRACKING.md`); verify current status before relying on them.
- Project-internal evidence: `docs/FINAL_AUDIT.md`,
  `docs/DEPENDENCY_VERSION_AUDIT.md`, `docs/IOT_COMPATIBILITY.md`.
