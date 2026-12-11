# PQC STANDARDS TRACKING - KEMVYRA

Research document. Statuses below are a snapshot and MUST be re-verified
against the official sources before any decision; standards move faster than
documents. v1 is frozen and unaffected.

## 1. Final standards KEMVYRA builds on

| Standard | Algorithm | Status | KEMVYRA use |
|----------|-----------|--------|-------------|
| FIPS 203 | ML-KEM (768 selected) | Final (2024) | `kemvyra-kem` via `ml-kem` |
| FIPS 204 | ML-DSA (65 selected) | Final (2024) | `kemvyra-signatures` via `ml-dsa` |
| FIPS 205 | SLH-DSA | Final (2024) | Not used - evaluation only |
| SP 800-38D | AES-GCM | Final | `kemvyra-encryption` via `aes-gcm` |
| RFC 7748 | X25519 | Final | `kemvyra-kem` via `x25519-dalek` |
| RFC 5869 | HKDF | Final | `kemvyra-encryption` via `hkdf` |
| RFC 9106 | Argon2 | Final | `kemvyra-keystore` via `argon2` |

## 2. In-flight or candidate algorithms (evaluation only)

| Item | What it is | KEMVYRA stance |
|------|------------|----------------|
| FN-DSA (Falcon) | Compact PQC signatures | Evaluate only; not added |
| HQC | Code-based KEM, NIST additional KEM selection | Evaluate only; not added |
| Additional NIST KEM selections | Ongoing selection process | Track; no action |
| SLH-DSA | Hash-based signatures, large signatures, slow signing | Evaluate for long-term archive signing only |

No algorithm from this table enters v1 or the next release without an
explicit decision and the full verification process.

## 3. Hybrid and protocol standards

| Document | Purpose | Relevance |
|----------|---------|-----------|
| `draft-ietf-tls-hybrid-design` | Hybrid key exchange for TLS 1.3 | Protocol-specific combiner guidance |
| `draft-connolly-crypto-xwing` | X-Wing: X25519 + ML-KEM-768 | Same primitive pair as KEMVYRA |
| `draft-ietf-tls-ecdhe-mlkem` | ML-KEM / hybrid groups for TLS | Interop target for TLS integration |
| IETF LAMPS composite signatures | Composite ML-DSA certificates | X.509 integration |
| LAMPS ML-DSA in X.509 | PQC certificates | PKI integration |
| Signal PQXDH | X25519 + ML-KEM-768 in a deployed protocol | Practical evidence, not a general API |

Names and statuses of IETF drafts change; verify at datatracker.ietf.org before
citing them externally.

## 4. How each standard could affect KEMVYRA

| Standard | Potential change | Required action |
|----------|------------------|-----------------|
| FIPS 203/204 revisions | Parameter or validation errata | Track; update RustCrypto dependency only through the dependency process |
| Hybrid TLS drafts | A standardized combiner for the TLS context | Add as a named hybrid profile when integrating TLS |
| X.509 ML-DSA/composite | Certificate encoding for KEMVYRA keys | Add an ASN.1 adapter crate using an existing parser; never hand-write DER |
| SLH-DSA in X.509 | Alternative signature for long-lived certs | Evaluate only |
| New NIST KEM | New algorithm id | Registry entry (see `CRYPTO_AGILITY_DESIGN.md`) |

## 5. Standards KEMVYRA deliberately does not pursue

- Quantum-computing languages and simulators (Silq, Q#, QPU tooling) - out of
  project identity.
- A KEMVYRA-owned TLS or certificate stack - use existing implementations.

## 6. Sources

- NIST CSRC: FIPS 203/204/205, SP 800-38D, SP 800-56A/C, SP 800-227 (verify).
- RFC Editor: RFC 7748, 5869, 9106, 8446, 5280.
- IETF Datatracker for the hybrid, TLS and LAMPS drafts (verify status).
- Signal PQXDH specification.
