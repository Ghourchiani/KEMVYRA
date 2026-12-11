# PROTOCOL INTEGRATION RESEARCH - KEMVYRA

Research document. v1 stays frozen; no protocol code is added by this
document. Principle: KEMVYRA provides algorithms and formats; it never
implements a TLS, X.509 or certificate stack of its own.

## 1. Integration surfaces

```
KEMVYRA (this project)             consumer / adapter
--------------------------         ---------------------------------
kemvyra-kem / -signatures   --->   rustls crypto provider, OpenSSL provider,
kemvyra-encryption (.kvy)         PKCS#11 module, application code
kemvyra-ffi (C ABI)         --->   C/C++ applications, language bindings
```

The project's job is to expose correct primitives and a stable C ABI; the
protocol stack stays in projects that already own the state machine and its
audit history.

## 2. TLS 1.3

- Reference: RFC 8446. PQC enters TLS at three points: hybrid key exchange
  groups, certificate/signature algorithms, and CMS/OCSP payloads.
- Hybrid groups (X25519 + ML-KEM-768) are the first practical step and are
  being standardized in the IETF TLS WG (`draft-ietf-tls-ecdhe-mlkem`,
  `draft-ietf-tls-hybrid-design` - verify current names/status).
- Integration options:
  - **A. Rustls provider** - implement the key-exchange group and signature
    traits in a thin adapter crate. Pros: pure Rust, testable; cons: rustls's
    provider API is version-sensitive.
  - **B. OpenSSL/BoringSSL provider via the C ABI** - KEMVYRA stays a shared
    library. Pros: works with existing C stacks; cons: provider APIs are
    complex and version-specific.
  - **C. Standalone library only** - applications call KEMVYRA themselves.
    Pros: zero integration risk; cons: no TLS adoption.
- Recommendation: keep C; pursue A for Rust applications and B only when a
  concrete deployment needs it. No TLS code in this repository.
- Security considerations: the hybrid group's combiner must be the one the
  protocol specifies (not KEMVYRA's experimental one) unless a KEMVYRA group
  is explicitly negotiated as experimental; certificate algorithms must be
  bound to the negotiated signature algorithm.

## 3. X.509 and PKI

- Reference: RFC 5280 for the certificate model.
- PQC certificates need: an OID for the algorithm, an ASN.1 encoding of the
  public key and signature, and CA tooling support. IETF LAMPS work covers
  ML-DSA in X.509 and composite signatures (verify current drafts).
- KEMVYRA today has no ASN.1 encoding: keys are custom `KKEY` files. A future
  adapter crate would map them to PKCS#8/SPKI using existing DER libraries
  (for example `pkcs8`, `spki`, `der` from RustCrypto) rather than hand-written
  DER.
- Risks: certificate parsing is a classic attack surface - use existing
  parsers; KEMVYRA should never parse untrusted ASN.1 itself.
- CA/CRL/OCSP/ACME are out of scope; use existing PKI software.

## 4. Secure channels and service-to-service encryption

- Preferred: mutual TLS with PQC certificates once PKI supports them, or the
  `.kvy` envelope for asynchronous payloads.
- The `.kvy` format is a good fit for file exchange and message encryption;
  multi-recipient support would be a format version change (v2 candidate,
  not v1).
- Avoid: a KEMVYRA-specific handshake. Any state machine is a protocol, and
  a new protocol needs its own analysis.

## 5. Secure file exchange

- Current: single recipient, streaming, authenticated, atomic writes.
- Future candidates: multiple recipients (header list), recipient key
  identifiers, detached signatures over envelopes (`KSIG` already exists).
- Each is a versioned format change with the same rules: never reinterpret
  existing bytes.

## 6. Certificate management

- Out of scope for KEMVYRA. Use existing CA software (for example step-ca,
  EJBCA, OpenSSL) once they support PQC certificates.
- The project can provide the key material and signature primitives they
  consume through the C ABI.

## 7. Summary of recommendations

| Area | Recommendation | Effort | Risk |
|------|----------------|--------|------|
| TLS key exchange | Adapter crate for rustls first | Medium | Medium (API churn) |
| TLS certificates | Wait for LAMPS standardization | Low now | Low |
| X.509 key encoding | DER adapter using RustCrypto crates | Medium | Medium (ASN.1) |
| Service-to-service | mTLS or `.kvy` envelopes | Low | Low |
| CA/ACME | Do not build | - | - |

## 8. Sources

- RFC 8446 (TLS 1.3), RFC 5280 (X.509), RFC 8555 (ACME).
- IETF TLS and LAMPS working group documents (verify status).
- Rustls provider documentation; OpenSSL 3 provider documentation.
- `docs/PQC_STANDARDS_TRACKING.md`.
