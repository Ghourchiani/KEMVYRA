# HYBRID CRYPTO RESEARCH - KEMVYRA

Research document for future architecture. v1 stays frozen; nothing is changed
by this document. Question: is the current KEMVYRA-defined combiner the right
long-term design, or should a standardized construction replace it?

## 1. What v1 actually does (from the code)

`kemvyra-kem/src/hybrid.rs`:

```
transcript = "KEMVYRA-hybrid-v1"
           || LP(mlkem_ciphertext) || LP(x25519_ephemeral_public)
           || LP(mlkem_public_key) || LP(x25519_public_key)     // LP = u32 length prefix
salt       = SHA-256(transcript)
ikm        = x25519_shared_secret || mlkem_shared_secret
okm        = HKDF-SHA-256(salt, ikm, info = "KEMVYRA hybrid KEM v1", 32 bytes)
```

Properties that hold by construction:

- **Domain separation:** a fixed label plus length-prefixed fields; the HKDF
  `info` label is distinct from every other KEMVYRA derivation.
- **Transcript binding:** both ciphertexts/public keys are in the salt; a
  substitution changes the output key.
- **Context binding:** the recipient's public keys are bound, so a key cannot
  be replayed into a different identity context without changing the key.
- **Downgrade resistance:** both shared secrets are required; omitting one
  changes the key (covered by a test added in the final audit). There is no
  fallback path.
- **Failure handling:** X25519 all-zero agreement is rejected explicitly;
  ML-KEM decapsulation uses implicit rejection, and the envelope AEAD
  authenticates the result, so a bad ciphertext fails at the AEAD.

Limitations:

- It is **not** a standardized construction and has **not** been externally
  reviewed. The order of the shared secrets in the IKM is fixed by the code,
  not by a published specification.
- The combiner has no explicit "protocol/context" input beyond the public
  keys; cross-protocol reuse is only prevented by the distinct HKDF labels.

## 2. Standardized or published alternatives

| Construction | Primitives | Status | Relevance |
|--------------|-----------|--------|-----------|
| X-Wing (`draft-connolly-crypto-xwing`) | X25519 + ML-KEM-768 | IETF draft, based on a published paper | Uses exactly KEMVYRA's pair; strongest candidate |
| TLS hybrid design (`draft-ietf-tls-hybrid-design`) | Any KEM + classical | IETF draft for TLS | Defines concatenation-style combiners for a protocol; not a general KEM API |
| NIST SP 800-227 (KEM recommendations) | Algorithm-agnostic | NIST guidance | Defines how KEMs are used/combined in NIST terms; verify its final status |
| NIST SP 800-56C Rev 2 | KDF | Final | One-step/two-step KDF used by NIST schemes |
| Signal PQXDH | X25519 + ML-KEM-768 | Deployed specification (Signal) | Real-world proof that this pair is practical; protocol-specific |
| Composite KEM drafts (IETF LAMPS) | Multiple PQC/classical | In progress | X.509-oriented; relevant to PKI, not to `.kvy` |

Notes:

- X-Wing is the most relevant because it combines the same two algorithms.
  Its design binds the ciphertext, the X25519 public key and a label into a
  hash, with both shared secrets as input. A KEMVYRA migration to X-Wing
  would be a named profile change, not a custom design.
- The TLS hybrid draft is a protocol-specific concatenation approach; it is
  instructive but not directly a KEM API.
- Signal's PQXDH demonstrates the same pair in a deployed protocol; it is not
  a general-purpose API either.
- Standard status moves; every claim here must be re-checked against the
  current IETF/NIST document before adoption (`PQC_STANDARDS_TRACKING.md`).

## 3. Comparison

| Criterion | Current KEMVYRA combiner | X-Wing profile | TLS-draft style |
|-----------|--------------------------|----------------|-----------------|
| Standardized | No (experimental) | Draft (published design) | Draft, protocol-specific |
| Primitives | X25519 + ML-KEM-768 | X25519 + ML-KEM-768 | Any |
| Domain separation | Label + `info` | Label in hash | Protocol-defined |
| Transcript binding | Salt over ct/pk/eph | Hash over ct/pk(EC) | Protocol transcript |
| Context binding | Public keys | Public key + label | Transcript |
| Simplicity | Two HKDF steps | One hash | KDF concat |
| Review status | None | Designed/publicly analyzed | IETF review |
| License/dependency | HKDF only | Needs SHA3-256 | HKDF |

## 4. Threat model for comparison

Attacker goals: recover the key by breaking one component (classical adversary
against X25519, or future quantum adversary against X25519 while ML-KEM holds,
or vice versa); substitute a ciphertext/public key; force a downgrade to one
algorithm; replay a transcript into another protocol.

X-Wing's published analysis argues IND-CCA security if either component is
secure (with the usual caveats). The current KEMVYRA design shares the same
intent, but without external review the claim is unproven.

## 5. Recommendation

1. Keep the current combiner only as `Experimental`; do not present it as
   standard.
2. Add a **named hybrid profile registry** (see `CRYPTO_AGILITY_DESIGN.md`)
   so a profile is data, not a code path.
3. When a standardized profile is available for the target use, adopt it:
   X-Wing for a general X25519+ML-KEM-768 API (requires SHA3-256, already in
   the dependency graph through ML-KEM), or the protocol's own hybrid scheme
   when integrating with TLS/X.509.
4. Add negative tests for transcript substitution and cross-protocol reuse.
5. Require external cryptographic review before any "secure hybrid" claim.

## 6. Pros, cons and risks of migrating to X-Wing

- Pros: published, analyzed, uses the same primitives; one well-defined
  construction; removes a KEMVYRA-specific design from the trust base.
- Cons: new dependency surface (`sha3`), a format/profile change, and it is
  still a draft; the KEMVYRA `.kvy` format would need a new suite id.
- Security risk: low if implemented exactly from the specification; medium if
  deviated from. Any deviation must be treated as a custom design again.
- Cost: small code, medium review, format version bump for new envelopes.

## 7. Sources

- `draft-connolly-crypto-xwing` (IETF, X-Wing: X25519 + ML-KEM-768).
- `draft-ietf-tls-hybrid-design`.
- NIST SP 800-56C Rev 2; NIST SP 800-227 (verify status).
- Signal PQXDH specification.
- FIPS 203; RFC 7748; RFC 5869.
- KEMVYRA code: `crates/kemvyra-kem/src/hybrid.rs`;
  `docs/CRYPTOGRAPHIC-DESIGN.md`.
