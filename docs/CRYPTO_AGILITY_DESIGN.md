# CRYPTO AGILITY DESIGN - KEMVYRA

Research and design document. Nothing here is implemented; v1 stays frozen.
The question: how can new algorithms enter KEMVYRA without unnecessary
changes to the core, and without weakening negotiation or downgrade
protection?

## 1. Current state (v1, factual)

- Algorithm identity is a closed set of `u8`-backed enums in
  `kemvyra-core::algorithms`: `KemAlgorithm`, `SignatureAlgorithm`, `Mode`
  (envelope suite), `KeyKind`. Each has `id()`/`from_id()` with explicit
  rejection of unknown values.
- Key material is raw `Vec<u8>` with length validation at construction
  (`RecipientPublic::new`, `IdentitySecret::new`, `write_secret`).
- The envelope header carries a suite id, a format version and a header
  digest; chunk AAD binds the suite and digest, and the hybrid combiner binds
  both public keys and the ciphertexts.
- There is no trait abstraction over primitives and no registry: adding an
  algorithm means editing enums and match arms in several crates.

That is appropriate for v1 (one KEM, one signature) but is the friction this
document addresses.

## 2. Requirements

From the mission:

1. Add algorithms without unnecessary core changes.
2. Stable interfaces.
3. Algorithm identification.
4. Versioned cryptographic metadata.
5. Key type separation.
6. Explicit algorithm negotiation.
7. Downgrade prevention.
8. Migration from old to new algorithms.
9. Never trust algorithm names or incoming metadata without validation.

Additional project constraints: no custom cryptography, keep the C ABI stable,
keep v1 formats readable, and keep the crate graph acyclic.

## 3. Design options

### Option A - keep closed enums (status quo)

- Pros: exhaustive matches, zero dynamic dispatch, smallest attack surface,
  compiler-enforced handling.
- Cons: every new algorithm touches every match; no stable primitive
  interface; the facade's feature matrix grows by hand.
- Security risk: low (nothing dynamic to confuse).
- Cost: grows linearly with algorithms.

### Option B - validated registry + capability traits (recommended)

Algorithm ids stay explicit, but a registry maps an id to a descriptor, and
primitives implement narrow traits.

```
AlgorithmId(u16)
  -> Registry lookup (closed allow-list, compiled in)
     -> AlgorithmDescriptor {
          id, family, name, standard, status, security_level,
          parameter_set, sizes, features
        }
  -> Capability trait object or static dispatch
```

- Pros: one place to add an algorithm; metadata is data, not match arms;
  status (active/deprecated/experimental) is explicit; tests can iterate the
  registry.
- Cons: indirection; a registry is still code that must be audited.
- Security risk: algorithm confusion if ids are trusted from input; mitigated
  by validating every id through the registry before use and by binding the
  negotiated suite into key derivation.
- Cost: medium design work, additive API; no v1 format change.

### Option C - dynamic plugin loading

- Rejected. Loading algorithm code at runtime is a supply-chain and lifetime
  hazard, is not `no_std` compatible, and provides nothing the compiled
  registry does not. No official standard recommends it for this use.

## 4. Proposed model (Option B, concretely)

### 4.1 Algorithm identification

- `AlgorithmId` is a `u16` newtype (room for growth; FIPS and IETF registries
  use numeric ids). Wire encoding is big-endian and never a string.
- Ids are only meaningful through the registry: `Registry::lookup(id) ->
  Result<&'static AlgorithmDescriptor>`. An unknown id is an explicit
  `UnsupportedAlgorithm` error, never a fallback.
- Names are display-only. Parsing by name is forbidden on security paths.

### 4.2 Descriptor

```
AlgorithmDescriptor {
  id: AlgorithmId,
  family: Kem | Signature | Aead | Kdf | Combiner,
  name: &'static str,          // display
  standard: Option<&'static str>, // e.g. "FIPS 203"
  status: Active | Experimental | Deprecated | Reserved,
  security_level: u8,          // NIST category, informational
  params: ParamSet,            // opaque, validated per family
}
```

### 4.3 Capability traits

```
trait Kem {
    type EncapsulationKey: AsRef<[u8]>;
    type DecapsulationKey;
    type Ciphertext;
    type SharedSecret;              // Zeroizing
    fn keygen() -> KeyPair<Self>;
    fn encapsulate(pk: &Self::EncapsulationKey) -> (Self::Ciphertext, Self::SharedSecret);
    fn decapsulate(sk: &Self::DecapsulationKey, ct: &Self::Ciphertext) -> Self::SharedSecret;
}
```

Signatures and AEAD follow the same shape. Traits stay object-safe only if a
real dynamic use exists; otherwise static dispatch avoids `dyn` hazards.
Relevant official guidance: NIST SP 800-56A/56C for KEM composition, and
RFC 7696 for algorithm-agility principles (mandatory-to-implement sets,
avoiding algorithm negotiation without authentication).

### 4.4 Key type separation

Distinct newtypes per role - `EncapsulationKey`, `DecapsulationKey`,
`VerifyingKey`, `SigningKey`, `X25519Public`, `X25519Secret` - each with a
validated constructor and a `Zeroize`-on-drop secret variant. A key is never a
bare `Vec<u8>` at an API boundary, so a signing key cannot be passed where a
verification key is expected. The C ABI keeps byte buffers; the Rust layer
owns the types.

### 4.5 Versioned metadata and suites

```
Suite {
  id: SuiteId,                    // assigned, never reordered
  kem: AlgorithmId,
  kem_profile: Option<HybridProfileId>,
  kdf: AlgorithmId,
  aead: AlgorithmId,
  combiner: CombinerId,
}
```

- Suites are a closed allow-list, not an arbitrary cross-product: only
  reviewed combinations get an id. This prevents unsafe pairings (for
  example an AEAD with a shorter tag).
- Every serialized object embeds `{format_version, suite_id}`; the parser
  validates both against the registry and the format's own allow-list.
- Metadata is never trusted: parameters are looked up from the descriptor,
  not read from the file, or - where they must be read (sizes) - bounded and
  cross-checked against the descriptor.

### 4.6 Negotiation and downgrade prevention

Rules for any future protocol use:

1. The negotiated suite is chosen by an authenticated mechanism (or by
   configuration on both ends), never by unauthenticated in-band metadata.
2. The full suite (and the algorithm ids) is bound into the transcript and
   key derivation - the `.kvy` header digest and hybrid transcript already do
   this within their formats.
3. Downgrade means "the attacker substitutes an older suite"; because the
   suite is bound into the key, substitution produces a different key and
   fails authentication. Tests must cover it.
4. Rejecting a mode mismatch is a hard error (already implemented: decrypt
   rejects when the identity mode differs from the header suite).

## 5. Migration policy

- Registry status drives behavior: `Active` (default), `Experimental`
  (allowed only with an explicit opt-in flag), `Deprecated` (readable,
  warning, cannot encrypt after a major version), `Reserved` (rejected).
- Ids are never reused. Removal is a major-version event with a changelog
  entry.
- Old formats remain readable: `KVY1`, `KKEY` v1 and `KSIG` v1 parsers stay
  until a major version says otherwise.

## 6. Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| Algorithm confusion (id says A, bytes are B) | Critical | Registry validation, typed keys, length checks per algorithm, suite bound into KDF |
| Downgrade via metadata | High | Authenticated negotiation, transcript binding, negative tests |
| Over-abstraction hides bugs | Medium | Traits only where a second algorithm exists; exhaustive tests over the registry |
| Deprecated algorithm still accepted silently | Medium | Explicit status checks and warnings; tests per status |
| Registry drift between crates | Medium | Single registry in `kemvyra-core`; every crate validates through it |

## 7. Implementation cost (estimate)

- Registry and descriptors: 1-2 weeks of design and review.
- Capability traits plus adapters around the existing wrappers: 2-3 weeks.
- Typed key newtypes and migration of internal call sites: 2-4 weeks.
- Suite model, metadata versioning, negative tests: 2-3 weeks.
- No v1 format changes; all additive.

## 8. Recommendation

Adopt Option B incrementally, starting with typed key newtypes and a closed
registry, keeping dynamic dispatch out until a real need appears. Do not
begin until the external reviews of the existing crypto are scheduled; agility
must not outrun assurance.

## 9. Sources

- NIST FIPS 203/204/205; NIST SP 800-56A, SP 800-56C; NIST SP 800-57.
- RFC 7696 (algorithm agility guidelines); RFC 7748, RFC 5869.
- IETF drafts on hybrid key exchange and PQC certificate formats (see
  `PQC_STANDARDS_TRACKING.md`).
- Project formats: `docs/ENVELOPE-FORMAT.md`, `docs/KEYSTORE-FORMAT.md`,
  `docs/FFI-API.md`.
