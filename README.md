# KEMVYRA

**A Rust-native Post-Quantum Cryptography Toolkit.**

Preparing classical software for the post-quantum transition.

KEMVYRA is an open-source Rust workspace for practical post-quantum
cryptography: ML-KEM-768 key encapsulation, ML-DSA-65 signatures, X25519,
a hybrid X25519 + ML-KEM-768 key exchange, authenticated streaming file
encryption (`.kvy`), key files, a CLI, a Rust API and a C-compatible ABI.

It is **not** a quantum computer simulator, a quantum programming framework,
or a quantum-resistant Bitcoin implementation. It is cryptography that runs on
ordinary classical hardware.

> **Experimental software.** KEMVYRA v0.1.0 is an experimental cryptographic
> toolkit. It has not undergone a complete independent cryptographic security
> audit and must not be relied upon as the sole protection for
> production-critical or highly sensitive data.

## Why post-quantum cryptography matters

A sufficiently large quantum computer running Shor's algorithm would break the
public-key cryptography in wide use today (RSA, ECDH, ECDSA). Data protected
today can be recorded and decrypted later ("harvest now, decrypt later"), so
migration starts before the hardware exists. NIST finalized the first PQC
standards in 2024: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
KEMVYRA packages the practically useful subset behind a small, auditable Rust
API.

## Key features

- ML-KEM-768 key encapsulation (FIPS 203)
- ML-DSA-65 signatures (FIPS 204) with detached `KSIG` signature files
- X25519 key agreement (RFC 7748)
- Hybrid X25519 + ML-KEM-768 key establishment with HKDF-SHA-256
  (KEMVYRA-defined combiner - **experimental**)
- Authenticated streaming `.kvy` file encryption: AES-256-GCM per chunk,
  truncation/reordering/tamper detection, atomic writes
- `KKEY` key files with optional Argon2id + AES-256-GCM password protection
- `kemvyra` CLI with human and JSON output, stable exit codes
- C ABI (`cdylib` + `staticlib`) with `kemvyra.h`, explicit ownership and
  panic containment
- Docker-first development, Criterion benchmarks, property tests, fuzz targets

## Cryptographic algorithms and standards

| Purpose | Algorithm | Standard | Source |
|---------|-----------|----------|--------|
| KEM | ML-KEM-768 | FIPS 203 | RustCrypto `ml-kem` |
| Signatures | ML-DSA-65 | FIPS 204 | RustCrypto `ml-dsa` |
| Classical ECDH | X25519 | RFC 7748 | `x25519-dalek` |
| KDF | HKDF-SHA-256 | RFC 5869 | RustCrypto `hkdf`/`sha2` |
| AEAD | AES-256-GCM | SP 800-38D | RustCrypto `aes-gcm` |
| Password KDF | Argon2id | RFC 9106 | RustCrypto `argon2` |
| Secret erasure | Zeroize | crate API | `zeroize` |
| Randomness | OS CSPRNG | - | `getrandom` |

**KEMVYRA-defined, not NIST-standardized:** the hybrid combiner
(`X25519 + ML-KEM-768` with HKDF-SHA-256 transcript binding) and the `.kvy`,
`KKEY` and `KSIG` container formats. The hybrid combiner is experimental and
has not been independently reviewed.

No FIPS validation is claimed. Using a FIPS-standardized algorithm is not the
same as being a validated module.

## Architecture and crate overview

```
kemvyra-core        types, algorithm ids, sizes, errors, configuration
kemvyra-kem         ML-KEM-768, X25519 and the hybrid combiner
kemvyra-signatures  ML-DSA-65 and KSIG signature files
kemvyra-encryption  AES-GCM, HKDF, .kvy header, streaming, file helpers
kemvyra-keystore    KKEY key files with optional Argon2id protection
kemvyra-ffi         C ABI (the only crate with unsafe)
kemvyra-cli         the `kemvyra` binary
kemvyra             facade crate re-exporting the others behind features
```

Details: `ARCHITECTURE.md`, `docs/CRYPTOGRAPHIC-DESIGN.md`,
`docs/ENVELOPE-FORMAT.md`, `docs/KEYSTORE-FORMAT.md`, `docs/FFI-API.md`.

## Installation

KEMVYRA is published on crates.io (v0.1.0). Install the facade, or use it from source:

```bash
git clone <repository-url> kemvyra
cd kemvyra
cargo build --release
# binary: target/release/kemvyra
```

Requirements: Rust 1.88 or newer (the workspace declares MSRV 1.88; the pinned
toolchain in `rust-toolchain.toml` is 1.98.1, which is what has been tested).
Docker Desktop is optional and used for the containerized profiles.

## Build from source

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release --workspace
```

Docker-first workflow:

```bash
docker compose run --rm dev cargo check --workspace
docker compose run --rm test
docker compose run --rm ffi
docker compose run --rm security
docker compose run --rm docs
docker compose run --rm benchmark
docker compose run --rm fuzz
docker compose run --rm dev bash
```

## CLI usage

```
kemvyra [--json] [-q|--quiet] <command>

commands: version, keygen, encrypt, decrypt, sign, verify, inspect, benchmark
```

```bash
# Hybrid keypair (password protects secret key files)
kemvyra keygen --out keys --mode hybrid
kemvyra keygen --out keys --type signing

# Encrypt a file into a .kvy envelope
kemvyra encrypt --input report.pdf --output report.kvy \
  --kem-pub keys/kem.pub --x25519-pub keys/x25519.pub

# Decrypt (mode comes from the envelope header)
kemvyra decrypt --input report.kvy --output report.pdf \
  --kem-key keys/kem.key --x25519-key keys/x25519.key

# Sign and verify
kemvyra sign --input report.pdf --output report.sig --signing-key keys/signing.key
kemvyra verify --input report.pdf --signature report.sig --signing-pub keys/signing.pub

# Inspect a header without decrypting
kemvyra inspect --input report.kvy
```

Full reference with JSON output and exit codes: `docs/CLI.md`.

## Rust API example

```rust
use kemvyra::core::EnvelopeConfig;
use kemvyra::encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use kemvyra::kem;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = kem::kem_keygen();
    let recipient = RecipientPublic::pqc(keys.public)?;
    let (envelope, _info) =
        encrypt_bytes(b"hello", &recipient, EnvelopeConfig::default())?;

    let identity =
        IdentitySecret::new(kemvyra::core::Mode::Pqc, keys.secret, Zeroizing::new(Vec::new()))?;
    let (plaintext, _info) = decrypt_bytes(&envelope, &identity)?;
    assert_eq!(plaintext, b"hello");
    Ok(())
}
```

For a path dependency in your own project:

```toml
[dependencies]
kemvyra = { path = "../kemvyra/crates/kemvyra", features = ["full"] }
```

The facade `prelude` re-exports the common types; note it also re-exports a
`Result` alias, so use `std::result::Result` in `main` when both are in scope.

## File encryption example

```rust
use kemvyra::core::EnvelopeConfig;
use kemvyra::encryption::{decrypt_file, encrypt_file, IdentitySecret, RecipientPublic};
use kemvyra::kem;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = kem::kem_keygen();
    let recipient = RecipientPublic::pqc(keys.public.clone())?;
    encrypt_file("plain.bin".as_ref(), "plain.kvy".as_ref(), &recipient,
                 EnvelopeConfig::default(), true)?;

    let identity =
        IdentitySecret::new(kemvyra::core::Mode::Pqc, keys.secret, Zeroizing::new(Vec::new()))?;
    decrypt_file("plain.kvy".as_ref(), "plain.out".as_ref(), &identity, true)?;
    Ok(())
}
```

A failed decryption leaves no partial file at the destination: plaintext is
written to a temporary file and renamed only after every chunk and the final
record authenticate.

## Digital signature example

```rust
use kemvyra::signatures::{keygen, sign, verify};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = keygen();
    let signature = sign(&keys.secret, b"message")?;
    verify(&keys.public, b"message", &signature)?;
    assert!(verify(&keys.public, b"other", &signature).is_err());
    Ok(())
}
```

## Hybrid KEM explanation

The hybrid mode combines a classical X25519 secret with an ML-KEM-768 secret,
so an attacker must break both to recover the key - a hedge while PQC
implementations mature and a fallback if one primitive is later weakened.

KEMVYRA's combiner: the ML-KEM ciphertext, the X25519 ephemeral public key and
both recipient public keys are length-prefixed into a transcript, hashed with
SHA-256 as the HKDF salt, and the two shared secrets are the HKDF input key
material (label `KEMVYRA hybrid KEM v1`). It is domain-separated, binds the
transcript, requires both secrets (no silent fallback), and is **experimental**
- a KEMVYRA-defined construction, not a standardized hybrid KEM. Standardized
alternatives (for example X-Wing, also X25519 + ML-KEM-768) are tracked in
`docs/HYBRID_CRYPTO_RESEARCH.md`.

## Security model and limitations

- **Not independently audited.** No external cryptographic or security review
  has been completed.
- **Hybrid combiner is experimental.** It is KEMVYRA-defined and unreviewed.
- **KAT and differential testing are incomplete.** Official NIST ACVP vectors
  and a second implementation are not yet wired in.
- **Long-running fuzz campaigns are future work.** Only bounded runs exist.
- **Windows key-file protection is limited.** Secret key files get mode 0600 on
  Unix; Windows ACLs are not modified (documented in
  `docs/SECURITY-LIMITATIONS.md`).
- **Side-channel resistance is not comprehensively established.** It relies on
  the upstream crates' constant-time claims; no measurement or review was done.
- **No FIPS validation.** No CMVP certificate exists for this code.
- **No claim of complete quantum security.** Post-quantum algorithms address
  known quantum threats; they do not make a system unbreakable.

Threat model: `THREAT_MODEL.md`. Full limitations:
`docs/SECURITY-LIMITATIONS.md`. Read both before trusting the toolkit with
anything important.

## Testing and verification

Executed on the recorded environment (details in `TESTING.md`):

| Check | Result |
|-------|--------|
| `cargo test --workspace` | 80 tests passed, 0 failed |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo fmt --all --check` | clean |
| `cargo doc --workspace --no-deps` with `-D warnings` | clean |
| `cargo audit` / `cargo deny check` | no known vulnerabilities, policies pass |
| Fuzz smoke (3 targets) | bounded runs, no crashes |
| C FFI example | compiled and ran in Docker |

Passing tests is evidence of behavior, not proof of cryptographic security.
The verification roadmap is `docs/CRYPTOGRAPHIC_VERIFICATION_ROADMAP.md`.

## Project status

- v0.1.0, pre-1.0. The v1 scope is implemented and frozen.
- Development, testing and packaging checks are complete locally.
- Ready for packaging; **not ready for production use**.
- Pending: external cryptographic review, independent security review, KAT and
  differential tests, a decision on Windows key protection, side-channel
  review.

See `docs/FINAL_READINESS_REPORT.md` and `docs/FINAL_AUDIT.md`.

## Roadmap

Near term: external review, KAT/differential tests, long fuzz campaign,
cross-platform CI execution. Research direction (not implemented):
crypto agility, standardized hybrid profiles, TLS/X.509 integration, embedded
and gateway use - see `ROADMAP.md` and the eight design documents under
`docs/` (`FUTURE_ARCHITECTURE.md` is the entry point). The IoT/embedded path is
documentation only and outside v1.

## Author and maintainer

Created and maintained by **Pouya Ghourchiani**.

- Website: https://ghourchiani.ir/
- KEMVYRA project page: https://ghourchiani.ir/projects/kemvyra
- Technical article: https://ghourchiani.ir/blog/kemvyra-rust-pqc-toolkit
- GitHub: https://github.com/Ghourchiani
## Contributing

See `CONTRIBUTING.md`. Reviews, test vectors, cryptographic feedback and
independent audits are especially welcome.

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
