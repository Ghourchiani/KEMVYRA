# Security Policy - KEMVYRA

## Reporting a vulnerability

Do **not** open a public issue for a security vulnerability. Use the
repository's private security advisory form (GitHub "Security" tab ->
"Report a vulnerability") once the project is public, or contact the
maintainers privately out of band. Include: description, impact, affected
files/versions, reproduction steps, and any suggested fix. Allow reasonable
time for assessment before public disclosure.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes (current development line) |

There are no stable releases yet. Fixes are documented in `CHANGELOG.md`.

## What KEMVYRA provides

- Post-quantum key encapsulation (ML-KEM-768, FIPS 203) and signatures
  (ML-DSA-65, FIPS 204) through vetted RustCrypto implementations.
- X25519 key agreement (RFC 7748).
- Hybrid X25519 + ML-KEM-768 key establishment with an HKDF-SHA-256 combiner
  (**KEMVYRA-defined and experimental**).
- Authenticated streaming file encryption (`.kvy`): AES-256-GCM per chunk,
  truncation/reordering/tamper detection, atomic writes.
- Key files (`KKEY`) with optional Argon2id + AES-256-GCM protection.
- A C ABI with explicit ownership and panic containment.

## Security limitations (read this)

- **Not independently audited.** This project has not undergone a complete
  independent cryptographic security audit.
- **The hybrid combiner is experimental** and has not been externally
  reviewed. It is not a standardized hybrid KEM.
- **KAT and differential-testing coverage is incomplete.** Official test
  vectors and a second implementation are not yet wired in.
- **Long-running fuzz campaigns remain future work.** Only bounded runs exist.
- **Windows key-file protection is limited.** Secret key files get mode 0600
  on Unix; Windows ACLs are not modified. See `docs/SECURITY-LIMITATIONS.md`.
- **Side-channel resistance is not comprehensively established.** It relies
  on the upstream libraries' constant-time claims; no measurement or review
  was performed here.
- **No FIPS validation.** No CMVP certificate exists for this code. Using
  FIPS-standardized algorithms is not FIPS validation.
- **No claim of complete quantum security.** Post-quantum algorithms address
  known quantum threats; they do not make a system unbreakable.

Passing the local test suite does not prove cryptographic security.

## Non-goals

- Building cryptographic primitives from scratch.
- Claiming FIPS validation or government certification without an official
  process.
- Eliminating every side channel (timing, power, EM) in software alone.
- Secure key custody beyond the file keystore and OS permissions.

## Operational guidance

- Back up private keys securely; loss may be unrecoverable.
- Use strong, unique passwords for protected key files.
- Treat authentication failures as hard errors.
- Keep dependencies updated; review `cargo audit` / `cargo deny` results.
- Prefer the Docker profiles for reproducible builds.

## Development rules

- No custom cryptography.
- No logging of secrets (keys, passwords, shared secrets).
- No silent fallbacks in algorithm negotiation.
- All panic paths caught at the FFI boundary; no unwinding into C.
- Dependency updates are manual and reviewed; no dependency bots.
