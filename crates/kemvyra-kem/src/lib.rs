//! Key establishment for KEMVYRA.
//!
//! - [`ml_kem`]: ML-KEM-768 (FIPS 203) via the `ml-kem` crate (`RustCrypto`).
//! - [`x25519`]: X25519 (RFC 7748) via `x25519-dalek`.
//! - [`hybrid`]: X25519 + ML-KEM-768 with HKDF-SHA-256 (experimental construction).
//!
//! All secret material is returned in [`zeroize::Zeroizing`] containers where
//! practical. Zeroization is best-effort; see `docs/SECURITY-LIMITATIONS.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod hybrid;
pub mod ml_kem;
pub mod x25519;

use zeroize::Zeroizing;

/// An ML-KEM-768 keypair.
#[derive(Debug)]
pub struct KemKeyPair {
    /// Encapsulation (public) key.
    pub public: Vec<u8>,
    /// Decapsulation (secret) key seed.
    pub secret: Zeroizing<Vec<u8>>,
}

/// Generate an ML-KEM-768 keypair.
#[must_use]
pub fn kem_keygen() -> KemKeyPair {
    let (public, secret) = ml_kem::keygen();
    KemKeyPair { public, secret }
}

/// A complete hybrid identity: ML-KEM plus X25519 keys.
#[derive(Debug)]
pub struct HybridKeyPair {
    /// ML-KEM-768 encapsulation key.
    pub kem_public: Vec<u8>,
    /// ML-KEM-768 decapsulation key seed.
    pub kem_secret: Zeroizing<Vec<u8>>,
    /// X25519 public key.
    pub x25519_public: Vec<u8>,
    /// X25519 secret key.
    pub x25519_secret: Zeroizing<Vec<u8>>,
}

/// Generate a hybrid (ML-KEM-768 + X25519) identity.
#[must_use]
pub fn hybrid_keygen() -> HybridKeyPair {
    let (kem_public, kem_secret) = ml_kem::keygen();
    let (x25519_public, x25519_secret) = x25519::keygen();
    HybridKeyPair {
        kem_public,
        kem_secret,
        x25519_public,
        x25519_secret,
    }
}
