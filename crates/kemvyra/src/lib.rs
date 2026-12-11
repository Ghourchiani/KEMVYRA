//! KEMVYRA — post-quantum cryptography toolkit.
//!
//! This facade crate re-exports the individual KEMVYRA crates behind Cargo
//! features so applications can depend on one crate and enable only what they
//! use:
//!
//! ```toml
//! [dependencies]
//! kemvyra = { version = "0.1", default-features = false, features = ["encryption", "kem"] }
//! ```
//!
//! Each underlying crate is also published separately:
//!
//! - [`kemvyra_core`] — identifiers, errors, configuration.
//! - [`kemvyra_kem`] — ML-KEM-768, X25519 and the experimental hybrid combiner.
//! - [`kemvyra_signatures`] — ML-DSA-65 signatures.
//! - [`kemvyra_encryption`] — `.kvy` envelope encryption.
//! - [`kemvyra_keystore`] — versioned key files with optional password protection.
//!
//! # Example (default features)
//!
//! ```
//! use kemvyra::core::EnvelopeConfig;
//! use kemvyra::encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
//! use kemvyra::kem;
//! use zeroize::Zeroizing;
//!
//! let keys = kem::kem_keygen();
//! let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
//! let (envelope, _) = encrypt_bytes(b"hello", &recipient, EnvelopeConfig::default()).expect("encrypt");
//! let identity =
//!     IdentitySecret::new(kemvyra::core::Mode::Pqc, keys.secret, Zeroizing::new(Vec::new()))
//!         .expect("identity");
//! let (plaintext, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
//! assert_eq!(plaintext, b"hello");
//! ```
//!
//! # Security status
//! This is a pre-1.0 implementation. ML-KEM and ML-DSA use the `RustCrypto`
//! implementations of the final FIPS 203/204 standards and have not been
//! CMVP-validated here. The hybrid combiner is KEMVYRA-defined and marked
//! experimental. See `SECURITY.md` and `docs/SECURITY-LIMITATIONS.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub use kemvyra_core as core;
pub use kemvyra_core::{
    version_string, Error, KemAlgorithm, KeyKind, Mode, Result, SignatureAlgorithm, FORMAT_VERSION,
    VERSION,
};

#[cfg(feature = "encryption")]
pub use kemvyra_encryption as encryption;
#[cfg(feature = "kem")]
pub use kemvyra_kem as kem;
#[cfg(feature = "keystore")]
pub use kemvyra_keystore as keystore;
#[cfg(feature = "signatures")]
pub use kemvyra_signatures as signatures;

/// Common imports for applications.
pub mod prelude {
    pub use crate::core::{EnvelopeConfig, Error, KeyKind, Mode, Result};
    #[cfg(feature = "encryption")]
    pub use crate::encryption::{
        decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file, inspect_file, IdentitySecret,
        RecipientPublic,
    };
    #[cfg(feature = "kem")]
    pub use crate::kem::{hybrid_keygen, kem_keygen, HybridKeyPair, KemKeyPair};
    #[cfg(feature = "keystore")]
    pub use crate::keystore::{read_public, read_secret, write_public, write_secret};
    #[cfg(feature = "signatures")]
    pub use crate::signatures::{keygen as signing_keygen, sign, verify, SigningKeyPair};
}
