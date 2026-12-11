//! Algorithm and suite identifiers used on disk and over the FFI boundary.

use core::fmt;

/// Key-encapsulation algorithm identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KemAlgorithm {
    /// ML-KEM-768 (FIPS 203, security category 3).
    MlKem768 = 0x01,
}

impl KemAlgorithm {
    /// Stable byte identifier used in serialized keys and envelopes.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse a byte identifier.
    ///
    /// # Errors
    /// Returns the raw value if it is not a known algorithm.
    pub const fn from_id(id: u8) -> Result<Self, u8> {
        match id {
            0x01 => Ok(Self::MlKem768),
            other => Err(other),
        }
    }
}

impl fmt::Display for KemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlKem768 => f.write_str("ML-KEM-768"),
        }
    }
}

/// Signature algorithm identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// ML-DSA-65 (FIPS 204, security category 3).
    MlDsa65 = 0x01,
}

impl SignatureAlgorithm {
    /// Stable byte identifier used in serialized keys and signatures.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse a byte identifier.
    ///
    /// # Errors
    /// Returns the raw value if it is not a known algorithm.
    pub const fn from_id(id: u8) -> Result<Self, u8> {
        match id {
            0x01 => Ok(Self::MlDsa65),
            other => Err(other),
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MlDsa65 => f.write_str("ML-DSA-65"),
        }
    }
}

/// Encryption mode / envelope suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Mode {
    /// Post-quantum only: ML-KEM-768 + AES-256-GCM.
    Pqc = 0x01,
    /// Hybrid: X25519 + ML-KEM-768 + AES-256-GCM.
    Hybrid = 0x02,
}

impl Mode {
    /// Envelope suite identifier (`suite_id` field).
    #[must_use]
    pub const fn suite_id(self) -> u8 {
        self as u8
    }

    /// Parse a suite identifier.
    ///
    /// # Errors
    /// Returns the raw value if it is not a known suite.
    pub const fn from_suite_id(id: u8) -> Result<Self, u8> {
        match id {
            0x01 => Ok(Self::Pqc),
            0x02 => Ok(Self::Hybrid),
            other => Err(other),
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pqc => f.write_str("pqc"),
            Self::Hybrid => f.write_str("hybrid"),
        }
    }
}

/// What a serialized key contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyKind {
    /// ML-KEM encapsulation (public) key.
    KemEncapsulation = 0x01,
    /// ML-KEM decapsulation (private) key.
    KemDecapsulation = 0x02,
    /// X25519 public key.
    X25519Public = 0x03,
    /// X25519 secret key.
    X25519Secret = 0x04,
    /// ML-DSA verifying (public) key.
    SigningPublic = 0x05,
    /// ML-DSA signing (private) key.
    SigningSecret = 0x06,
}

impl KeyKind {
    /// Stable byte identifier used in key files and the FFI boundary.
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse a byte identifier.
    ///
    /// # Errors
    /// Returns the raw value if it is not a known key kind.
    pub const fn from_id(id: u8) -> core::result::Result<Self, u8> {
        match id {
            0x01 => Ok(Self::KemEncapsulation),
            0x02 => Ok(Self::KemDecapsulation),
            0x03 => Ok(Self::X25519Public),
            0x04 => Ok(Self::X25519Secret),
            0x05 => Ok(Self::SigningPublic),
            0x06 => Ok(Self::SigningSecret),
            other => Err(other),
        }
    }

    /// Whether this key kind contains secret material.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(
            self,
            Self::KemDecapsulation | Self::X25519Secret | Self::SigningSecret
        )
    }
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::KemEncapsulation => "ml-kem-768-public",
            Self::KemDecapsulation => "ml-kem-768-secret",
            Self::X25519Public => "x25519-public",
            Self::X25519Secret => "x25519-secret",
            Self::SigningPublic => "ml-dsa-65-public",
            Self::SigningSecret => "ml-dsa-65-secret",
        };
        f.write_str(name)
    }
}

/// Byte sizes for the supported parameter sets and encoding formats.
pub mod sizes {
    /// ML-KEM-768 encapsulation key bytes.
    pub const ML_KEM_768_EK: usize = 1184;
    /// ML-KEM-768 ciphertext bytes.
    pub const ML_KEM_768_CT: usize = 1088;
    /// ML-KEM-768 decapsulation key seed bytes.
    pub const ML_KEM_768_DK: usize = 64;
    /// ML-KEM-768 shared secret bytes.
    pub const ML_KEM_768_SS: usize = 32;

    /// ML-DSA-65 verifying key bytes.
    pub const ML_DSA_65_VK: usize = 1952;
    /// ML-DSA-65 signature bytes.
    pub const ML_DSA_65_SIG: usize = 3309;
    /// ML-DSA-65 signing key seed bytes.
    pub const ML_DSA_65_SK: usize = 32;

    /// X25519 public key bytes.
    pub const X25519_PUBLIC: usize = 32;
    /// X25519 secret key bytes.
    pub const X25519_SECRET: usize = 32;

    /// AES-256 key bytes.
    pub const AEAD_KEY: usize = 32;
    /// AES-GCM nonce bytes.
    pub const AEAD_NONCE: usize = 12;
    /// AES-GCM tag bytes.
    pub const AEAD_TAG: usize = 16;
    /// Default salt bytes.
    pub const SALT: usize = 32;
    /// SHA-256 digest bytes.
    pub const SHA256: usize = 32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_ids_roundtrip() {
        assert_eq!(
            KemAlgorithm::from_id(KemAlgorithm::MlKem768.id()),
            Ok(KemAlgorithm::MlKem768)
        );
        assert_eq!(
            SignatureAlgorithm::from_id(SignatureAlgorithm::MlDsa65.id()),
            Ok(SignatureAlgorithm::MlDsa65)
        );
        for mode in [Mode::Pqc, Mode::Hybrid] {
            assert_eq!(Mode::from_suite_id(mode.suite_id()), Ok(mode));
        }
        for kind in [
            KeyKind::KemEncapsulation,
            KeyKind::KemDecapsulation,
            KeyKind::X25519Public,
            KeyKind::X25519Secret,
            KeyKind::SigningPublic,
            KeyKind::SigningSecret,
        ] {
            assert_eq!(KeyKind::from_id(kind.id()), Ok(kind));
        }
    }

    #[test]
    fn unknown_ids_are_rejected() {
        assert_eq!(KemAlgorithm::from_id(0x00), Err(0x00));
        assert_eq!(KemAlgorithm::from_id(0xff), Err(0xff));
        assert_eq!(SignatureAlgorithm::from_id(0x02), Err(0x02));
        assert_eq!(Mode::from_suite_id(0x03), Err(0x03));
        assert_eq!(KeyKind::from_id(0x07), Err(0x07));
    }

    #[test]
    fn display_names() {
        assert_eq!(KemAlgorithm::MlKem768.to_string(), "ML-KEM-768");
        assert_eq!(SignatureAlgorithm::MlDsa65.to_string(), "ML-DSA-65");
        assert_eq!(Mode::Pqc.to_string(), "pqc");
        assert_eq!(Mode::Hybrid.to_string(), "hybrid");
        assert_eq!(KeyKind::KemDecapsulation.to_string(), "ml-kem-768-secret");
        assert_eq!(KeyKind::SigningPublic.to_string(), "ml-dsa-65-public");
    }

    #[test]
    fn secret_classification() {
        assert!(!KeyKind::KemEncapsulation.is_secret());
        assert!(KeyKind::KemDecapsulation.is_secret());
        assert!(!KeyKind::X25519Public.is_secret());
        assert!(KeyKind::X25519Secret.is_secret());
        assert!(!KeyKind::SigningPublic.is_secret());
        assert!(KeyKind::SigningSecret.is_secret());
    }

    #[test]
    fn sizes_match_standards() {
        // FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 fixed sizes, plus the
        // AES-256-GCM/HKDF constants the formats depend on.
        assert_eq!(sizes::ML_KEM_768_EK, 1184);
        assert_eq!(sizes::ML_KEM_768_CT, 1088);
        assert_eq!(sizes::ML_KEM_768_SS, 32);
        assert_eq!(sizes::ML_DSA_65_VK, 1952);
        assert_eq!(sizes::ML_DSA_65_SIG, 3309);
        assert_eq!(sizes::X25519_PUBLIC, 32);
        assert_eq!(sizes::X25519_SECRET, 32);
        assert_eq!(sizes::AEAD_KEY, 32);
        assert_eq!(sizes::AEAD_NONCE, 12);
        assert_eq!(sizes::AEAD_TAG, 16);
        assert_eq!(sizes::SALT, 32);
        assert_eq!(sizes::SHA256, 32);
    }
}
