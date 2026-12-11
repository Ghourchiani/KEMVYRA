//! ML-DSA-65 signatures (FIPS 204) for KEMVYRA.
//!
//! This is a thin, safe wrapper around the `ml-dsa` crate (`RustCrypto`). Secrets
//! are handled as raw 32-byte seeds (the FIPS 204 preferred serialization) and
//! returned in [`zeroize::Zeroizing`] containers where practical.
//!
//! # Example
//!
//! ```
//! let keys = kemvyra_signatures::keygen();
//! let signature = kemvyra_signatures::sign(&keys.secret, b"message").expect("sign");
//! kemvyra_signatures::verify(&keys.public, b"message", &signature).expect("verify");
//! assert!(kemvyra_signatures::verify(&keys.public, b"other", &signature).is_err());
//! ```
//!
//! # Status
//! ML-DSA-65 is the FIPS 204 final parameter set. This crate has not been
//! validated by a CMVP-accredited lab; see `SECURITY.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Detached signature files and file helpers.
pub mod file;

use kemvyra_core::algorithms::sizes;
use kemvyra_core::{Error, Result};
use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa65, Seed, Signature, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use zeroize::Zeroizing;

/// ML-DSA-65 verifying (public) key length in bytes.
pub const PUBLIC_KEY_LEN: usize = sizes::ML_DSA_65_VK;
/// ML-DSA-65 signature length in bytes.
pub const SIGNATURE_LEN: usize = sizes::ML_DSA_65_SIG;
/// ML-DSA-65 signing key seed length in bytes.
pub const SECRET_KEY_LEN: usize = sizes::ML_DSA_65_SK;

/// An ML-DSA-65 keypair.
#[derive(Debug)]
pub struct SigningKeyPair {
    /// Verifying (public) key bytes.
    pub public: Vec<u8>,
    /// Signing (secret) key seed.
    pub secret: Zeroizing<Vec<u8>>,
}

fn parse_seed(secret: &[u8]) -> Result<Seed> {
    Seed::try_from(secret).map_err(|_| {
        Error::InvalidKey(format!(
            "ML-DSA-65 secret seed must be {SECRET_KEY_LEN} bytes"
        ))
    })
}

fn parse_verifying(public: &[u8]) -> Result<VerifyingKey<MlDsa65>> {
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public).map_err(|_| {
        Error::InvalidKey(format!(
            "ML-DSA-65 public key must be {PUBLIC_KEY_LEN} bytes"
        ))
    })?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
}

fn parse_signature(signature: &[u8]) -> Result<Signature<MlDsa65>> {
    Signature::<MlDsa65>::try_from(signature).map_err(|_| {
        Error::InvalidCiphertext(format!(
            "ML-DSA-65 signature must be {SIGNATURE_LEN} bytes and structurally valid"
        ))
    })
}

/// Generate an ML-DSA-65 keypair using the OS CSPRNG.
#[must_use]
pub fn keygen() -> SigningKeyPair {
    let signing = SigningKey::<MlDsa65>::generate();
    let verifying = signing.verifying_key();
    let public = verifying.to_bytes().as_slice().to_vec();
    let secret = Zeroizing::new(signing.to_seed().as_slice().to_vec());
    SigningKeyPair { public, secret }
}

/// Derive the verifying key from a signing key seed.
///
/// # Errors
/// Returns [`Error::InvalidKey`] when the seed length is wrong.
pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>> {
    let seed = parse_seed(secret)?;
    let signing = SigningKey::<MlDsa65>::from_seed(&seed);
    Ok(signing.verifying_key().to_bytes().as_slice().to_vec())
}

/// Sign a message with a 32-byte ML-DSA-65 signing key seed.
///
/// Signing is deterministic as permitted by FIPS 204 (the randomized variant is
/// not exposed in v1).
///
/// # Errors
/// Returns [`Error::InvalidKey`] for a malformed seed or [`Error::Crypto`] if
/// the backend signing operation fails.
pub fn sign(secret: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let seed = parse_seed(secret)?;
    let signing = SigningKey::<MlDsa65>::from_seed(&seed);
    let signature = signing
        .try_sign(message)
        .map_err(|_| Error::Crypto("ML-DSA-65 signing failed".into()))?;
    Ok(signature.encode().as_slice().to_vec())
}

/// Verify a signature over `message`.
///
/// # Errors
/// Returns [`Error::AuthenticationFailed`] when the signature is invalid for
/// this key/message, or a key/ciphertext error for malformed input.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let verifying = parse_verifying(public)?;
    let signature = parse_signature(signature)?;
    verifying
        .verify(message, &signature)
        .map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let keys = keygen();
        assert_eq!(keys.public.len(), PUBLIC_KEY_LEN);
        assert_eq!(keys.secret.len(), SECRET_KEY_LEN);
        let signature = sign(&keys.secret, b"message").expect("sign");
        assert_eq!(signature.len(), SIGNATURE_LEN);
        verify(&keys.public, b"message", &signature).expect("verify");
    }

    #[test]
    fn derived_public_matches() {
        let keys = keygen();
        let derived = public_from_secret(&keys.secret).expect("derive");
        assert_eq!(derived, keys.public);
    }

    #[test]
    fn rejects_wrong_message() {
        let keys = keygen();
        let signature = sign(&keys.secret, b"message").expect("sign");
        match verify(&keys.public, b"tampered", &signature) {
            Err(Error::AuthenticationFailed) => {}
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        }
    }

    #[test]
    fn rejects_wrong_key() {
        let keys = keygen();
        let other = keygen();
        let signature = sign(&keys.secret, b"message").expect("sign");
        assert!(verify(&other.public, b"message", &signature).is_err());
    }

    #[test]
    fn rejects_malformed_lengths() {
        assert!(public_from_secret(&[0u8; 31]).is_err());
        assert!(sign(&[0u8; 31], b"m").is_err());
        assert!(verify(&[0u8; 10], b"m", &[0u8; 10]).is_err());
        let keys = keygen();
        let mut signature = sign(&keys.secret, b"m").expect("sign");
        signature[0] ^= 0xff;
        assert!(verify(&keys.public, b"m", &signature).is_err());
    }
}
