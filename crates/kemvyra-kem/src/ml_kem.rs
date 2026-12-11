//! ML-KEM-768 key encapsulation (FIPS 203) built on the `ml-kem` crate (`RustCrypto`).

use kemvyra_core::algorithms::sizes;
use kemvyra_core::{Error, Result};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{DecapsulationKey, EncapsulationKey, Key, KeyExport, KeyInit, MlKem768};
use zeroize::Zeroizing;

/// Public (encapsulation) key length in bytes.
pub const PUBLIC_KEY_LEN: usize = sizes::ML_KEM_768_EK;
/// Secret (decapsulation) key seed length in bytes.
pub const SECRET_KEY_LEN: usize = sizes::ML_KEM_768_DK;
/// Ciphertext length in bytes.
pub const CIPHERTEXT_LEN: usize = sizes::ML_KEM_768_CT;
/// Shared secret length in bytes.
pub const SHARED_SECRET_LEN: usize = sizes::ML_KEM_768_SS;

type Ek = EncapsulationKey<MlKem768>;
type Dk = DecapsulationKey<MlKem768>;

fn parse_ek(bytes: &[u8]) -> Result<Ek> {
    let encoded = Key::<Ek>::try_from(bytes).map_err(|_| {
        Error::InvalidKey(format!(
            "ML-KEM-768 public key must be {PUBLIC_KEY_LEN} bytes"
        ))
    })?;
    Ek::new(&encoded)
        .map_err(|_| Error::InvalidKey("ML-KEM-768 public key failed validation".into()))
}

fn parse_dk(bytes: &[u8]) -> Result<Dk> {
    let seed = Key::<Dk>::try_from(bytes).map_err(|_| {
        Error::InvalidKey(format!(
            "ML-KEM-768 secret key must be {SECRET_KEY_LEN} bytes"
        ))
    })?;
    Ok(Dk::new(&seed))
}

fn parse_ct(bytes: &[u8]) -> Result<ml_kem::Ciphertext<MlKem768>> {
    ml_kem::Ciphertext::<MlKem768>::try_from(bytes).map_err(|_| {
        Error::InvalidCiphertext(format!(
            "ML-KEM-768 ciphertext must be {CIPHERTEXT_LEN} bytes"
        ))
    })
}

/// Generate an ML-KEM-768 keypair.
///
/// Returns `(encapsulation_key, decapsulation_key_seed)`.
#[must_use]
pub fn keygen() -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let (dk, ek) = MlKem768::generate_keypair();
    (
        ek.to_bytes().to_vec(),
        Zeroizing::new(dk.to_bytes().to_vec()),
    )
}

/// Derive the encapsulation key from a decapsulation key seed.
///
/// # Errors
/// Returns [`Error::InvalidKey`] when the seed is malformed.
pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>> {
    let dk = parse_dk(secret)?;
    Ok(dk.encapsulation_key().to_bytes().to_vec())
}

/// Encapsulate a fresh shared secret against `public_key`.
///
/// Returns `(ciphertext, shared_secret)`.
///
/// # Errors
/// Returns [`Error::InvalidKey`] when the public key is malformed.
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let ek = parse_ek(public_key)?;
    let (ct, ss) = ek.encapsulate();
    Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
}

/// Decapsulate a shared secret using `secret_key`.
///
/// ML-KEM decapsulation uses implicit rejection for invalid ciphertexts, so
/// this returns a deterministic-but-unrelated secret for malformed input; the
/// caller must authenticate the derived key (AEAD) to detect it.
///
/// # Errors
/// Returns [`Error::InvalidKey`] or [`Error::InvalidCiphertext`] for malformed input.
pub fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dk = parse_dk(secret_key)?;
    let ct = parse_ct(ciphertext)?;
    let ss = dk.decapsulate(&ct);
    Ok(Zeroizing::new(ss.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_encapsulate_decapsulate_roundtrip() {
        let (public, secret) = keygen();
        assert_eq!(public.len(), PUBLIC_KEY_LEN);
        assert_eq!(secret.len(), SECRET_KEY_LEN);
        let (ciphertext, shared) = encapsulate(&public).expect("encapsulate");
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(shared.len(), SHARED_SECRET_LEN);
        let recovered = decapsulate(&secret, &ciphertext).expect("decapsulate");
        assert_eq!(recovered.as_slice(), shared.as_slice());
    }

    #[test]
    fn public_from_secret_matches_keygen() {
        let (public, secret) = keygen();
        assert_eq!(public_from_secret(&secret).expect("derive"), public);
    }

    #[test]
    fn rejects_malformed_inputs() {
        let (public, secret) = keygen();
        let (ciphertext, _) = encapsulate(&public).expect("encapsulate");
        assert!(matches!(
            encapsulate(&public[..100]),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            decapsulate(&secret[..10], &ciphertext),
            Err(Error::InvalidKey(_))
        ));
        assert!(matches!(
            decapsulate(&secret, &ciphertext[..10]),
            Err(Error::InvalidCiphertext(_))
        ));
    }

    #[test]
    fn implicit_rejection_returns_unrelated_secret() {
        let (public, secret) = keygen();
        let (mut ciphertext, shared) = encapsulate(&public).expect("encapsulate");
        ciphertext[0] ^= 0xff;
        // Same length, so decapsulation succeeds by design (implicit rejection)
        // but must not return the original secret.
        let rejected = decapsulate(&secret, &ciphertext).expect("decapsulate");
        assert_ne!(rejected.as_slice(), shared.as_slice());
    }
}
