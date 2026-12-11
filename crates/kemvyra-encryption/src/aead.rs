//! AES-256-GCM helpers.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use kemvyra_core::{Error, Result};

/// Encrypt `plaintext` with AES-256-GCM. Returns ciphertext || tag.
///
/// # Errors
/// Returns [`Error::Crypto`] for an invalid key or encryption failure.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::Crypto("invalid AES-256-GCM key length".into()))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("AES-256-GCM encryption failed".into()))
}

/// Decrypt `ciphertext` (ciphertext || tag) with AES-256-GCM.
///
/// # Errors
/// Returns [`Error::AuthenticationFailed`] when the tag does not verify.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::Crypto("invalid AES-256-GCM key length".into()))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

/// Fill a buffer with OS CSPRNG bytes.
///
/// # Errors
/// Returns [`Error::Crypto`] when the OS RNG fails.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Crypto(format!("OS RNG failure: {e}")))
}

/// Generate a random 12-byte nonce.
///
/// # Errors
/// Returns [`Error::Crypto`] when the OS RNG fails.
pub fn random_nonce() -> Result<[u8; 12]> {
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce)?;
    Ok(nonce)
}

/// Generate a random 32-byte key.
///
/// # Errors
/// Returns [`Error::Crypto`] when the OS RNG fails.
pub fn random_key() -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    random_bytes(&mut key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_with_aad() {
        let key = random_key().expect("key");
        let nonce = random_nonce().expect("nonce");
        let sealed = seal(&key, &nonce, b"aad", b"payload").expect("seal");
        assert_eq!(sealed.len(), b"payload".len() + 16);
        assert_eq!(
            open(&key, &nonce, b"aad", &sealed).expect("open"),
            b"payload"
        );
    }

    #[test]
    fn open_rejects_tamper_wrong_aad_and_wrong_key() {
        let key = random_key().expect("key");
        let nonce = random_nonce().expect("nonce");
        let sealed = seal(&key, &nonce, b"aad", b"payload").expect("seal");

        let mut tampered = sealed.clone();
        tampered[0] ^= 0xff;
        assert!(matches!(
            open(&key, &nonce, b"aad", &tampered),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            open(&key, &nonce, b"other", &sealed),
            Err(Error::AuthenticationFailed)
        ));
        let other_key = random_key().expect("key");
        assert!(matches!(
            open(&other_key, &nonce, b"aad", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn random_outputs_differ() {
        assert_ne!(random_key().expect("key"), random_key().expect("key"));
        assert_ne!(
            random_nonce().expect("nonce"),
            random_nonce().expect("nonce")
        );
    }
}
