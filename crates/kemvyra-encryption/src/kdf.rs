//! HKDF-SHA-256 key derivation with explicit domain separation.

use hkdf::Hkdf;
use kemvyra_core::{Error, Result};
use sha2::Sha256;

fn expand(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out)
        .map_err(|_| Error::Crypto("HKDF expand failed".into()))
}

/// Derive the key that wraps the File Encryption Key.
///
/// # Errors
/// Returns [`Error::Crypto`] if HKDF fails (fixed-length output cannot in practice).
pub fn derive_wrap_key(secret: &[u8], salt: &[u8], header_digest: &[u8]) -> Result<[u8; 32]> {
    let mut info = Vec::with_capacity(24 + header_digest.len());
    info.extend_from_slice(b"KEMVYRA fek wrap v1");
    info.extend_from_slice(header_digest);
    let mut out = [0u8; 32];
    expand(secret, Some(salt), &info, &mut out)?;
    Ok(out)
}

/// Derive the per-chunk AEAD key.
///
/// # Errors
/// Returns [`Error::Crypto`] if HKDF fails.
pub fn derive_chunk_key(fek: &[u8], suite_id: u8, chunk_index: u64) -> Result<[u8; 32]> {
    let mut info = Vec::with_capacity(19 + 1 + 8);
    info.extend_from_slice(b"KEMVYRA chunk v1");
    info.push(suite_id);
    info.extend_from_slice(&chunk_index.to_be_bytes());
    let mut out = [0u8; 32];
    expand(fek, None, &info, &mut out)?;
    Ok(out)
}

/// Derive the key for the final authentication record.
///
/// # Errors
/// Returns [`Error::Crypto`] if HKDF fails.
pub fn derive_final_key(fek: &[u8], suite_id: u8) -> Result<[u8; 32]> {
    let mut info = Vec::with_capacity(19 + 1);
    info.extend_from_slice(b"KEMVYRA final v1");
    info.push(suite_id);
    let mut out = [0u8; 32];
    expand(fek, None, &info, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_keys_are_domain_separated() {
        let fek = [7u8; 32];
        let first = derive_chunk_key(&fek, 1, 0).expect("kdf");
        assert_eq!(first, derive_chunk_key(&fek, 1, 0).expect("kdf"));
        assert_ne!(first, derive_chunk_key(&fek, 1, 1).expect("kdf"));
        assert_ne!(first, derive_chunk_key(&fek, 2, 0).expect("kdf"));
    }

    #[test]
    fn wrap_key_binds_salt_and_digest() {
        let secret = [9u8; 32];
        let salt = [1u8; 32];
        let digest = [2u8; 32];
        let base = derive_wrap_key(&secret, &salt, &digest).expect("kdf");
        assert_eq!(base, derive_wrap_key(&secret, &salt, &digest).expect("kdf"));
        assert_ne!(
            base,
            derive_wrap_key(&secret, &[3u8; 32], &digest).expect("kdf")
        );
        assert_ne!(
            base,
            derive_wrap_key(&secret, &salt, &[4u8; 32]).expect("kdf")
        );
    }

    #[test]
    fn final_key_is_distinct_from_chunk_keys() {
        let fek = [5u8; 32];
        let final_key = derive_final_key(&fek, 1).expect("kdf");
        assert_ne!(final_key, derive_chunk_key(&fek, 1, 0).expect("kdf"));
        assert_ne!(final_key, derive_final_key(&fek, 2).expect("kdf"));
    }
}
