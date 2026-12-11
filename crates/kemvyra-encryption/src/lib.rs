//! Authenticated `.kvy` envelope encryption for KEMVYRA.
//!
//! The envelope uses a KEM (ML-KEM-768, or X25519 + ML-KEM-768 hybrid) to
//! establish a 32-byte secret, HKDF-SHA-256 to derive a key-encryption key,
//! AES-256-GCM to wrap a random File Encryption Key (FEK), and AES-256-GCM in
//! 1 MiB chunks to protect the content. Every chunk is authenticated
//! independently and the final record commits to the chunk count and header
//! digest, so truncation, reordering and header substitution are detected.
//!
//! # Example
//!
//! ```
//! use kemvyra_core::{EnvelopeConfig, Mode};
//! use kemvyra_encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
//! use zeroize::Zeroizing;
//!
//! let keys = kemvyra_kem::kem_keygen();
//! let recipient = RecipientPublic::pqc(keys.public.clone()).expect("recipient");
//! let (envelope, _info) =
//!     encrypt_bytes(b"secret payload", &recipient, EnvelopeConfig::default()).expect("encrypt");
//!
//! let identity = IdentitySecret::new(Mode::Pqc, keys.secret.clone(), Zeroizing::new(Vec::new()))
//!     .expect("identity");
//! let (plaintext, _info) = decrypt_bytes(&envelope, &identity).expect("decrypt");
//! assert_eq!(plaintext, b"secret payload");
//! ```
//!
//! # Status
//! The hybrid combiner is KEMVYRA-defined and experimental; see
//! `docs/CRYPTOGRAPHIC-DESIGN.md` and `docs/SECURITY-LIMITATIONS.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// AES-256-GCM helpers used by the envelope and available for advanced use.
pub mod aead;
/// The versioned `.kvy` header and public types.
pub mod envelope;
/// HKDF-SHA-256 derivations used by the envelope.
pub mod kdf;
/// Chunked AEAD streaming.
pub mod streaming;

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use kemvyra_core::{EnvelopeConfig, Error, Result};
use tempfile::NamedTempFile;

pub use envelope::{
    decrypt_bytes, encrypt_bytes, inspect_bytes, EnvelopeInfo, IdentitySecret, RecipientPublic,
    FORMAT_VERSION, MAGIC,
};
pub use streaming::{decrypt_stream, encrypt_stream};

/// Check that `path` may be written given the overwrite policy.
fn check_destination(path: &Path, overwrite: bool) -> Result<()> {
    if path.exists() {
        if overwrite {
            // `NamedTempFile::persist` replaces on both Unix and Windows.
            return Ok(());
        }
        return Err(Error::AlreadyExists(path.display().to_string()));
    }
    Ok(())
}

/// Encrypt `input` to `output` with an atomic temporary-file rename.
///
/// The destination is never created unless encryption completes and the file
/// is flushed. Existing files are only replaced when `overwrite` is true.
///
/// # Errors
/// Returns key/RNG/AEAD/I/O errors. Refuses to overwrite unless requested.
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    recipient: &RecipientPublic,
    config: EnvelopeConfig,
    overwrite: bool,
) -> Result<EnvelopeInfo> {
    check_destination(output, overwrite)?;
    let metadata = std::fs::metadata(input)?;
    if !metadata.is_file() {
        return Err(Error::InvalidFormat(format!(
            "input is not a regular file: {}",
            input.display()
        )));
    }
    let reader = BufReader::new(File::open(input)?);
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let temp = NamedTempFile::new_in(parent)?;
    let info = encrypt_stream(reader, temp.as_file(), recipient, config, metadata.len())?;
    temp.as_file().sync_all()?;
    temp.persist(output).map_err(|e| Error::Io(e.error))?;
    Ok(info)
}

/// Decrypt `input` to `output` with an atomic temporary-file rename.
///
/// Plaintext is written to a temporary file and renamed only after every chunk
/// and the final record authenticate, so a failed decryption leaves no partial
/// plaintext at `output`.
///
/// # Errors
/// Returns format/key/authentication/I/O errors. Refuses to overwrite unless
/// requested.
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    identity: &IdentitySecret,
    overwrite: bool,
) -> Result<EnvelopeInfo> {
    check_destination(output, overwrite)?;
    let reader = BufReader::new(File::open(input)?);
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let temp = NamedTempFile::new_in(parent)?;
    let info = decrypt_stream(reader, temp.as_file(), identity)?;
    temp.as_file().sync_all()?;
    temp.persist(output).map_err(|e| Error::Io(e.error))?;
    Ok(info)
}

/// Read and validate only the header of an envelope file.
///
/// # Errors
/// Returns format/version errors or I/O errors.
pub fn inspect_file(path: &Path) -> Result<EnvelopeInfo> {
    let mut reader = BufReader::new(File::open(path)?);
    let header = envelope::Header::read_from(&mut reader)?;
    Ok(header.info())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemvyra_core::Mode;
    use zeroize::Zeroizing;

    fn pqc_pair() -> (RecipientPublic, IdentitySecret) {
        let keys = kemvyra_kem::kem_keygen();
        let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
        let identity =
            IdentitySecret::new(Mode::Pqc, keys.secret, Zeroizing::new(Vec::new())).expect("id");
        (recipient, identity)
    }

    fn hybrid_pair() -> (RecipientPublic, IdentitySecret) {
        let keys = kemvyra_kem::hybrid_keygen();
        let recipient =
            RecipientPublic::hybrid(keys.kem_public, keys.x25519_public).expect("recipient");
        let identity = IdentitySecret::new(Mode::Hybrid, keys.kem_secret, keys.x25519_secret)
            .expect("identity");
        (recipient, identity)
    }

    fn config() -> EnvelopeConfig {
        EnvelopeConfig::new(4096).expect("chunk size")
    }

    #[test]
    fn pqc_roundtrip_empty() {
        let (recipient, identity) = pqc_pair();
        let (envelope, info) = encrypt_bytes(b"", &recipient, config()).expect("encrypt");
        assert_eq!(info.chunk_count, 0);
        let (plaintext, info2) = decrypt_bytes(&envelope, &identity).expect("decrypt");
        assert!(plaintext.is_empty());
        assert_eq!(info, info2);
        assert_eq!(inspect_bytes(&envelope).expect("inspect"), info);
    }

    #[test]
    fn pqc_roundtrip_multi_chunk() {
        let (recipient, identity) = pqc_pair();
        let plaintext: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let (envelope, info) = encrypt_bytes(&plaintext, &recipient, config()).expect("encrypt");
        assert_eq!(info.chunk_count, 3);
        let (output, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
        assert_eq!(output, plaintext);
    }

    #[test]
    fn hybrid_roundtrip() {
        let (recipient, identity) = hybrid_pair();
        let plaintext = vec![7u8; 9_000];
        let (envelope, info) = encrypt_bytes(&plaintext, &recipient, config()).expect("encrypt");
        assert_eq!(info.mode, Mode::Hybrid);
        assert_eq!(info.ephemeral_public_len, 32);
        let (output, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
        assert_eq!(output, plaintext);
    }

    #[test]
    fn rejects_wrong_key() {
        let (recipient, _) = pqc_pair();
        let (_, other_identity) = pqc_pair();
        let (envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        assert!(decrypt_bytes(&envelope, &other_identity).is_err());
    }

    #[test]
    fn rejects_mode_mismatch() {
        let (recipient, _) = pqc_pair();
        let (_, hybrid_identity) = hybrid_pair();
        let (envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        match decrypt_bytes(&envelope, &hybrid_identity) {
            Err(Error::UnsupportedAlgorithm(_)) => {}
            other => panic!("expected UnsupportedAlgorithm, got {other:?}"),
        }
    }

    #[test]
    fn rejects_header_tamper() {
        let (recipient, identity) = pqc_pair();
        let (mut envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        // Byte 5 is the suite id; byte 8.. starts the KEM ciphertext length.
        envelope[5] ^= 0xff;
        assert!(decrypt_bytes(&envelope, &identity).is_err());
        assert!(inspect_bytes(&envelope).is_err());
    }

    #[test]
    fn rejects_truncation() {
        let (recipient, identity) = pqc_pair();
        let (envelope, _) = encrypt_bytes(&vec![1u8; 5000], &recipient, config()).expect("encrypt");
        let truncated = &envelope[..envelope.len() - 1];
        assert!(decrypt_bytes(truncated, &identity).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        let (recipient, identity) = pqc_pair();
        let (mut envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        envelope.push(0);
        assert!(decrypt_bytes(&envelope, &identity).is_err());
    }

    #[test]
    fn rejects_chunk_tamper() {
        let (recipient, identity) = pqc_pair();
        let plaintext = vec![9u8; 5000];
        let (mut envelope, info) =
            encrypt_bytes(&plaintext, &recipient, config()).expect("encrypt");
        // Flip a byte inside the first chunk ciphertext (header + 28-byte framing).
        let offset = info.header_len + 8 + 4 + 12 + 4 + 100;
        envelope[offset] ^= 0xff;
        assert!(decrypt_bytes(&envelope, &identity).is_err());
    }

    #[test]
    fn rejects_chunk_reorder() {
        let (recipient, identity) = pqc_pair();
        // 3 full chunks: every record has the same size, so swap records 0 and 1.
        let plaintext = vec![3u8; 3 * 4096];
        let (envelope, info) = encrypt_bytes(&plaintext, &recipient, config()).expect("encrypt");
        let record = 8 + 4 + 12 + 4 + 4096 + 16;
        let start = info.header_len;
        let mut tampered = envelope.clone();
        let first: Vec<u8> = envelope[start..start + record].to_vec();
        let second: Vec<u8> = envelope[start + record..start + 2 * record].to_vec();
        tampered[start..start + record].copy_from_slice(&second);
        tampered[start + record..start + 2 * record].copy_from_slice(&first);
        assert!(decrypt_bytes(&tampered, &identity).is_err());
    }

    #[test]
    fn file_roundtrip_and_overwrite_guard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input = dir.path().join("in.bin");
        let encrypted = dir.path().join("in.kvy");
        let decrypted = dir.path().join("out.bin");
        std::fs::write(&input, b"file payload").expect("write");
        let (recipient, identity) = pqc_pair();
        encrypt_file(&input, &encrypted, &recipient, config(), false).expect("encrypt file");
        assert!(encrypt_file(&input, &encrypted, &recipient, config(), false).is_err());
        decrypt_file(&encrypted, &decrypted, &identity, false).expect("decrypt file");
        assert_eq!(std::fs::read(&decrypted).expect("read"), b"file payload");
        assert_eq!(inspect_file(&encrypted).expect("inspect").mode, Mode::Pqc);
    }

    #[test]
    fn failed_decrypt_leaves_no_output() {
        let dir = tempfile::tempdir().expect("tempdir");
        let encrypted = dir.path().join("in.kvy");
        let decrypted = dir.path().join("out.bin");
        let (recipient, _) = pqc_pair();
        let (_, other) = pqc_pair();
        let (mut envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        envelope.truncate(envelope.len() - 5);
        std::fs::write(&encrypted, &envelope).expect("write");
        assert!(decrypt_file(&encrypted, &decrypted, &other, false).is_err());
        assert!(!decrypted.exists());
    }

    #[test]
    fn rejects_bad_header_fields() {
        let (recipient, _) = pqc_pair();
        let (envelope, _) = encrypt_bytes(b"payload", &recipient, config()).expect("encrypt");
        // Fixed header offsets: 4 = version, 6 = flags, 7 = reserved.
        for (offset, value) in [(4usize, 2u8), (6, 1), (7, 1)] {
            let mut bad = envelope.clone();
            bad[offset] = value;
            assert!(inspect_bytes(&bad).is_err(), "offset {offset} accepted");
        }
    }
}
