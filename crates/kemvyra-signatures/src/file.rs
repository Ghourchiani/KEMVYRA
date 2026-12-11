//! Detached signature files (`KSIG` container) and file helpers.
//!
//! Layout:
//!
//! ```text
//! magic     [4]  "KSIG"
//! version   u8   1
//! alg       u8   1 = ML-DSA-65
//! sig_len   u32
//! sig       [sig_len]
//! digest    [32] SHA-256 of every preceding byte
//! ```

use std::io::{Read, Write};
use std::path::Path;

use kemvyra_core::{Error, Result};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

/// Signature-file magic.
pub const MAGIC: &[u8; 4] = b"KSIG";
/// Signature-file format version.
pub const VERSION: u8 = 1;
/// Algorithm identifier for ML-DSA-65 inside the container.
pub const ALG_ML_DSA_65: u8 = 0x01;
const DIGEST_LEN: usize = 32;

fn encode(signature: &[u8]) -> Result<Vec<u8>> {
    if signature.len() != crate::SIGNATURE_LEN {
        return Err(Error::InvalidCiphertext(format!(
            "ML-DSA-65 signature must be {} bytes",
            crate::SIGNATURE_LEN
        )));
    }
    let mut out = Vec::with_capacity(4 + 4 + signature.len() + DIGEST_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(ALG_ML_DSA_65);
    out.extend_from_slice(&u32::try_from(signature.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(signature);
    let digest: [u8; DIGEST_LEN] = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Parse a `KSIG` container and return the raw signature bytes.
///
/// # Errors
/// Returns format/version/algorithm errors for malformed input.
pub fn decode_signature(bytes: &[u8]) -> Result<Vec<u8>> {
    let min = 4 + 1 + 1 + 4 + crate::SIGNATURE_LEN + DIGEST_LEN;
    if bytes.len() != min {
        return Err(Error::InvalidFormat(format!(
            "signature file must be {min} bytes, got {}",
            bytes.len()
        )));
    }
    if &bytes[..4] != MAGIC {
        return Err(Error::InvalidFormat("bad signature file magic".into()));
    }
    if bytes[4] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[4]));
    }
    if bytes[5] != ALG_ML_DSA_65 {
        return Err(Error::UnsupportedAlgorithm(u16::from(bytes[5])));
    }
    let sig_len = u32::from_be_bytes(
        bytes[6..10]
            .try_into()
            .map_err(|_| Error::InvalidFormat("signature length field".into()))?,
    ) as usize;
    if sig_len != crate::SIGNATURE_LEN {
        return Err(Error::InvalidFormat("invalid signature length".into()));
    }
    let sig_start = 10;
    let sig_end = sig_start + sig_len;
    let stored: [u8; DIGEST_LEN] = bytes[sig_end..]
        .try_into()
        .map_err(|_| Error::InvalidFormat("signature digest length".into()))?;
    let computed: [u8; DIGEST_LEN] = Sha256::digest(&bytes[..sig_end]).into();
    if stored != computed {
        return Err(Error::InvalidFormat(
            "signature file digest mismatch".into(),
        ));
    }
    Ok(bytes[sig_start..sig_end].to_vec())
}

/// Write a detached signature file, replacing `path` only when `overwrite`.
///
/// # Errors
/// Returns an I/O error when the destination exists and overwrite is false.
pub fn write_signature(path: &Path, signature: &[u8], overwrite: bool) -> Result<()> {
    if path.exists() && !overwrite {
        return Err(Error::AlreadyExists(path.display().to_string()));
    }
    let bytes = encode(signature)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

/// Read a detached signature file.
///
/// # Errors
/// Returns format/I/O errors for malformed files.
pub fn read_signature(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(crate::SIGNATURE_LEN + 64);
    std::io::Read::by_ref(&mut file)
        .take((crate::SIGNATURE_LEN + 128) as u64)
        .read_to_end(&mut bytes)?;
    decode_signature(&bytes)
}

/// Sign the contents of `input` and write a detached signature to `output`.
///
/// # Errors
/// Propagates signing and I/O errors.
pub fn sign_file(input: &Path, output: &Path, secret: &[u8], overwrite: bool) -> Result<()> {
    let message = std::fs::read(input)?;
    let signature = crate::sign(secret, &message)?;
    write_signature(output, &signature, overwrite)
}

/// Verify a detached signature over the contents of `message_path`.
///
/// # Errors
/// Returns [`Error::AuthenticationFailed`] for an invalid signature.
pub fn verify_file(message_path: &Path, signature_path: &Path, public: &[u8]) -> Result<()> {
    let message = std::fs::read(message_path)?;
    let signature = read_signature(signature_path)?;
    crate::verify(public, &message, &signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_container_roundtrip() {
        let keys = crate::keygen();
        let signature = crate::sign(&keys.secret, b"message").expect("sign");
        let encoded = encode(&signature).expect("encode");
        assert_eq!(decode_signature(&encoded).expect("decode"), signature);
    }

    #[test]
    fn rejects_tamper() {
        let keys = crate::keygen();
        let signature = crate::sign(&keys.secret, b"message").expect("sign");
        let mut encoded = encode(&signature).expect("encode");
        encoded[12] ^= 0xff;
        assert!(decode_signature(&encoded).is_err());
    }

    #[test]
    fn file_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let message = dir.path().join("msg.bin");
        let signature = dir.path().join("msg.sig");
        std::fs::write(&message, b"signed contents").expect("write");
        let keys = crate::keygen();
        sign_file(&message, &signature, &keys.secret, false).expect("sign file");
        verify_file(&message, &signature, &keys.public).expect("verify file");
        assert!(sign_file(&message, &signature, &keys.secret, false).is_err());
    }
}
