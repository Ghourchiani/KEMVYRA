//! Streaming `.kvy` encryption and decryption with per-chunk authentication.
//!
//! Memory use is bounded by roughly two chunks plus one ciphertext. Every chunk
//! record carries its index, plaintext length and nonce; the final record binds
//! the chunk count and the header digest, so truncation, reordering and
//! header substitution all fail authentication.

use std::io::{Read, Write};

use kemvyra_core::algorithms::sizes;
use kemvyra_core::{EnvelopeConfig, Error, Mode, Result};
use kemvyra_kem::{hybrid, ml_kem};
use zeroize::Zeroizing;

use crate::aead;
use crate::envelope::{
    validate_config, EnvelopeInfo, Header, IdentitySecret, RecipientPublic, FINAL_MAGIC,
    FORMAT_VERSION, MAGIC, WRAPPED_FEK_LEN,
};
use crate::kdf;

fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    aead::random_bytes(&mut v)?;
    Ok(v)
}

/// `(kem_ciphertext, ephemeral_public, shared_secret)`.
type Encapsulation = (Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>);

fn encapsulate(mode: Mode, recipient: &RecipientPublic) -> Result<Encapsulation> {
    match mode {
        Mode::Pqc => {
            let (ct, ss) = ml_kem::encapsulate(&recipient.kem_public)?;
            Ok((ct, Vec::new(), ss))
        }
        Mode::Hybrid => {
            let e = hybrid::encapsulate(&recipient.kem_public, &recipient.x25519_public)?;
            Ok((e.kem_ciphertext, e.ephemeral_public, e.shared_secret))
        }
    }
}

fn decapsulate(header: &Header, identity: &IdentitySecret) -> Result<Zeroizing<Vec<u8>>> {
    match header.mode {
        Mode::Pqc => ml_kem::decapsulate(&identity.kem_secret, &header.kem_ciphertext),
        Mode::Hybrid => hybrid::decapsulate(
            &identity.kem_secret,
            &identity.x25519_secret,
            &header.kem_ciphertext,
            &header.ephemeral_public,
        ),
    }
}

/// Associated data for one chunk. Binds the whole header digest, so any header
/// change (mode, salt, KEM material, chunking) invalidates every chunk.
fn chunk_aad(
    mode: Mode,
    chunk_index: u64,
    chunk_count: u64,
    plaintext_len: u32,
    digest: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 1 + 1 + 8 + 8 + 4 + 32);
    aad.extend_from_slice(MAGIC);
    aad.push(FORMAT_VERSION);
    aad.push(mode.suite_id());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.extend_from_slice(&chunk_count.to_be_bytes());
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    aad.extend_from_slice(digest);
    aad
}

fn final_aad(chunk_count: u64, digest: &[u8; 32], mode: Mode) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 8 + 32 + 1);
    aad.extend_from_slice(FINAL_MAGIC);
    aad.extend_from_slice(&chunk_count.to_be_bytes());
    aad.extend_from_slice(digest);
    aad.push(mode.suite_id());
    aad
}

fn read_exact_vec<R: Read>(reader: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    reader
        .read_exact(&mut v)
        .map_err(|_| Error::InvalidFormat("truncated envelope".into()))?;
    Ok(v)
}

fn read_u32<R: Read>(reader: &mut R) -> Result<u32> {
    Ok(u32::from_be_bytes(
        read_exact_vec(reader, 4)?.try_into().expect("4 bytes"),
    ))
}

fn read_u64<R: Read>(reader: &mut R) -> Result<u64> {
    Ok(u64::from_be_bytes(
        read_exact_vec(reader, 8)?.try_into().expect("8 bytes"),
    ))
}

/// Encrypt a stream of exactly `plaintext_len` bytes into `.kvy`.
///
/// # Errors
/// Returns format, RNG, key or I/O errors. On I/O failure the writer may hold
/// partial output; file-level helpers write to a temporary file and rename.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    recipient: &RecipientPublic,
    config: EnvelopeConfig,
    plaintext_len: u64,
) -> Result<EnvelopeInfo> {
    validate_config(config)?;
    let chunk_size = u64::try_from(config.chunk_size)
        .map_err(|_| Error::InvalidFormat("chunk too big".into()))?;
    let chunk_count = if plaintext_len == 0 {
        0
    } else {
        plaintext_len
            .checked_add(chunk_size - 1)
            .ok_or_else(|| Error::InvalidFormat("plaintext too large".into()))?
            / chunk_size
    };

    let (kem_ciphertext, ephemeral_public, shared_secret) = encapsulate(recipient.mode, recipient)?;
    let salt = random_bytes(sizes::SALT)?;
    let wrap_nonce = aead::random_nonce()?;
    let fek = Zeroizing::new(aead::random_key()?);

    // Two-pass header construction: digest depends only on the prefix, and the
    // FEK wrap AAD covers the digest plus the wrapped length.
    let mut header = Header::build(
        recipient.mode,
        kem_ciphertext,
        ephemeral_public,
        salt,
        wrap_nonce,
        chunk_count,
        u32::try_from(config.chunk_size)
            .map_err(|_| Error::InvalidFormat("chunk size too large".into()))?,
        vec![0u8; WRAPPED_FEK_LEN],
    );
    let wrap_key = kdf::derive_wrap_key(shared_secret.as_slice(), &header.salt, &header.digest)?;
    let wrapped = aead::seal(
        &wrap_key,
        &header.wrap_nonce,
        &header.wrap_aad,
        fek.as_slice(),
    )?;
    if wrapped.len() != WRAPPED_FEK_LEN {
        return Err(Error::Crypto("unexpected wrapped FEK length".into()));
    }
    header.wrapped_fek = wrapped;

    writer.write_all(&header.to_bytes())?;

    let mut buffer = vec![0u8; config.chunk_size];
    for index in 0..chunk_count {
        let want = if index + 1 == chunk_count {
            plaintext_len
                .checked_sub(
                    index
                        .checked_mul(chunk_size)
                        .ok_or_else(|| Error::InvalidFormat("chunk index overflow".into()))?,
                )
                .ok_or_else(|| Error::InvalidFormat("chunking underflow".into()))?
        } else {
            chunk_size
        };
        let want_usize = usize::try_from(want)
            .map_err(|_| Error::InvalidFormat("chunk too large for this platform".into()))?;
        reader
            .read_exact(&mut buffer[..want_usize])
            .map_err(|_| Error::InvalidFormat("plaintext shorter than declared length".into()))?;

        let nonce = aead::random_nonce()?;
        let chunk_key = kdf::derive_chunk_key(fek.as_slice(), header.mode.suite_id(), index)?;
        let pt_len = u32::try_from(want_usize)
            .map_err(|_| Error::InvalidFormat("chunk too large".into()))?;
        let aad = chunk_aad(header.mode, index, chunk_count, pt_len, &header.digest);
        let ciphertext = aead::seal(&chunk_key, &nonce, &aad, &buffer[..want_usize])?;

        writer.write_all(&index.to_be_bytes())?;
        writer.write_all(&pt_len.to_be_bytes())?;
        writer.write_all(&nonce)?;
        writer.write_all(
            &u32::try_from(ciphertext.len())
                .map_err(|_| Error::Crypto("ciphertext too large".into()))?
                .to_be_bytes(),
        )?;
        writer.write_all(&ciphertext)?;
    }

    let final_key = kdf::derive_final_key(fek.as_slice(), header.mode.suite_id())?;
    let final_nonce = aead::random_nonce()?;
    let aad = final_aad(chunk_count, &header.digest, header.mode);
    let tag = aead::seal(&final_key, &final_nonce, &aad, &[])?;
    if tag.len() != sizes::AEAD_TAG {
        return Err(Error::Crypto("unexpected final tag length".into()));
    }
    writer.write_all(FINAL_MAGIC)?;
    writer.write_all(&chunk_count.to_be_bytes())?;
    writer.write_all(&header.digest)?;
    writer.write_all(&final_nonce)?;
    writer.write_all(
        &u32::try_from(tag.len())
            .map_err(|_| Error::Crypto("final tag too large".into()))?
            .to_be_bytes(),
    )?;
    writer.write_all(&tag)?;
    writer.flush()?;

    Ok(header.info())
}

/// Decrypt a `.kvy` stream, verifying every chunk and the final record.
///
/// Plaintext is written only for chunks that authenticated. If the final record
/// or a later chunk fails, callers must discard the output; the file helper
/// writes to a temporary file and only renames on success.
///
/// # Errors
/// Returns format/authentication errors for tampered, truncated or reordered
/// input.
pub fn decrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    identity: &IdentitySecret,
) -> Result<EnvelopeInfo> {
    let header = Header::read_from(&mut reader)?;
    if header.mode != identity.mode {
        return Err(Error::UnsupportedAlgorithm(u16::from(
            header.mode.suite_id(),
        )));
    }
    let shared_secret = decapsulate(&header, identity)?;
    let wrap_key = kdf::derive_wrap_key(shared_secret.as_slice(), &header.salt, &header.digest)?;
    let fek = Zeroizing::new(aead::open(
        &wrap_key,
        &header.wrap_nonce,
        &header.wrap_aad,
        &header.wrapped_fek,
    )?);
    if fek.len() != sizes::AEAD_KEY {
        return Err(Error::InvalidFormat("invalid FEK length".into()));
    }

    let mut buffer = Vec::new();
    for index in 0..header.chunk_count {
        let stored_index = read_u64(&mut reader)?;
        if stored_index != index {
            return Err(Error::InvalidFormat(format!(
                "chunk index mismatch: expected {index}, got {stored_index}"
            )));
        }
        let plaintext_len = read_u32(&mut reader)?;
        if index + 1 == header.chunk_count {
            if plaintext_len == 0 || plaintext_len > header.chunk_size {
                return Err(Error::InvalidFormat("invalid final chunk length".into()));
            }
        } else if plaintext_len != header.chunk_size {
            return Err(Error::InvalidFormat("invalid chunk length".into()));
        }
        let nonce: [u8; 12] = read_exact_vec(&mut reader, 12)?
            .try_into()
            .map_err(|_| Error::InvalidFormat("nonce length".into()))?;
        let ciphertext_len = read_u32(&mut reader)?;
        let expected = u64::from(plaintext_len)
            + u64::try_from(sizes::AEAD_TAG)
                .map_err(|_| Error::InvalidFormat("tag length overflow".into()))?;
        if u64::from(ciphertext_len) != expected {
            return Err(Error::InvalidFormat("invalid ciphertext length".into()));
        }
        let ciphertext = read_exact_vec(&mut reader, ciphertext_len as usize)?;
        let chunk_key = kdf::derive_chunk_key(fek.as_slice(), header.mode.suite_id(), index)?;
        let aad = chunk_aad(
            header.mode,
            index,
            header.chunk_count,
            plaintext_len,
            &header.digest,
        );
        buffer.clear();
        buffer.extend_from_slice(&aead::open(&chunk_key, &nonce, &aad, &ciphertext)?);
        if buffer.len() != plaintext_len as usize {
            return Err(Error::InvalidFormat("chunk length mismatch".into()));
        }
        writer.write_all(&buffer)?;
    }

    if read_exact_vec(&mut reader, 4)? != FINAL_MAGIC {
        return Err(Error::InvalidFormat("missing final record".into()));
    }
    if read_u64(&mut reader)? != header.chunk_count {
        return Err(Error::InvalidFormat("final chunk count mismatch".into()));
    }
    let digest: [u8; 32] = read_exact_vec(&mut reader, 32)?
        .try_into()
        .map_err(|_| Error::InvalidFormat("final digest length".into()))?;
    if digest != header.digest {
        return Err(Error::InvalidFormat("final header digest mismatch".into()));
    }
    let nonce: [u8; 12] = read_exact_vec(&mut reader, 12)?
        .try_into()
        .map_err(|_| Error::InvalidFormat("final nonce length".into()))?;
    let tag_len = read_u32(&mut reader)?;
    if tag_len as usize != sizes::AEAD_TAG {
        return Err(Error::InvalidFormat("invalid final tag length".into()));
    }
    let tag = read_exact_vec(&mut reader, tag_len as usize)?;
    let final_key = kdf::derive_final_key(fek.as_slice(), header.mode.suite_id())?;
    let aad = final_aad(header.chunk_count, &header.digest, header.mode);
    let trailing = aead::open(&final_key, &nonce, &aad, &tag)?;
    if !trailing.is_empty() {
        return Err(Error::InvalidFormat(
            "non-empty final record payload".into(),
        ));
    }

    let mut extra = [0u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(Error::InvalidFormat(
            "trailing bytes after final record".into(),
        ));
    }

    Ok(header.info())
}
