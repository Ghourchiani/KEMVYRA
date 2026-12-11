//! Versioned `.kvy` envelope: header construction and parsing.
//!
//! Binary layout is specified in `docs/ENVELOPE-FORMAT.md`. This module is the
//! single source of truth for the on-disk header. Chunked AEAD work lives in
//! [`crate::streaming`].
//!
//! Header layout (all integers big-endian):
//!
//! ```text
//! magic        [4]  "KVY1"
//! version      u8   1
//! suite        u8   1 = pqc (ML-KEM-768), 2 = hybrid (X25519 + ML-KEM-768)
//! flags        u8   0
//! reserved     u8   0
//! kem_ct_len   u32
//! kem_ct       [kem_ct_len]
//! eph_len      u32
//! eph          [eph_len]       (0 for pqc, 32 for hybrid)
//! salt_len     u32
//! salt         [salt_len]
//! wrap_nonce   [12]
//! chunk_count  u64
//! chunk_size   u32
//! reserved2    u32  0
//! digest       [32] SHA-256 of every preceding header byte
//! wrapped_len  u32
//! wrapped_fek  [wrapped_len]  (AES-256-GCM of the 32-byte FEK)
//! ```

use std::io::Read;

use kemvyra_core::algorithms::sizes;
use kemvyra_core::{EnvelopeConfig, Error, Mode, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Envelope magic bytes.
pub const MAGIC: &[u8; 4] = b"KVY1";
/// Final-record magic bytes.
pub const FINAL_MAGIC: &[u8; 4] = b"KVYF";
/// Envelope format version implemented by this crate.
pub const FORMAT_VERSION: u8 = 1;

const MAX_KEM_CT: usize = 4096;
const MAX_EPH: usize = 32;
const MIN_SALT: usize = 16;
const MAX_SALT: usize = 64;
/// A wrapped FEK is exactly 32 bytes of key plus a 16-byte GCM tag.
pub const WRAPPED_FEK_LEN: usize = sizes::AEAD_KEY + sizes::AEAD_TAG;
const MAX_CHUNK_COUNT: u64 = 1 << 40;

/// Recipient public material needed to encrypt.
#[derive(Debug, Clone)]
pub struct RecipientPublic {
    /// Envelope suite / mode.
    pub mode: Mode,
    /// ML-KEM-768 encapsulation key.
    pub kem_public: Vec<u8>,
    /// X25519 public key (must be empty for `pqc`, 32 bytes for `hybrid`).
    pub x25519_public: Vec<u8>,
}

impl RecipientPublic {
    /// Validate and construct recipient material for the selected mode.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for wrong lengths or mismatched mode.
    pub fn new(mode: Mode, kem_public: Vec<u8>, x25519_public: Vec<u8>) -> Result<Self> {
        if kem_public.len() != sizes::ML_KEM_768_EK {
            return Err(Error::InvalidKey(format!(
                "ML-KEM-768 public key must be {} bytes, got {}",
                sizes::ML_KEM_768_EK,
                kem_public.len()
            )));
        }
        match mode {
            Mode::Pqc => {
                if !x25519_public.is_empty() {
                    return Err(Error::InvalidKey(
                        "pqc mode does not use an X25519 public key".into(),
                    ));
                }
            }
            Mode::Hybrid => {
                if x25519_public.len() != sizes::X25519_PUBLIC {
                    return Err(Error::InvalidKey(format!(
                        "X25519 public key must be {} bytes, got {}",
                        sizes::X25519_PUBLIC,
                        x25519_public.len()
                    )));
                }
            }
        }
        Ok(Self {
            mode,
            kem_public,
            x25519_public,
        })
    }

    /// Construct an ML-KEM-only recipient.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] when the key length is wrong.
    pub fn pqc(kem_public: Vec<u8>) -> Result<Self> {
        Self::new(Mode::Pqc, kem_public, Vec::new())
    }

    /// Construct a hybrid recipient.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] when either key length is wrong.
    pub fn hybrid(kem_public: Vec<u8>, x25519_public: Vec<u8>) -> Result<Self> {
        Self::new(Mode::Hybrid, kem_public, x25519_public)
    }
}

/// Identity private material needed to decrypt.
#[derive(Debug)]
pub struct IdentitySecret {
    /// Envelope suite / mode.
    pub mode: Mode,
    /// ML-KEM-768 decapsulation key seed.
    pub kem_secret: Zeroizing<Vec<u8>>,
    /// X25519 secret key (must be empty for `pqc`, 32 bytes for `hybrid`).
    pub x25519_secret: Zeroizing<Vec<u8>>,
}

impl IdentitySecret {
    /// Validate and construct identity material for the selected mode.
    ///
    /// # Errors
    /// Returns [`Error::InvalidKey`] for wrong lengths or mismatched mode.
    pub fn new(
        mode: Mode,
        kem_secret: Zeroizing<Vec<u8>>,
        x25519_secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        if kem_secret.len() != sizes::ML_KEM_768_DK {
            return Err(Error::InvalidKey(format!(
                "ML-KEM-768 secret key seed must be {} bytes, got {}",
                sizes::ML_KEM_768_DK,
                kem_secret.len()
            )));
        }
        match mode {
            Mode::Pqc => {
                if !x25519_secret.is_empty() {
                    return Err(Error::InvalidKey(
                        "pqc mode does not use an X25519 secret key".into(),
                    ));
                }
            }
            Mode::Hybrid => {
                if x25519_secret.len() != sizes::X25519_SECRET {
                    return Err(Error::InvalidKey(format!(
                        "X25519 secret key must be {} bytes, got {}",
                        sizes::X25519_SECRET,
                        x25519_secret.len()
                    )));
                }
            }
        }
        Ok(Self {
            mode,
            kem_secret,
            x25519_secret,
        })
    }
}

/// Public metadata extracted from an envelope header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeInfo {
    /// Format version.
    pub version: u8,
    /// Envelope mode/suite.
    pub mode: Mode,
    /// Number of plaintext chunks.
    pub chunk_count: u64,
    /// Plaintext bytes per chunk (except possibly the last).
    pub chunk_size: u32,
    /// ML-KEM ciphertext length.
    pub kem_ciphertext_len: usize,
    /// X25519 ephemeral public key length (0 in pqc mode).
    pub ephemeral_public_len: usize,
    /// Salt length.
    pub salt_len: usize,
    /// Wrapped FEK length.
    pub wrapped_fek_len: usize,
    /// Total serialized header length.
    pub header_len: usize,
}

/// Parsed envelope header, including the exact bytes covered by the digest.
#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) mode: Mode,
    pub(crate) kem_ciphertext: Vec<u8>,
    pub(crate) ephemeral_public: Vec<u8>,
    pub(crate) salt: Vec<u8>,
    pub(crate) wrap_nonce: [u8; 12],
    pub(crate) digest: [u8; 32],
    pub(crate) wrapped_fek: Vec<u8>,
    pub(crate) chunk_count: u64,
    pub(crate) chunk_size: u32,
    /// Bytes before the digest field.
    pub(crate) prefix: Vec<u8>,
    /// AEAD associated data for the wrapped FEK.
    pub(crate) wrap_aad: Vec<u8>,
    /// Total serialized header length.
    pub(crate) total_len: usize,
}

impl Header {
    pub(crate) fn info(&self) -> EnvelopeInfo {
        EnvelopeInfo {
            version: FORMAT_VERSION,
            mode: self.mode,
            chunk_count: self.chunk_count,
            chunk_size: self.chunk_size,
            kem_ciphertext_len: self.kem_ciphertext.len(),
            ephemeral_public_len: self.ephemeral_public.len(),
            salt_len: self.salt.len(),
            wrapped_fek_len: self.wrapped_fek.len(),
            header_len: self.total_len,
        }
    }

    /// Build a header from validated components. Computes the digest and the
    /// wrap AAD. `wrapped_fek` must already be sealed with that AAD.
    pub(crate) fn build(
        mode: Mode,
        kem_ciphertext: Vec<u8>,
        ephemeral_public: Vec<u8>,
        salt: Vec<u8>,
        wrap_nonce: [u8; 12],
        chunk_count: u64,
        chunk_size: u32,
        wrapped_fek: Vec<u8>,
    ) -> Self {
        let mut prefix =
            Vec::with_capacity(16 + kem_ciphertext.len() + ephemeral_public.len() + salt.len());
        prefix.extend_from_slice(MAGIC);
        prefix.push(FORMAT_VERSION);
        prefix.push(mode.suite_id());
        prefix.push(0); // flags
        prefix.push(0); // reserved
        push_lp(&mut prefix, &kem_ciphertext);
        push_lp(&mut prefix, &ephemeral_public);
        push_lp(&mut prefix, &salt);
        prefix.extend_from_slice(&wrap_nonce);
        prefix.extend_from_slice(&chunk_count.to_be_bytes());
        prefix.extend_from_slice(&chunk_size.to_be_bytes());
        prefix.extend_from_slice(&0u32.to_be_bytes()); // reserved2

        let digest: [u8; 32] = Sha256::digest(&prefix).into();
        let mut wrap_aad = prefix.clone();
        wrap_aad.extend_from_slice(&digest);
        wrap_aad.extend_from_slice(&u32::try_from(wrapped_fek.len()).unwrap_or(0).to_be_bytes());
        let total_len = prefix.len() + 32 + 4 + wrapped_fek.len();

        Self {
            mode,
            kem_ciphertext,
            ephemeral_public,
            salt,
            wrap_nonce,
            digest,
            wrapped_fek,
            chunk_count,
            chunk_size,
            prefix,
            wrap_aad,
            total_len,
        }
    }

    /// Serialize the complete header.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len);
        out.extend_from_slice(&self.prefix);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(
            &u32::try_from(self.wrapped_fek.len())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.wrapped_fek);
        out
    }

    /// Parse a header from a reader. Leaves the reader positioned at the first
    /// chunk record.
    pub(crate) fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        let mut prefix = Vec::with_capacity(2048);

        macro_rules! take {
            ($n:expr) => {{
                let mut v = vec![0u8; $n];
                reader
                    .read_exact(&mut v)
                    .map_err(|_| Error::InvalidFormat("truncated envelope header".into()))?;
                prefix.extend_from_slice(&v);
                v
            }};
        }

        if take!(4) != MAGIC {
            return Err(Error::InvalidFormat("bad envelope magic".into()));
        }
        let version = take!(1)[0];
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let suite = take!(1)[0];
        let mode =
            Mode::from_suite_id(suite).map_err(|id| Error::UnsupportedAlgorithm(u16::from(id)))?;
        if take!(1)[0] != 0 {
            return Err(Error::InvalidFormat("unsupported envelope flags".into()));
        }
        if take!(1)[0] != 0 {
            return Err(Error::InvalidFormat("reserved byte must be zero".into()));
        }

        let kem_ct_len = read_u32(&take!(4)) as usize;
        if kem_ct_len == 0 || kem_ct_len > MAX_KEM_CT {
            return Err(Error::InvalidFormat("invalid KEM ciphertext length".into()));
        }
        let kem_ciphertext = take!(kem_ct_len);

        let eph_len = read_u32(&take!(4)) as usize;
        if eph_len > MAX_EPH {
            return Err(Error::InvalidFormat("invalid ephemeral key length".into()));
        }
        let ephemeral_public = take!(eph_len);
        match mode {
            Mode::Pqc if eph_len != 0 => {
                return Err(Error::InvalidFormat(
                    "pqc envelope carries ephemeral key".into(),
                ))
            }
            Mode::Hybrid if eph_len != sizes::X25519_PUBLIC => {
                return Err(Error::InvalidFormat(
                    "hybrid envelope is missing the ephemeral key".into(),
                ))
            }
            _ => {}
        }

        let salt_len = read_u32(&take!(4)) as usize;
        if !(MIN_SALT..=MAX_SALT).contains(&salt_len) {
            return Err(Error::InvalidFormat("invalid salt length".into()));
        }
        let salt = take!(salt_len);

        let wrap_nonce: [u8; 12] = take!(12).try_into().expect("12 bytes");
        let chunk_count = u64::from_be_bytes(take!(8).try_into().expect("8 bytes"));
        if chunk_count > MAX_CHUNK_COUNT {
            return Err(Error::InvalidFormat("chunk count out of range".into()));
        }
        let chunk_size = read_u32(&take!(4));
        if !(kemvyra_core::MIN_CHUNK_SIZE..=kemvyra_core::MAX_CHUNK_SIZE)
            .contains(&(chunk_size as usize))
        {
            return Err(Error::InvalidFormat("invalid chunk size".into()));
        }
        if take!(4) != [0u8; 4] {
            return Err(Error::InvalidFormat("reserved2 must be zero".into()));
        }

        let stored_digest: [u8; 32] = take!(32).try_into().expect("32 bytes");
        let computed: [u8; 32] = Sha256::digest(&prefix[..prefix.len() - 32]).into();
        if computed != stored_digest {
            return Err(Error::InvalidFormat("header digest mismatch".into()));
        }

        let wrapped_len_u32 = read_u32(&take!(4));
        let wrapped_len = wrapped_len_u32 as usize;
        if wrapped_len != WRAPPED_FEK_LEN {
            return Err(Error::InvalidFormat("invalid wrapped FEK length".into()));
        }
        let wrapped_fek = take!(wrapped_len);

        let mut wrap_aad = prefix[..prefix.len() - 4 - wrapped_len].to_vec();
        wrap_aad.extend_from_slice(&wrapped_len_u32.to_be_bytes());
        let total_len = prefix.len();

        Ok(Self {
            mode,
            kem_ciphertext,
            ephemeral_public,
            salt,
            wrap_nonce,
            digest: stored_digest,
            wrapped_fek,
            chunk_count,
            chunk_size,
            prefix: prefix[..prefix.len() - 4 - wrapped_len].to_vec(),
            wrap_aad,
            total_len,
        })
    }
}

fn push_lp(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&u32::try_from(field.len()).unwrap_or(0).to_be_bytes());
    buf.extend_from_slice(field);
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("4 bytes"))
}

/// Inspect an envelope header without decrypting.
///
/// # Errors
/// Returns format/version/algorithm errors for malformed input.
pub fn inspect_bytes(envelope: &[u8]) -> Result<EnvelopeInfo> {
    let mut cursor = std::io::Cursor::new(envelope);
    let header = Header::read_from(&mut cursor)?;
    Ok(header.info())
}

/// Validate the config used by callers that constructed it manually.
pub(crate) fn validate_config(config: EnvelopeConfig) -> Result<()> {
    if !(kemvyra_core::MIN_CHUNK_SIZE..=kemvyra_core::MAX_CHUNK_SIZE).contains(&config.chunk_size) {
        return Err(Error::InvalidFormat("chunk_size out of range".into()));
    }
    Ok(())
}

/// Encrypt an in-memory plaintext into a complete `.kvy` envelope.
///
/// # Errors
/// Propagates key validation, RNG and AEAD errors.
pub fn encrypt_bytes(
    plaintext: &[u8],
    recipient: &RecipientPublic,
    config: EnvelopeConfig,
) -> Result<(Vec<u8>, EnvelopeInfo)> {
    let mut out = Vec::with_capacity(plaintext.len() + 4096);
    let info = crate::streaming::encrypt_stream(
        std::io::Cursor::new(plaintext),
        &mut out,
        recipient,
        config,
        plaintext.len() as u64,
    )?;
    Ok((out, info))
}

/// Decrypt a complete `.kvy` envelope held in memory.
///
/// # Errors
/// Propagates format, authentication and key errors.
pub fn decrypt_bytes(
    envelope: &[u8],
    identity: &IdentitySecret,
) -> Result<(Vec<u8>, EnvelopeInfo)> {
    let mut out = Vec::new();
    let info =
        crate::streaming::decrypt_stream(std::io::Cursor::new(envelope), &mut out, identity)?;
    Ok((out, info))
}
