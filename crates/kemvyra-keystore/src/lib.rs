//! Versioned key files with optional password protection for KEMVYRA.
//!
//! Key files are a small, fully specified binary format (see
//! `docs/KEYSTORE-FORMAT.md`). Secret keys can be sealed with Argon2id
//! (RFC 9106) and AES-256-GCM (SP 800-38D); public keys are stored with a
//! SHA-256 corruption check only.
//!
//! # Example
//!
//! ```
//! use kemvyra_core::KeyKind;
//! use kemvyra_keystore::{read_secret, write_secret};
//!
//! let dir = tempfile::tempdir().expect("tempdir");
//! let path = dir.path().join("kem.key");
//! let secret = vec![7u8; 64];
//! write_secret(&path, KeyKind::KemDecapsulation, &secret, Some("correct horse")).expect("write");
//! let (kind, loaded) = read_secret(&path, Some("correct horse")).expect("read");
//! assert_eq!(kind, KeyKind::KemDecapsulation);
//! assert_eq!(loaded.as_slice(), secret.as_slice());
//! ```
//!
//! On Unix, key files are created with mode `0600`. Windows ACLs are not
//! modified; see `docs/SECURITY-LIMITATIONS.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use kemvyra_core::{Error, KeyKind, Result};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

/// Key-file magic.
pub const MAGIC: &[u8; 4] = b"KKEY";
/// Key-file format version.
pub const VERSION: u8 = 1;
/// Salt length used by Argon2id.
pub const SALT_LEN: usize = 16;
/// Nonce length used by AES-256-GCM.
pub const NONCE_LEN: usize = 12;
/// SHA-256 digest length.
pub const DIGEST_LEN: usize = 32;
/// Largest accepted key payload (all supported keys are far smaller).
pub const MAX_PAYLOAD: usize = 4096;
/// Largest accepted key file.
pub const MAX_FILE: usize = 64 * 1024;

/// Argon2id cost parameters recorded in the file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Iteration count.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for Argon2Params {
    /// OWASP-recommended minimum for Argon2id (19 MiB, 2 iterations, 1 lane).
    fn default() -> Self {
        Self {
            m_kib: 19_456,
            t: 2,
            p: 1,
        }
    }
}

impl Argon2Params {
    fn validate(self) -> Result<Self> {
        if !(8..=1_048_576).contains(&self.m_kib)
            || !(1..=64).contains(&self.t)
            || !(1..=16).contains(&self.p)
        {
            return Err(Error::KeyProtection);
        }
        Ok(self)
    }

    fn derive(self, password: &str, salt: &[u8]) -> Result<[u8; 32]> {
        let params =
            Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|_| Error::KeyProtection)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon
            .hash_password_into(password.as_bytes(), salt, &mut out)
            .map_err(|_| Error::KeyProtection)?;
        Ok(out)
    }
}

/// Protection applied to a key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// Raw key bytes with a SHA-256 corruption check.
    None,
    /// Argon2id-derived key wrapping with AES-256-GCM.
    Argon2id,
}

impl Protection {
    const fn id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Argon2id => 1,
        }
    }

    const fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::None),
            1 => Some(Self::Argon2id),
            _ => None,
        }
    }
}

/// Metadata returned by [`inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileInfo {
    /// What the payload contains.
    pub kind: KeyKind,
    /// How the payload is protected.
    pub protection: Protection,
    /// Argon2id parameters, present only for protected files.
    pub argon2: Option<Argon2Params>,
    /// Length of the stored payload in bytes.
    pub payload_len: usize,
}

fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| Error::Crypto(format!("OS RNG failure: {e}")))?;
    Ok(out)
}

fn seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto("invalid KEK length".into()))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("KEK wrap failed".into()))
}

fn open(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| Error::Crypto("invalid KEK length".into()))?;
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

#[cfg_attr(not(unix), allow(unused_variables))]
fn write_atomically(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if secret { 0o600 } else { 0o644 };
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    temp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

fn encode(
    kind: KeyKind,
    payload: &[u8],
    protection: Protection,
    argon2: Option<Argon2Params>,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(kind.id());
    header.push(protection.id());
    header.push(0); // reserved
    if let Some(params) = argon2 {
        header.extend_from_slice(salt);
        header.extend_from_slice(&params.m_kib.to_be_bytes());
        header.extend_from_slice(&params.t.to_be_bytes());
        header.extend_from_slice(&params.p.to_be_bytes());
        header.extend_from_slice(nonce);
    }
    header.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(0).to_be_bytes());

    let mut out = Vec::with_capacity(header.len() + payload.len() + DIGEST_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    let digest: [u8; DIGEST_LEN] = Sha256::digest(&out).into();
    out.extend_from_slice(&digest);
    out
}

/// Write a secret key file.
///
/// When `password` is `Some`, the payload is sealed with Argon2id + AES-256-GCM
/// using [`Argon2Params::default`]. When it is `None`, the key is stored raw and
/// the file mode (`0600` on Unix) is the only protection.
///
/// # Errors
/// Returns [`Error::InvalidKey`] for a public key kind, and key-protection/I/O
/// errors for failures.
pub fn write_secret(
    path: &Path,
    kind: KeyKind,
    secret: &[u8],
    password: Option<&str>,
) -> Result<()> {
    if !kind.is_secret() {
        return Err(Error::InvalidKey(format!(
            "{kind} is a public key kind; use write_public"
        )));
    }
    if secret.is_empty() || secret.len() > MAX_PAYLOAD {
        return Err(Error::InvalidKey("secret key length out of range".into()));
    }
    let params = Argon2Params::default();
    if let Some(password) = password {
        if password.is_empty() {
            return Err(Error::KeyProtection);
        }
        let salt = random_array::<SALT_LEN>()?;
        let nonce = random_array::<NONCE_LEN>()?;
        let kek = params.derive(password, &salt)?;
        // The AEAD AAD commits to the wrapped payload length, so it must be
        // computed from the key length before sealing: len(secret) + tag.
        let wrapped_len = secret
            .len()
            .checked_add(16)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::KeyProtection)?;
        let mut header_prefix = Vec::with_capacity(8 + SALT_LEN + 12 + NONCE_LEN + 4);
        header_prefix.extend_from_slice(MAGIC);
        header_prefix.push(VERSION);
        header_prefix.push(kind.id());
        header_prefix.push(Protection::Argon2id.id());
        header_prefix.push(0);
        header_prefix.extend_from_slice(&salt);
        header_prefix.extend_from_slice(&params.m_kib.to_be_bytes());
        header_prefix.extend_from_slice(&params.t.to_be_bytes());
        header_prefix.extend_from_slice(&params.p.to_be_bytes());
        header_prefix.extend_from_slice(&nonce);
        header_prefix.extend_from_slice(&wrapped_len.to_be_bytes());
        let ciphertext = seal(&kek, &nonce, &header_prefix, secret)?;
        if ciphertext.len() != wrapped_len as usize {
            return Err(Error::KeyProtection);
        }
        let bytes = encode(
            kind,
            &ciphertext,
            Protection::Argon2id,
            Some(params),
            &salt,
            &nonce,
        );
        let mut kek = kek;
        kek.zeroize();
        write_atomically(path, &bytes, true)
    } else {
        let salt = [0u8; SALT_LEN];
        let nonce = [0u8; NONCE_LEN];
        let bytes = encode(kind, secret, Protection::None, None, &salt, &nonce);
        write_atomically(path, &bytes, true)
    }
}

/// Write a public key file.
///
/// # Errors
/// Returns [`Error::InvalidKey`] for a secret key kind or a bad length.
pub fn write_public(path: &Path, kind: KeyKind, public: &[u8]) -> Result<()> {
    if kind.is_secret() {
        return Err(Error::InvalidKey(format!(
            "{kind} is a secret key kind; use write_secret"
        )));
    }
    if public.is_empty() || public.len() > MAX_PAYLOAD {
        return Err(Error::InvalidKey("public key length out of range".into()));
    }
    let salt = [0u8; SALT_LEN];
    let nonce = [0u8; NONCE_LEN];
    let bytes = encode(kind, public, Protection::None, None, &salt, &nonce);
    write_atomically(path, &bytes, false)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::with_capacity(1024);
    Read::by_ref(&mut file)
        .take((MAX_FILE + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE {
        return Err(Error::InvalidFormat("key file too large".into()));
    }
    if bytes.len() < MAGIC.len() + 8 + DIGEST_LEN {
        return Err(Error::InvalidFormat("key file too short".into()));
    }
    Ok(bytes)
}

struct Parsed {
    kind: KeyKind,
    protection: Protection,
    argon2: Option<Argon2Params>,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    payload: Vec<u8>,
    aad: Vec<u8>,
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Error::InvalidFormat("length overflow".into()))?;
        if end > self.bytes.len() {
            return Err(Error::InvalidFormat("truncated key file".into()));
        }
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }
}

fn parse(bytes: &[u8]) -> Result<Parsed> {
    let mut reader = SliceReader { bytes, pos: 0 };

    if reader.take(4)? != MAGIC {
        return Err(Error::InvalidFormat("bad key file magic".into()));
    }
    let version = reader.take(1)?[0];
    if version != VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let kind = KeyKind::from_id(reader.take(1)?[0])
        .map_err(|id| Error::InvalidFormat(format!("unknown key kind {id:#04x}")))?;
    let protection = Protection::from_id(reader.take(1)?[0])
        .ok_or_else(|| Error::InvalidFormat("unknown protection scheme".into()))?;
    if reader.take(1)?[0] != 0 {
        return Err(Error::InvalidFormat("reserved byte must be zero".into()));
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let mut argon2 = None;
    if protection == Protection::Argon2id {
        salt.copy_from_slice(reader.take(SALT_LEN)?);
        let m_kib = u32::from_be_bytes(reader.take(4)?.try_into().expect("4 bytes"));
        let t = u32::from_be_bytes(reader.take(4)?.try_into().expect("4 bytes"));
        let p = u32::from_be_bytes(reader.take(4)?.try_into().expect("4 bytes"));
        argon2 = Some(Argon2Params { m_kib, t, p }.validate()?);
        nonce.copy_from_slice(reader.take(NONCE_LEN)?);
    }
    let payload_len = u32::from_be_bytes(reader.take(4)?.try_into().expect("4 bytes")) as usize;
    if payload_len == 0 || payload_len > MAX_PAYLOAD {
        return Err(Error::InvalidFormat(
            "key payload length out of range".into(),
        ));
    }
    let aad = bytes[..reader.pos].to_vec();
    let payload = reader.take(payload_len)?.to_vec();
    if kind.is_secret() {
        // Secret payloads are either raw key bytes or a sealed blob whose length
        // is the key length plus the 16-byte AES-GCM tag.
        match protection {
            Protection::Argon2id => {
                if payload_len <= 16 || payload_len > MAX_PAYLOAD {
                    return Err(Error::InvalidFormat(
                        "sealed key payload length out of range".into(),
                    ));
                }
            }
            Protection::None => {
                if payload_len > 128 {
                    return Err(Error::InvalidFormat("implausible secret payload".into()));
                }
            }
        }
    } else if protection != Protection::None {
        return Err(Error::InvalidFormat(
            "public keys must not be encrypted".into(),
        ));
    }
    let digest = reader.take(DIGEST_LEN)?;
    let computed: [u8; DIGEST_LEN] = Sha256::digest(&bytes[..bytes.len() - DIGEST_LEN]).into();
    if computed != digest {
        return Err(Error::InvalidFormat("key file digest mismatch".into()));
    }
    if reader.pos != bytes.len() {
        return Err(Error::InvalidFormat("trailing bytes in key file".into()));
    }

    Ok(Parsed {
        kind,
        protection,
        argon2,
        salt,
        nonce,
        payload,
        aad,
    })
}

/// Read a secret key file.
///
/// # Errors
/// Returns [`Error::KeyProtection`] when a password is missing or wrong,
/// [`Error::AuthenticationFailed`] for a failed unwrap, and format/I/O errors
/// for malformed files.
pub fn read_secret(path: &Path, password: Option<&str>) -> Result<(KeyKind, Zeroizing<Vec<u8>>)> {
    let bytes = read_bytes(path)?;
    let parsed = parse(&bytes)?;
    if !parsed.kind.is_secret() {
        return Err(Error::InvalidKey(format!(
            "{} is a public key, not a secret key",
            parsed.kind
        )));
    }
    match parsed.protection {
        Protection::None => Ok((parsed.kind, Zeroizing::new(parsed.payload))),
        Protection::Argon2id => {
            let password = password.ok_or(Error::KeyProtection)?;
            let params = parsed.argon2.ok_or(Error::KeyProtection)?;
            let kek = params.derive(password, &parsed.salt)?;
            let plaintext =
                Zeroizing::new(open(&kek, &parsed.nonce, &parsed.aad, &parsed.payload)?);
            if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD {
                return Err(Error::InvalidFormat("invalid decrypted key length".into()));
            }
            Ok((parsed.kind, plaintext))
        }
    }
}

/// Read a public key file.
///
/// # Errors
/// Returns [`Error::InvalidKey`] when the file contains a secret key, and
/// format/I/O errors for malformed files.
pub fn read_public(path: &Path) -> Result<(KeyKind, Vec<u8>)> {
    let bytes = read_bytes(path)?;
    let parsed = parse(&bytes)?;
    if parsed.kind.is_secret() {
        return Err(Error::InvalidKey(format!(
            "{} is a secret key; refusing to load it as public",
            parsed.kind
        )));
    }
    Ok((parsed.kind, parsed.payload))
}

/// Inspect a key file without unlocking it.
///
/// # Errors
/// Returns format/I/O errors for malformed files.
pub fn inspect(path: &Path) -> Result<KeyFileInfo> {
    let bytes = read_bytes(path)?;
    let parsed = parse(&bytes)?;
    Ok(KeyFileInfo {
        kind: parsed.kind,
        protection: parsed.protection,
        argon2: parsed.argon2,
        payload_len: parsed.payload.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 64] = [0x42; 64];

    #[test]
    fn protected_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.key");
        write_secret(&path, KeyKind::KemDecapsulation, &KEY, Some("passphrase")).expect("write");
        let info = inspect(&path).expect("inspect");
        assert_eq!(info.protection, Protection::Argon2id);
        assert_eq!(info.kind, KeyKind::KemDecapsulation);
        let (kind, secret) = read_secret(&path, Some("passphrase")).expect("read");
        assert_eq!(kind, KeyKind::KemDecapsulation);
        assert_eq!(secret.as_slice(), KEY.as_slice());
    }

    #[test]
    fn wrong_password_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.key");
        write_secret(&path, KeyKind::KemDecapsulation, &KEY, Some("passphrase")).expect("write");
        assert!(matches!(
            read_secret(&path, Some("wrong")),
            Err(Error::AuthenticationFailed)
        ));
        assert!(read_secret(&path, None).is_err());
    }

    #[test]
    fn unprotected_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.key");
        write_secret(&path, KeyKind::KemDecapsulation, &KEY, None).expect("write");
        let (_, secret) = read_secret(&path, None).expect("read");
        assert_eq!(secret.as_slice(), KEY.as_slice());
    }

    #[test]
    fn public_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.pub");
        let public = vec![1u8; 1184];
        write_public(&path, KeyKind::KemEncapsulation, &public).expect("write");
        let (kind, loaded) = read_public(&path).expect("read");
        assert_eq!(kind, KeyKind::KemEncapsulation);
        assert_eq!(loaded, public);
        assert!(read_secret(&path, None).is_err());
    }

    #[test]
    fn rejects_tamper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.key");
        write_secret(&path, KeyKind::KemDecapsulation, &KEY, None).expect("write");
        let mut bytes = std::fs::read(&path).expect("read");
        let last = bytes.len() - DIGEST_LEN - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).expect("write");
        assert!(inspect(&path).is_err());
    }

    #[test]
    fn rejects_kind_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kem.key");
        assert!(write_secret(&path, KeyKind::KemEncapsulation, &KEY, None).is_err());
        assert!(write_public(&path, KeyKind::SigningSecret, &KEY).is_err());
    }
}
