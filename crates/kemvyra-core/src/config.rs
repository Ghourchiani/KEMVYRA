//! Envelope and streaming configuration.

use crate::algorithms::sizes;

/// Configuration for envelope encryption and decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeConfig {
    /// Plaintext bytes per AEAD chunk. Must be within [`MIN_CHUNK_SIZE`] and [`MAX_CHUNK_SIZE`].
    pub chunk_size: usize,
}

/// Smallest permitted chunk size (4 KiB).
pub const MIN_CHUNK_SIZE: usize = 4096;
/// Largest permitted chunk size (16 MiB).
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
/// Default chunk size (1 MiB).
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

impl Default for EnvelopeConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }
}

impl EnvelopeConfig {
    /// Create a configuration with validation.
    ///
    /// # Errors
    /// Returns [`crate::Error::InvalidFormat`] when `chunk_size` is out of range.
    pub fn new(chunk_size: usize) -> crate::Result<Self> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(crate::Error::InvalidFormat(format!(
                "chunk_size must be in {MIN_CHUNK_SIZE}..={MAX_CHUNK_SIZE}, got {chunk_size}"
            )));
        }
        Ok(Self { chunk_size })
    }
}

/// Maximum size accepted for a wrapped FEK (32-byte key + 16-byte tag).
pub const WRAPPED_FEK_LEN: usize = sizes::AEAD_KEY + sizes::AEAD_TAG;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_bounds_and_default() {
        assert!(EnvelopeConfig::new(MIN_CHUNK_SIZE).is_ok());
        assert!(EnvelopeConfig::new(MAX_CHUNK_SIZE).is_ok());
        assert_eq!(
            EnvelopeConfig::new(DEFAULT_CHUNK_SIZE)
                .expect("default is valid")
                .chunk_size,
            DEFAULT_CHUNK_SIZE
        );
    }

    #[test]
    fn rejects_out_of_range() {
        assert!(EnvelopeConfig::new(0).is_err());
        assert!(EnvelopeConfig::new(MIN_CHUNK_SIZE - 1).is_err());
        assert!(EnvelopeConfig::new(MAX_CHUNK_SIZE + 1).is_err());
    }

    #[test]
    fn default_is_in_range() {
        let config = EnvelopeConfig::default();
        assert_eq!(config.chunk_size, DEFAULT_CHUNK_SIZE);
        assert!((MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&config.chunk_size));
    }

    #[test]
    fn wrapped_fek_is_key_plus_tag() {
        assert_eq!(WRAPPED_FEK_LEN, sizes::AEAD_KEY + sizes::AEAD_TAG);
        assert_eq!(WRAPPED_FEK_LEN, 48);
    }
}
