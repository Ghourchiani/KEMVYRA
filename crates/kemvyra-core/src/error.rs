//! Error types shared by all KEMVYRA crates.
//!
//! Errors are intentionally coarse at the public boundary: callers get a
//! category and a human-readable detail. Cryptographic failures never include
//! secret material in their messages.

use thiserror::Error;

/// Result alias used throughout KEMVYRA.
pub type Result<T> = core::result::Result<T, Error>;

/// All errors that can be produced by KEMVYRA libraries.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// A key was malformed, had the wrong length, or failed validation.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// A ciphertext or signature encoding was malformed.
    #[error("invalid ciphertext: {0}")]
    InvalidCiphertext(String),

    /// An AEAD tag failed to verify, or a password was wrong.
    #[error("authentication failed")]
    AuthenticationFailed,

    /// A file/blob did not match the expected versioned format.
    #[error("invalid format: {0}")]
    InvalidFormat(String),

    /// The format version is not supported by this build.
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u8),

    /// The algorithm or suite identifier is not supported.
    #[error("unsupported algorithm or suite: {0}")]
    UnsupportedAlgorithm(u16),

    /// A lower-level cryptographic operation failed.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    /// A password-based key derivation or wrapping operation failed.
    #[error("key protection failed")]
    KeyProtection,

    /// Serialization or encoding failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// An I/O operation failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// The destination already exists and overwrite was not requested.
    #[error("refusing to overwrite existing file: {0}")]
    AlreadyExists(String),

    /// An internal invariant was violated. This is a bug, not caller error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl Error {
    /// Return a short, stable machine-readable code for this error.
    ///
    /// These codes are part of the FFI contract (see `docs/FFI-API.md`) and
    /// must not change without a major version bump.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidKey(_) => "invalid_key",
            Self::InvalidCiphertext(_) => "invalid_ciphertext",
            Self::AuthenticationFailed => "authentication_failed",
            Self::InvalidFormat(_) => "invalid_format",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::UnsupportedAlgorithm(_) => "unsupported_algorithm",
            Self::Crypto(_) => "crypto",
            Self::KeyProtection => "key_protection",
            Self::Serialization(_) => "serialization",
            Self::Io(_) => "io",
            Self::AlreadyExists(_) => "already_exists",
            Self::Internal(_) => "internal",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_distinct() {
        let cases: [(Error, &str); 12] = [
            (Error::InvalidKey("k".into()), "invalid_key"),
            (Error::InvalidCiphertext("c".into()), "invalid_ciphertext"),
            (Error::AuthenticationFailed, "authentication_failed"),
            (Error::InvalidFormat("f".into()), "invalid_format"),
            (Error::UnsupportedVersion(9), "unsupported_version"),
            (Error::UnsupportedAlgorithm(9), "unsupported_algorithm"),
            (Error::Crypto("x".into()), "crypto"),
            (Error::KeyProtection, "key_protection"),
            (Error::Serialization("s".into()), "serialization"),
            (
                Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "n")),
                "io",
            ),
            (Error::AlreadyExists("p".into()), "already_exists"),
            (Error::Internal("i".into()), "internal"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (error, expected) in cases {
            assert_eq!(error.code(), expected);
            assert!(seen.insert(expected), "duplicate code {expected}");
        }
    }

    #[test]
    fn messages_do_not_echo_secret_material() {
        // The variants that can carry detail never include key bytes by
        // construction; this pins the Display shape callers rely on.
        assert_eq!(
            Error::AuthenticationFailed.to_string(),
            "authentication failed"
        );
        assert_eq!(Error::KeyProtection.to_string(), "key protection failed");
        assert_eq!(
            Error::UnsupportedAlgorithm(2).to_string(),
            "unsupported algorithm or suite: 2"
        );
    }
}
