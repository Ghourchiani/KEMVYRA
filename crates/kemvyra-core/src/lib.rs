//! Core types, errors, algorithm identifiers and configuration for KEMVYRA.
//!
//! This crate has no cryptographic implementation. It defines the vocabulary
//! shared by `kemvyra-kem`, `kemvyra-signatures`, `kemvyra-encryption`,
//! `kemvyra-keystore`, `kemvyra-ffi` and `kemvyra-cli`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Algorithm and suite identifiers.
pub mod algorithms;
/// Envelope and streaming configuration.
pub mod config;
/// Shared error types.
pub mod error;
/// Version information.
pub mod version;

pub use algorithms::{sizes, KemAlgorithm, KeyKind, Mode, SignatureAlgorithm};
pub use config::{EnvelopeConfig, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
pub use error::{Error, Result};
pub use version::{product_version, version_string, FORMAT_VERSION, VERSION};
