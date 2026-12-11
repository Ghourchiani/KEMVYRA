//! Hybrid X25519 + ML-KEM-768 envelope round trip.
//!
//! Run with:
//! ```text
//! cargo run -p kemvyra --example hybrid_roundtrip
//! ```

use kemvyra::core::{EnvelopeConfig, Mode};
use kemvyra::encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use kemvyra::kem::hybrid_keygen;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = hybrid_keygen();

    let recipient = RecipientPublic::hybrid(keys.kem_public.clone(), keys.x25519_public.clone())?;
    let message = b"hybrid-encapsulated secret payload";
    let (envelope, info) = encrypt_bytes(message, &recipient, EnvelopeConfig::default())?;
    println!(
        "envelope: {} bytes, mode={:?}, chunks={}",
        envelope.len(),
        info.mode,
        info.chunk_count
    );

    let identity = IdentitySecret::new(Mode::Hybrid, keys.kem_secret, keys.x25519_secret)?;
    let (plaintext, decoded) = decrypt_bytes(&envelope, &identity)?;
    assert_eq!(plaintext, message, "plaintext must round-trip");
    assert_eq!(info, decoded, "header metadata must match");

    println!("round trip ok: {}", String::from_utf8_lossy(&plaintext));
    Ok(())
}
