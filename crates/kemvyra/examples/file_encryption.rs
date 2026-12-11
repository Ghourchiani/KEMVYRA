//! Encrypt a file to a `.kvy` envelope and decrypt it back.
//!
//! Run with:
//! ```text
//! cargo run -p kemvyra --example file_encryption
//! ```

use std::fs;

use kemvyra::core::{EnvelopeConfig, Mode};
use kemvyra::encryption::{
    decrypt_file, encrypt_file, inspect_file, IdentitySecret, RecipientPublic,
};
use kemvyra::kem::kem_keygen;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join("kemvyra-example-file-encryption");
    fs::create_dir_all(&dir)?;

    let plaintext_path = dir.join("message.txt");
    let envelope_path = dir.join("message.kvy");
    let restored_path = dir.join("message.out.txt");

    let message = b"file contents protected by a post-quantum envelope\n";
    fs::write(&plaintext_path, message)?;

    let keys = kem_keygen();
    let recipient = RecipientPublic::pqc(keys.public.clone())?;
    let info = encrypt_file(
        &plaintext_path,
        &envelope_path,
        &recipient,
        EnvelopeConfig::default(),
        true,
    )?;
    println!(
        "encrypted: {} bytes -> {} bytes, chunks={}",
        message.len(),
        fs::metadata(&envelope_path)?.len(),
        info.chunk_count
    );

    // Header can be read without any key material.
    let inspected = inspect_file(&envelope_path)?;
    assert_eq!(inspected.mode, Mode::Pqc);

    let identity =
        IdentitySecret::new(Mode::Pqc, keys.secret, zeroize::Zeroizing::new(Vec::new()))?;
    decrypt_file(&envelope_path, &restored_path, &identity, true)?;
    let restored = fs::read(&restored_path)?;
    assert_eq!(restored.as_slice(), message, "file must round-trip");

    println!("decrypted: {} bytes, match", restored.len());

    fs::remove_file(&plaintext_path)?;
    fs::remove_file(&envelope_path)?;
    fs::remove_file(&restored_path)?;
    fs::remove_dir(&dir)?;
    Ok(())
}
