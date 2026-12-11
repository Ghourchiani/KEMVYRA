//! ML-DSA-65 sign / verify demonstration, including a tamper check.
//!
//! Run with:
//! ```text
//! cargo run -p kemvyra --example sign_verify
//! ```

use kemvyra::signatures::{keygen, sign, verify};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let keys = keygen();
    let message = b"KEMVYRA message to sign";

    let signature = sign(&keys.secret, message)?;
    println!("signature: {} bytes (ML-DSA-65)", signature.len());

    verify(&keys.public, message, &signature)?;
    println!("verify: valid");

    // Any change to the message must invalidate the signature.
    let result = verify(&keys.public, b"KEMVYRA message to sign ", &signature);
    assert!(result.is_err(), "tampered message must not verify");
    println!("tampered message: rejected");

    Ok(())
}
