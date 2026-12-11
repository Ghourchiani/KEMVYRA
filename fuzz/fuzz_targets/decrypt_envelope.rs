#![no_main]
//! Decryption of arbitrary bytes against a fixed identity must return an error,
//! never panic.

use std::sync::OnceLock;

use kemvyra_core::Mode;
use kemvyra_encryption::{decrypt_bytes, IdentitySecret};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fn identity() -> &'static IdentitySecret {
    static IDENTITY: OnceLock<IdentitySecret> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let keys = kemvyra_kem::kem_keygen();
        IdentitySecret::new(Mode::Pqc, keys.secret, Zeroizing::new(Vec::new())).expect("identity")
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = decrypt_bytes(data, identity());
});
