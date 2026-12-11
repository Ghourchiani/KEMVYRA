//! Property-based tests for the `.kvy` envelope.
//!
//! Round trips must be exact for arbitrary plaintext, and any single-byte
//! mutation of a produced envelope must fail to decrypt.

use kemvyra_core::{EnvelopeConfig, Mode};
use kemvyra_encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use proptest::prelude::*;
use zeroize::Zeroizing;

fn pair() -> (RecipientPublic, IdentitySecret) {
    let keys = kemvyra_kem::kem_keygen();
    let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
    let identity =
        IdentitySecret::new(Mode::Pqc, keys.secret, Zeroizing::new(Vec::new())).expect("id");
    (recipient, identity)
}

fn config() -> EnvelopeConfig {
    EnvelopeConfig::new(4096).expect("chunk size")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn roundtrip_is_exact(plaintext in proptest::collection::vec(any::<u8>(), 0..12_000)) {
        let (recipient, identity) = pair();
        let (envelope, info) = encrypt_bytes(&plaintext, &recipient, config())?;
        let (restored, info2) = decrypt_bytes(&envelope, &identity)?;
        prop_assert_eq!(&restored, &plaintext);
        prop_assert_eq!(info, info2);
    }

    #[test]
    fn single_byte_mutation_never_decrypts(
        plaintext in proptest::collection::vec(any::<u8>(), 1..8_000),
        position in any::<prop::sample::Index>(),
    ) {
        let (recipient, identity) = pair();
        let (envelope, _) = encrypt_bytes(&plaintext, &recipient, config())?;
        let mut tampered = envelope.clone();
        let index = position.index(tampered.len());
        tampered[index] ^= 0xA5;
        prop_assert!(decrypt_bytes(&tampered, &identity).is_err());
    }

    #[test]
    fn truncated_envelope_never_decrypts(
        plaintext in proptest::collection::vec(any::<u8>(), 1..8_000),
        cut in 1usize..64,
    ) {
        let (recipient, identity) = pair();
        let (envelope, _) = encrypt_bytes(&plaintext, &recipient, config())?;
        let keep = envelope.len().saturating_sub(cut);
        prop_assert!(decrypt_bytes(&envelope[..keep], &identity).is_err());
    }
}
