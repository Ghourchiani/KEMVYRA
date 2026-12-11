//! Facade integration tests: the public `kemvyra` surface used the way a
//! downstream application would use it.

use kemvyra::core::{EnvelopeConfig, KeyKind, Mode};
use kemvyra::encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use kemvyra::keystore::{read_public, read_secret, write_public, write_secret};
use kemvyra::signatures::{keygen as signing_keygen, sign, verify};

#[test]
fn hybrid_envelope_roundtrip_through_facade() {
    let keys = kemvyra::kem::hybrid_keygen();
    let recipient = RecipientPublic::hybrid(keys.kem_public.clone(), keys.x25519_public.clone())
        .expect("recipient");
    let message = b"facade hybrid message";
    let (envelope, info) =
        encrypt_bytes(message, &recipient, EnvelopeConfig::default()).expect("encrypt");
    assert_eq!(info.mode, Mode::Hybrid);

    let identity =
        IdentitySecret::new(Mode::Hybrid, keys.kem_secret, keys.x25519_secret).expect("identity");
    let (plaintext, info2) = decrypt_bytes(&envelope, &identity).expect("decrypt");
    assert_eq!(plaintext, message);
    assert_eq!(info, info2);
}

#[test]
fn pqc_envelope_survives_keystore_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keys = kemvyra::kem::kem_keygen();

    write_public(
        &dir.path().join("kem.pub"),
        KeyKind::KemEncapsulation,
        &keys.public,
    )
    .expect("pub");
    write_secret(
        &dir.path().join("kem.key"),
        KeyKind::KemDecapsulation,
        &keys.secret,
        Some("hunter2"),
    )
    .expect("sec");

    let (public_kind, public) = read_public(&dir.path().join("kem.pub")).expect("read pub");
    assert_eq!(public_kind, KeyKind::KemEncapsulation);
    assert_eq!(public, keys.public);

    let (secret_kind, secret) =
        read_secret(&dir.path().join("kem.key"), Some("hunter2")).expect("read sec");
    assert_eq!(secret_kind, KeyKind::KemDecapsulation);

    let recipient = RecipientPublic::pqc(public).expect("recipient");
    let (envelope, _) =
        encrypt_bytes(b"keystore-backed", &recipient, EnvelopeConfig::default()).expect("encrypt");
    let identity = IdentitySecret::new(Mode::Pqc, secret, zeroize::Zeroizing::new(Vec::new()))
        .expect("identity");
    let (plaintext, _) = decrypt_bytes(&envelope, &identity).expect("decrypt");
    assert_eq!(plaintext, b"keystore-backed");
}

#[test]
fn signing_roundtrip_and_rejection() {
    let keys = signing_keygen();
    let signature = sign(&keys.secret, b"facade message").expect("sign");
    verify(&keys.public, b"facade message", &signature).expect("verify");
    assert!(verify(&keys.public, b"facade messag", &signature).is_err());
}

#[test]
fn prelude_exposes_common_types() {
    use kemvyra::prelude::*;
    let _config = EnvelopeConfig::default();
    let keys = signing_keygen();
    let signature = sign(&keys.secret, b"prelude").expect("sign");
    verify(&keys.public, b"prelude", &signature).expect("verify");
}
