//! Hybrid key establishment: X25519 + ML-KEM-768 combined with HKDF-SHA-256.
//!
//! # Construction status
//! This is a KEMVYRA-defined combiner, not a verbatim standardized hybrid KEM.
//! It is marked **experimental / needs external cryptographic review**. The
//! construction binds both shared secrets, both public keys, the ML-KEM
//! ciphertext, the X25519 ephemeral public key, and a protocol label into the
//! HKDF salt/info. No silent fallback to a single algorithm is possible:
//! omitting either secret changes the derived key.
//!
//! See `docs/CRYPTOGRAPHIC-DESIGN.md` Section 3.

use hkdf::Hkdf;
use kemvyra_core::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{ml_kem, x25519};

/// Output of hybrid encapsulation.
#[derive(Debug)]
pub struct Encapsulation {
    /// ML-KEM-768 ciphertext.
    pub kem_ciphertext: Vec<u8>,
    /// X25519 ephemeral public key.
    pub ephemeral_public: Vec<u8>,
    /// Combined 32-byte shared secret.
    pub shared_secret: Zeroizing<Vec<u8>>,
}

fn push_lp(buf: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let len = u32::try_from(field.len())
        .map_err(|_| Error::Crypto("transcript field too large".into()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
    Ok(())
}

/// Combine X25519 and ML-KEM shared secrets into a 32-byte key.
///
/// `pk_pq` and `pk_ec` are the recipient's public keys, bound into the
/// transcript to prevent key-substitution ambiguity.
///
/// # Errors
/// Returns [`Error::Crypto`] if HKDF expansion fails (length is fixed and
/// cannot fail in practice) or a transcript field is oversized.
pub fn combine(
    ss_ec: &[u8],
    ss_pq: &[u8],
    ct_pq: &[u8],
    ephemeral_public: &[u8],
    pk_pq: &[u8],
    pk_ec: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut transcript = Vec::with_capacity(64 + ct_pq.len() + ephemeral_public.len());
    transcript.extend_from_slice(b"KEMVYRA-hybrid-v1");
    push_lp(&mut transcript, ct_pq)?;
    push_lp(&mut transcript, ephemeral_public)?;
    push_lp(&mut transcript, pk_pq)?;
    push_lp(&mut transcript, pk_ec)?;
    let salt = Sha256::digest(&transcript);

    let mut ikm = Vec::with_capacity(ss_ec.len() + ss_pq.len());
    ikm.extend_from_slice(ss_ec);
    ikm.extend_from_slice(ss_pq);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = Zeroizing::new(vec![0u8; 32]);
    hk.expand(b"KEMVYRA hybrid KEM v1", &mut okm)
        .map_err(|_| Error::Crypto("HKDF expand failed".into()))?;

    ikm.zeroize();
    transcript.zeroize();
    Ok(okm)
}

/// Hybrid encapsulation against a recipient's ML-KEM and X25519 public keys.
///
/// # Errors
/// Returns an error for malformed public keys or all-zero X25519 agreement.
pub fn encapsulate(pk_pq: &[u8], pk_ec: &[u8]) -> Result<Encapsulation> {
    let (kem_ciphertext, ss_pq) = ml_kem::encapsulate(pk_pq)?;
    let (ephemeral_public, ephemeral_secret) = x25519::keygen();
    let ss_ec = x25519::agree(ephemeral_secret.as_slice(), pk_ec)?;
    let shared_secret = combine(
        ss_ec.as_slice(),
        ss_pq.as_slice(),
        &kem_ciphertext,
        &ephemeral_public,
        pk_pq,
        pk_ec,
    )?;
    Ok(Encapsulation {
        kem_ciphertext,
        ephemeral_public,
        shared_secret,
    })
}

/// Hybrid decapsulation using the recipient's private keys.
///
/// The recipient's public keys are re-derived from the private keys, so the
/// caller only needs the private material and the encapsulated values.
///
/// # Errors
/// Returns an error for malformed keys/ciphertext or all-zero X25519 agreement.
pub fn decapsulate(
    dk_pq: &[u8],
    sk_ec: &[u8],
    ct_pq: &[u8],
    ephemeral_public: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let pk_pq = ml_kem::public_from_secret(dk_pq)?;
    let pk_ec = x25519::public_from_secret(sk_ec)?;
    let ss_pq = ml_kem::decapsulate(dk_pq, ct_pq)?;
    let x25519_shared = x25519::agree(sk_ec, ephemeral_public)?;
    combine(
        x25519_shared.as_slice(),
        ss_pq.as_slice(),
        ct_pq,
        ephemeral_public,
        &pk_pq,
        &pk_ec,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> crate::HybridKeyPair {
        crate::hybrid_keygen()
    }

    #[test]
    fn encapsulate_decapsulate_roundtrip() {
        let kp = keys();
        let encapsulated = encapsulate(&kp.kem_public, &kp.x25519_public).expect("encapsulate");
        let recovered = decapsulate(
            &kp.kem_secret,
            &kp.x25519_secret,
            &encapsulated.kem_ciphertext,
            &encapsulated.ephemeral_public,
        )
        .expect("decapsulate");
        assert_eq!(recovered.as_slice(), encapsulated.shared_secret.as_slice());
    }

    #[test]
    fn combine_binds_every_transcript_field() {
        let ss_ec = [1u8; 32];
        let ss_pq = [2u8; 32];
        let ct = [3u8; 1088];
        let eph = [4u8; 32];
        let pk_pq = [5u8; 1184];
        let pk_ec = [6u8; 32];
        let base = combine(&ss_ec, &ss_pq, &ct, &eph, &pk_pq, &pk_ec).expect("combine");
        assert_eq!(
            base.as_slice(),
            combine(&ss_ec, &ss_pq, &ct, &eph, &pk_pq, &pk_ec)
                .expect("combine")
                .as_slice(),
            "combine must be deterministic"
        );

        let mut ct2 = ct;
        ct2[0] ^= 1;
        assert_ne!(
            base.as_slice(),
            combine(&ss_ec, &ss_pq, &ct2, &eph, &pk_pq, &pk_ec)
                .expect("combine")
                .as_slice()
        );
        let mut eph2 = eph;
        eph2[0] ^= 1;
        assert_ne!(
            base.as_slice(),
            combine(&ss_ec, &ss_pq, &ct, &eph2, &pk_pq, &pk_ec)
                .expect("combine")
                .as_slice()
        );
        let mut pk_pq2 = pk_pq;
        pk_pq2[0] ^= 1;
        assert_ne!(
            base.as_slice(),
            combine(&ss_ec, &ss_pq, &ct, &eph, &pk_pq2, &pk_ec)
                .expect("combine")
                .as_slice()
        );
        let mut pk_ec2 = pk_ec;
        pk_ec2[0] ^= 1;
        assert_ne!(
            base.as_slice(),
            combine(&ss_ec, &ss_pq, &ct, &eph, &pk_pq, &pk_ec2)
                .expect("combine")
                .as_slice()
        );
        // No silent fallback: a missing ML-KEM secret changes the output.
        assert_ne!(
            base.as_slice(),
            combine(&ss_ec, &[0u8; 32], &ct, &eph, &pk_pq, &pk_ec)
                .expect("combine")
                .as_slice()
        );
    }

    #[test]
    fn rejects_wrong_keys_and_tampered_input() {
        let kp = keys();
        let encapsulated = encapsulate(&kp.kem_public, &kp.x25519_public).expect("encapsulate");

        let other = keys();
        let wrong = decapsulate(
            &other.kem_secret,
            &kp.x25519_secret,
            &encapsulated.kem_ciphertext,
            &encapsulated.ephemeral_public,
        )
        .expect("decapsulate");
        assert_ne!(wrong.as_slice(), encapsulated.shared_secret.as_slice());

        let mut eph = encapsulated.ephemeral_public.clone();
        eph[0] ^= 1;
        let tampered = decapsulate(
            &kp.kem_secret,
            &kp.x25519_secret,
            &encapsulated.kem_ciphertext,
            &eph,
        )
        .expect("decapsulate");
        assert_ne!(tampered.as_slice(), encapsulated.shared_secret.as_slice());

        // All-zero ephemeral key is a low-order point: explicit X25519 error.
        assert!(decapsulate(
            &kp.kem_secret,
            &kp.x25519_secret,
            &encapsulated.kem_ciphertext,
            &[0u8; 32],
        )
        .is_err());
    }
}
