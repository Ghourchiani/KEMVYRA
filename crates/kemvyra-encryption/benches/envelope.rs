//! Criterion benches for AES-256-GCM, HKDF-SHA-256 and the `.kvy` envelope.
//!
//! Run with `cargo bench -p kemvyra-encryption`. The 100 MiB case is sampled at
//! a low count so the suite stays runnable on a laptop; every number is measured
//! at runtime.

#![allow(missing_docs)] // `criterion_group!` expands an undocumented entry point.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use kemvyra_core::{EnvelopeConfig, Mode};
use kemvyra_encryption::{
    aead, decrypt_bytes, encrypt_bytes, kdf, IdentitySecret, RecipientPublic,
};
use zeroize::Zeroizing;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

fn aead_bench(c: &mut Criterion) {
    let key = aead::random_key().expect("key");
    let nonce = aead::random_nonce().expect("nonce");
    let mut group = c.benchmark_group("aes-256-gcm");
    for size in [KIB, MIB, 10 * MIB] {
        let plaintext = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("seal", size), &plaintext, |b, pt| {
            b.iter(|| {
                aead::seal(black_box(&key), black_box(&nonce), b"bench", black_box(pt))
                    .expect("seal")
            });
        });
        let ciphertext = aead::seal(&key, &nonce, b"bench", &plaintext).expect("seal");
        group.bench_with_input(BenchmarkId::new("open", size), &ciphertext, |b, ct| {
            b.iter(|| {
                aead::open(black_box(&key), black_box(&nonce), b"bench", black_box(ct))
                    .expect("open")
            });
        });
    }
    group.finish();
}

fn hkdf_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("hkdf-sha-256");
    let secret = vec![0x11u8; 32];
    let salt = vec![0x22u8; 32];
    let digest = vec![0x33u8; 32];
    group.bench_function("derive-wrap-key", |b| {
        b.iter(|| {
            kdf::derive_wrap_key(black_box(&secret), black_box(&salt), black_box(&digest))
                .expect("wrap")
        });
    });
    group.bench_function("derive-chunk-key", |b| {
        b.iter(|| kdf::derive_chunk_key(black_box(&secret), 1, black_box(42)).expect("chunk"));
    });
    group.finish();
}

fn pqc_pair() -> (RecipientPublic, IdentitySecret) {
    let keys = kemvyra_kem::kem_keygen();
    let recipient = RecipientPublic::pqc(keys.public).expect("recipient");
    let identity =
        IdentitySecret::new(Mode::Pqc, keys.secret, Zeroizing::new(Vec::new())).expect("identity");
    (recipient, identity)
}

fn hybrid_pair() -> (RecipientPublic, IdentitySecret) {
    let keys = kemvyra_kem::hybrid_keygen();
    let recipient =
        RecipientPublic::hybrid(keys.kem_public, keys.x25519_public).expect("recipient");
    let identity =
        IdentitySecret::new(Mode::Hybrid, keys.kem_secret, keys.x25519_secret).expect("identity");
    (recipient, identity)
}

fn envelope_bench(c: &mut Criterion) {
    let (pqc_recipient, pqc_identity) = pqc_pair();
    let config = EnvelopeConfig::default();
    let mut group = c.benchmark_group("envelope-pqc");

    for size in [KIB, MIB, 10 * MIB, 100 * MIB] {
        let plaintext = vec![0x33u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        if size >= 100 * MIB {
            group.sample_size(10);
        }
        group.bench_with_input(BenchmarkId::new("encrypt", size), &plaintext, |b, pt| {
            b.iter(|| {
                encrypt_bytes(black_box(pt), black_box(&pqc_recipient), config).expect("encrypt")
            });
        });
        let (envelope, _) = encrypt_bytes(&plaintext, &pqc_recipient, config).expect("encrypt");
        group.bench_with_input(BenchmarkId::new("decrypt", size), &envelope, |b, env| {
            b.iter(|| decrypt_bytes(black_box(env), black_box(&pqc_identity)).expect("decrypt"));
        });
    }
    group.finish();
}

fn hybrid_envelope_bench(c: &mut Criterion) {
    let (recipient, identity) = hybrid_pair();
    let config = EnvelopeConfig::default();
    let mut group = c.benchmark_group("envelope-hybrid");
    for size in [MIB, 10 * MIB] {
        let plaintext = vec![0x44u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::new("encrypt", size), &plaintext, |b, pt| {
            b.iter(|| {
                encrypt_bytes(black_box(pt), black_box(&recipient), config).expect("encrypt")
            });
        });
        let (envelope, _) = encrypt_bytes(&plaintext, &recipient, config).expect("encrypt");
        group.bench_with_input(BenchmarkId::new("decrypt", size), &envelope, |b, env| {
            b.iter(|| decrypt_bytes(black_box(env), black_box(&identity)).expect("decrypt"));
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    aead_bench,
    hkdf_bench,
    envelope_bench,
    hybrid_envelope_bench
);
criterion_main!(benches);
