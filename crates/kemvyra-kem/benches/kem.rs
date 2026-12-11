//! Criterion benches for ML-KEM-768, X25519 and the hybrid combiner.
//!
//! Run with `cargo bench -p kemvyra-kem`. Numbers are measured on the host; no
//! values are hard-coded. See `BENCHMARKS.md` for methodology.

#![allow(missing_docs)] // `criterion_group!` expands an undocumented entry point.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use kemvyra_kem::{hybrid, hybrid_keygen, kem_keygen, ml_kem, x25519};

fn kem(c: &mut Criterion) {
    let mut group = c.benchmark_group("ml-kem-768");
    group.bench_function("keygen", |b| {
        b.iter(kem_keygen);
    });

    let keys = kem_keygen();
    let public = keys.public.clone();
    let secret = keys.secret.clone();
    group.bench_function("encapsulate", |b| {
        b.iter(|| ml_kem::encapsulate(black_box(&public)).expect("encapsulate"));
    });

    let (ciphertext, _) = ml_kem::encapsulate(&public).expect("encapsulate");
    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            ml_kem::decapsulate(black_box(&secret), black_box(&ciphertext)).expect("decapsulate")
        });
    });
    group.finish();
}

fn x25519_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("x25519");
    let (public, secret) = x25519::keygen();
    group.bench_function("agreement", |b| {
        b.iter(|| x25519::agree(black_box(&secret), black_box(&public)).expect("agree"));
    });
    group.finish();
}

fn hybrid_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("hybrid-x25519-ml-kem-768");
    let keys = hybrid_keygen();
    let pk_pq = keys.kem_public.clone();
    let pk_ec = keys.x25519_public.clone();
    group.bench_function("encapsulate", |b| {
        b.iter(|| hybrid::encapsulate(black_box(&pk_pq), black_box(&pk_ec)).expect("encapsulate"));
    });

    let enc = hybrid::encapsulate(&pk_pq, &pk_ec).expect("encapsulate");
    let dk_pq = keys.kem_secret.clone();
    let sk_ec = keys.x25519_secret.clone();
    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            hybrid::decapsulate(
                black_box(&dk_pq),
                black_box(&sk_ec),
                black_box(&enc.kem_ciphertext),
                black_box(&enc.ephemeral_public),
            )
            .expect("decapsulate")
        });
    });
    group.finish();
}

fn ciphertext_size(c: &mut Criterion) {
    // Throughput sanity for the wire size of one encapsulation.
    let keys = kem_keygen();
    let (ciphertext, _) = ml_kem::encapsulate(&keys.public).expect("encapsulate");
    let mut group = c.benchmark_group("ml-kem-768-ciphertext");
    group.throughput(Throughput::Bytes(ciphertext.len() as u64));
    group.bench_function("encapsulate-throughput", |b| {
        b.iter(|| ml_kem::encapsulate(black_box(&keys.public)).expect("encapsulate"));
    });
    group.finish();
}

criterion_group!(benches, kem, x25519_bench, hybrid_bench, ciphertext_size);
criterion_main!(benches);
