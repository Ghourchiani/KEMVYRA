//! Criterion benches for ML-DSA-65 signing and verification.

#![allow(missing_docs)] // `criterion_group!` expands an undocumented entry point.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use kemvyra_signatures::{keygen, sign, verify};

fn signing(c: &mut Criterion) {
    let mut group = c.benchmark_group("ml-dsa-65");
    group.bench_function("keygen", |b| {
        b.iter(keygen);
    });

    let keys = keygen();
    let secret = keys.secret.clone();
    let public = keys.public.clone();
    let message = vec![0xA5u8; 1024];
    group.throughput(Throughput::Bytes(message.len() as u64));
    group.bench_function("sign-1kib", |b| {
        b.iter(|| sign(black_box(&secret), black_box(&message)).expect("sign"));
    });

    let signature = sign(&secret, &message).expect("sign");
    group.bench_function("verify-1kib", |b| {
        b.iter(|| {
            verify(
                black_box(&public),
                black_box(&message),
                black_box(&signature),
            )
            .expect("verify");
        });
    });
    group.finish();
}

fn message_sizes(c: &mut Criterion) {
    let keys = keygen();
    let mut group = c.benchmark_group("ml-dsa-65-sign-sizes");
    for size in [0usize, 64, 1024, 1024 * 1024] {
        let message = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &message, |b, message| {
            b.iter(|| sign(black_box(&keys.secret), black_box(message)).expect("sign"));
        });
    }
    group.finish();
}

criterion_group!(benches, signing, message_sizes);
criterion_main!(benches);
