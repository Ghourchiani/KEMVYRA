//! In-process microbenchmarks for the CLI `benchmark` subcommand.
//!
//! These are deliberately simple wall-clock loops, not a replacement for the
//! Criterion benches under `benches/`. They exist so an operator can sanity-check
//! a build without a separate harness. Every number printed here is measured on
//! the current machine at runtime; nothing is hard-coded.

use std::time::{Duration, Instant};

use kemvyra_core::{EnvelopeConfig, Mode, Result};
use kemvyra_encryption::{decrypt_bytes, encrypt_bytes, IdentitySecret, RecipientPublic};
use serde_json::json;
use zeroize::Zeroizing;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const MIB_F64: f64 = 1024.0 * 1024.0;

fn measure<F: FnMut()>(mut f: F, iterations: u32) -> Duration {
    // Warm up once so allocator/JIT-free first-run effects do not dominate.
    f();
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    start.elapsed() / iterations
}

// Display-only bench metric: byte counts here are far below 2^52, where the
// usize -> f64 conversion is exact, and std offers no cast-free alternative.
#[allow(clippy::cast_precision_loss)]
fn throughput(bytes: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return 0.0;
    }
    bytes as f64 / secs
}

struct Record {
    name: &'static str,
    ops_per_sec: f64,
    mib_per_sec: Option<f64>,
    notes: &'static str,
}

fn run_kem() -> Vec<Record> {
    let mut records = Vec::new();
    let keys = kemvyra_kem::kem_keygen();
    let public = keys.public.clone();
    let mut ct = Vec::new();
    let elapsed = measure(
        || {
            let (ciphertext, _ss) = kemvyra_kem::ml_kem::encapsulate(&public).expect("encapsulate");
            ct = ciphertext;
        },
        50,
    );
    records.push(Record {
        name: "ml-kem-768 encapsulate",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: None,
        notes: "ML-KEM-768 keygen done once outside the loop",
    });

    let secret = keys.secret.clone();
    let ciphertext = ct;
    let elapsed = measure(
        || {
            let _ = kemvyra_kem::ml_kem::decapsulate(&secret, &ciphertext).expect("decapsulate");
        },
        50,
    );
    records.push(Record {
        name: "ml-kem-768 decapsulate",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: None,
        notes: "implicit rejection path; authenticated by AEAD upstream",
    });

    let elapsed = measure(
        || {
            let _ = kemvyra_kem::kem_keygen();
        },
        20,
    );
    records.push(Record {
        name: "ml-kem-768 keygen",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: None,
        notes: "includes OS CSPRNG",
    });
    records
}

fn run_x25519() -> Vec<Record> {
    let mut records = Vec::new();
    let (public, secret) = kemvyra_kem::x25519::keygen();
    let elapsed = measure(
        || {
            let _ = kemvyra_kem::x25519::agree(&secret, &public).expect("agree");
        },
        200,
    );
    records.push(Record {
        name: "x25519 agreement",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: None,
        notes: "x25519-dalek, rejects all-zero output",
    });
    records
}

fn run_hybrid() -> Vec<Record> {
    let mut records = Vec::new();
    let keys = kemvyra_kem::hybrid_keygen();
    let pk_pq = keys.kem_public.clone();
    let pk_ec = keys.x25519_public.clone();
    let mut enc = None;
    let elapsed = measure(
        || {
            enc = Some(kemvyra_kem::hybrid::encapsulate(&pk_pq, &pk_ec).expect("encapsulate"));
        },
        50,
    );
    records.push(Record {
        name: "hybrid encapsulate",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: None,
        notes: "X25519 + ML-KEM-768 + HKDF-SHA-256 transcript (experimental)",
    });
    if let Some(encapsulated) = enc {
        let dk_pq = keys.kem_secret.clone();
        let sk_ec = keys.x25519_secret.clone();
        let elapsed = measure(
            || {
                let _ = kemvyra_kem::hybrid::decapsulate(
                    &dk_pq,
                    &sk_ec,
                    &encapsulated.kem_ciphertext,
                    &encapsulated.ephemeral_public,
                )
                .expect("decapsulate");
            },
            50,
        );
        records.push(Record {
            name: "hybrid decapsulate",
            ops_per_sec: 1.0 / elapsed.as_secs_f64(),
            mib_per_sec: None,
            notes: "re-derives public keys from private material",
        });
    }
    records
}

fn run_signatures() -> Vec<Record> {
    let mut records = Vec::new();
    let keys = kemvyra_signatures::keygen();
    let message = vec![0xA5u8; 1024];
    let mut signature = Vec::new();
    let elapsed = measure(
        || {
            signature = kemvyra_signatures::sign(&keys.secret, &message).expect("sign");
        },
        50,
    );
    records.push(Record {
        name: "ml-dsa-65 sign (1 KiB)",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: Some(throughput(message.len(), elapsed) / MIB_F64),
        notes: "deterministic signing",
    });
    let public = keys.public.clone();
    let sig = signature;
    let elapsed = measure(
        || {
            kemvyra_signatures::verify(&public, &message, &sig).expect("verify");
        },
        100,
    );
    records.push(Record {
        name: "ml-dsa-65 verify (1 KiB)",
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: Some(throughput(message.len(), elapsed) / MIB_F64),
        notes: "rejects on first mismatch",
    });
    records
}

fn run_aead() -> Result<Vec<Record>> {
    let mut records = Vec::new();
    let key = kemvyra_encryption::aead::random_key()?;
    let nonce = kemvyra_encryption::aead::random_nonce()?;
    for size in [KIB, MIB, 10 * MIB] {
        let plaintext = vec![0x5Au8; size];
        let mut ciphertext = Vec::new();
        let elapsed = measure(
            || {
                ciphertext = kemvyra_encryption::aead::seal(&key, &nonce, b"bench", &plaintext)
                    .expect("seal");
            },
            20,
        );
        let label = if size == KIB {
            "aes-256-gcm seal (1 KiB)"
        } else if size == MIB {
            "aes-256-gcm seal (1 MiB)"
        } else {
            "aes-256-gcm seal (10 MiB)"
        };
        records.push(Record {
            name: label,
            ops_per_sec: 1.0 / elapsed.as_secs_f64(),
            mib_per_sec: Some(throughput(size, elapsed) / MIB_F64),
            notes: "aes-gcm crate (AES-NI when available)",
        });

        let ct = ciphertext;
        let elapsed = measure(
            || {
                kemvyra_encryption::aead::open(&key, &nonce, b"bench", &ct).expect("open");
            },
            20,
        );
        let label = if size == KIB {
            "aes-256-gcm open (1 KiB)"
        } else if size == MIB {
            "aes-256-gcm open (1 MiB)"
        } else {
            "aes-256-gcm open (10 MiB)"
        };
        records.push(Record {
            name: label,
            ops_per_sec: 1.0 / elapsed.as_secs_f64(),
            mib_per_sec: Some(throughput(size, elapsed) / MIB_F64),
            notes: "includes tag verification",
        });
    }
    Ok(records)
}

fn envelope_records(size: usize, mode: Mode, iterations: u32) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    let (recipient, identity) = match mode {
        Mode::Pqc => {
            let keys = kemvyra_kem::kem_keygen();
            let recipient = RecipientPublic::pqc(keys.public)?;
            let identity = IdentitySecret::new(mode, keys.secret, Zeroizing::new(Vec::new()))?;
            (recipient, identity)
        }
        Mode::Hybrid => {
            let keys = kemvyra_kem::hybrid_keygen();
            let recipient = RecipientPublic::hybrid(keys.kem_public, keys.x25519_public)?;
            let identity = IdentitySecret::new(mode, keys.kem_secret, keys.x25519_secret)?;
            (recipient, identity)
        }
    };
    let plaintext = vec![0x33u8; size];
    let config = EnvelopeConfig::default();
    let mut envelope = Vec::new();
    let elapsed = measure(
        || {
            let (bytes, _info) =
                encrypt_bytes(&plaintext, &recipient, config).expect("encrypt bytes");
            envelope = bytes;
        },
        iterations,
    );
    let label = match (mode, size) {
        (Mode::Pqc, 1_048_576) => "envelope encrypt pqc (1 MiB)",
        (Mode::Pqc, 10_485_760) => "envelope encrypt pqc (10 MiB)",
        (Mode::Pqc, 104_857_600) => "envelope encrypt pqc (100 MiB)",
        (Mode::Hybrid, 1_048_576) => "envelope encrypt hybrid (1 MiB)",
        (Mode::Hybrid, 10_485_760) => "envelope encrypt hybrid (10 MiB)",
        (Mode::Hybrid, 104_857_600) => "envelope encrypt hybrid (100 MiB)",
        _ => "envelope encrypt",
    };
    records.push(Record {
        name: label,
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: Some(throughput(size, elapsed) / MIB_F64),
        notes: "full header + wrapped FEK + chunked AEAD + final record",
    });

    let bytes = envelope;
    let elapsed = measure(
        || {
            let _ = decrypt_bytes(&bytes, &identity).expect("decrypt bytes");
        },
        iterations,
    );
    let label = match (mode, size) {
        (Mode::Pqc, 1_048_576) => "envelope decrypt pqc (1 MiB)",
        (Mode::Pqc, 10_485_760) => "envelope decrypt pqc (10 MiB)",
        (Mode::Pqc, 104_857_600) => "envelope decrypt pqc (100 MiB)",
        (Mode::Hybrid, 1_048_576) => "envelope decrypt hybrid (1 MiB)",
        (Mode::Hybrid, 10_485_760) => "envelope decrypt hybrid (10 MiB)",
        (Mode::Hybrid, 104_857_600) => "envelope decrypt hybrid (100 MiB)",
        _ => "envelope decrypt",
    };
    records.push(Record {
        name: label,
        ops_per_sec: 1.0 / elapsed.as_secs_f64(),
        mib_per_sec: Some(throughput(size, elapsed) / MIB_F64),
        notes: "verifies every chunk plus the final record",
    });
    Ok(records)
}

/// Run the microbenchmark suite and print results.
///
/// # Errors
/// Propagates key generation, RNG and envelope errors from the exercised APIs.
pub fn run(json_output: bool, quiet: bool, large: bool) -> Result<()> {
    let mut records = Vec::new();
    records.extend(run_kem());
    records.extend(run_x25519());
    records.extend(run_hybrid());
    records.extend(run_signatures());
    records.extend(run_aead()?);
    records.extend(envelope_records(MIB, Mode::Pqc, 10)?);
    records.extend(envelope_records(10 * MIB, Mode::Hybrid, 5)?);
    if large {
        records.extend(envelope_records(100 * MIB, Mode::Pqc, 2)?);
    }

    if json_output {
        let payload: Vec<_> = records
            .iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "ops_per_sec": r.ops_per_sec,
                    "mib_per_sec": r.mib_per_sec,
                    "notes": r.notes,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "ok": true,
                "engine": "kemvyra-cli microbench",
                "note": "wall-clock in-process loop; use cargo bench for Criterion results",
                "results": payload,
            })
        );
    } else if !quiet {
        println!("{:<40} {:>14} {:>14}", "benchmark", "ops/sec", "MiB/sec");
        for record in &records {
            match record.mib_per_sec {
                Some(mib) => println!(
                    "{:<40} {:>14.2} {:>14.2}",
                    record.name, record.ops_per_sec, mib
                ),
                None => println!(
                    "{:<40} {:>14.2} {:>14}",
                    record.name, record.ops_per_sec, "-"
                ),
            }
        }
        println!();
        println!("wall-clock in-process measurements; Criterion benches live in benches/");
    }
    Ok(())
}
