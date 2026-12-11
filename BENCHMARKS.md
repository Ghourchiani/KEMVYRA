# BENCHMARKS — KEMVYRA

## Rules
- Criterion (`criterion` 0.5.1) for micro and envelope benchmarks.
- Only **executed** numbers appear here, with full environment metadata; no
  estimates or invented values.
- Raw Criterion stdout is kept at `target/bench-run.txt`; the HTML report is
  under `target/criterion/report/` after a run.

## Methodology (Criterion)
- 3 s warm-up, 100-sample collection (10 samples for the 100 MB envelopes),
  reported as `[lower median median upper]` with throughput where meaningful.
- Release/`bench` profile: optimized, no debug assertions.
- Envelope sizes: 1 KiB, 1 MiB, 10 MiB, 100 MiB. `envelope-pqc` = ML-KEM-768
  recipient; `envelope-hybrid` = hybrid X25519+ML-KEM-768 recipient.

## Environment (this run)
| Field | Value |
|-------|-------|
| CPU | 8-core x86_64 (specific model not recorded) |
| RAM | not recorded |
| OS | Windows x64 (edition/build not recorded) |
| rustc | 1.93.0 (host `stable` at capture time) |
| cargo | 1.93.0 |
| Profile | `bench` (optimized) |
| Harness | Criterion 0.5.1, plotters backend (no gnuplot) |
| Location | host run (Docker `benchmark` profile available) |

Hardware and OS build identifiers are deliberately not recorded in this
repository. `rust-toolchain.toml` is pinned to `1.98.1` (matching the Docker
base image); these numbers were captured on host `stable` = 1.93.0 before that
pin. Rerun under the pinned toolchain for exact reproduction.

## Key establishment (KEM)
| Operation | Median | 95% CI | Throughput |
|-----------|--------|--------|-----------|
| ML-KEM-768 keygen | 32.20 µs | 31.34–33.50 µs | — |
| ML-KEM-768 encapsulate | 33.05 µs | 32.53–33.59 µs | 32.88 MiB/s (ct) |
| ML-KEM-768 decapsulate | 46.37 µs | 45.77–47.24 µs | — |
| X25519 agreement | 66.37 µs | 65.36–67.74 µs | — |
| Hybrid X25519+ML-KEM-768 encapsulate | 122.61 µs | 122.10–123.20 µs | — |
| Hybrid X25519+ML-KEM-768 decapsulate | 163.44 µs | 162.54–164.83 µs | — |

Hybrid is ~3.7× a single ML-KEM encapsulate and ~3.5× a single decapsulate,
which is the expected cost of combining both primitives with an HKDF combiner.

## Signatures (ML-DSA-65)
| Operation | Median | 95% CI | Throughput |
|-----------|--------|--------|-----------|
| keygen | 344.82 µs | 341.55–349.43 µs | — |
| sign (1 KiB) | 628.85 µs | 623.33–637.24 µs | 1.55 MiB/s |
| verify (1 KiB) | 252.74 µs | 248.63–258.41 µs | 3.86 MiB/s |

Signing scales with message size (the message is hashed into the challenge);
1 MiB signs at 4.03 ms (248 MiB/s effective). Verify is ~2.5× faster than sign
at 1 KiB, which is typical for ML-DSA (verification avoids the full sampling).

## KDF & AEAD
| Operation | Median | Throughput |
|-----------|--------|-----------|
| HKDF-SHA-256 derive (wrap key) | 434.78 ns | — |
| HKDF-SHA-256 derive (chunk key) | 431.83 ns | — |
| AES-256-GCM seal 1 KiB | 1.087 µs | 898.15 MiB/s |
| AES-256-GCM open 1 KiB | 1.249 µs | 781.81 MiB/s |
| AES-256-GCM seal 1 MiB | 1.154 ms | 866.36 MiB/s |
| AES-256-GCM open 1 MiB | 1.053 ms | 950.00 MiB/s |
| AES-256-GCM seal 10 MiB | 12.235 ms | 817.33 MiB/s |
| AES-256-GCM open 10 MiB | 12.511 ms | 799.29 MiB/s |

Per-chunk HKDF is ~0.43 µs; at the streaming chunk size this is negligible
next to AES-GCM seal/open.

## `.kvy` envelope (full encrypt + decrypt)
| Mode | Size | Encrypt median | Decrypt median | Encrypt thrpt | Decrypt thrpt |
|------|------|----------------|----------------|---------------|---------------|
| PQC | 1 KiB | 48.30 µs | 53.59 µs | 20.22 MiB/s | 18.22 MiB/s |
| PQC | 1 MiB | 1.639 ms | 1.951 ms | 610.13 MiB/s | 512.67 MiB/s |
| PQC | 10 MiB | 13.947 ms | 20.337 ms | 717.00 MiB/s | 491.71 MiB/s |
| PQC | 100 MiB | 153.74 ms | 188.29 ms | 650.47 MiB/s | 531.10 MiB/s |
| Hybrid | 1 MiB | 1.724 ms | 2.065 ms | 579.90 MiB/s | 484.28 MiB/s |
| Hybrid | 10 MiB | 13.714 ms | 20.896 ms | 729.19 MiB/s | 478.56 MiB/s |

At 1 KiB the envelope is dominated by the one-time KEM encapsulation (~48 µs
encrypt / ~54 µs decrypt), not by AES-GCM. At ≥1 MiB it saturates near the
AES-GCM ceiling (~600–730 MiB/s encrypt, ~480–530 MiB/s decrypt). Hybrid adds
only ~5–9% over PQC at 1 MiB+ because the extra X25519 work is a fixed cost
amortized across the stream. Decrypt is consistently slower than encrypt
because of per-chunk AAD reconstruction and the final-auth check.

## Key / ciphertext / signature sizes (constant, from code)
| Item | Bytes |
|------|-------|
| ML-KEM-768 public / secret seed / ciphertext | 1184 / 64 / 1088 |
| ML-DSA-65 verifying key / secret seed / signature | 1952 / 32 / 3309 |
| X25519 public / secret | 32 / 32 |
| Envelope FEK wrap / nonce / tag / salt | 48 / 12 / 16 / 32 |

## Status
All numbers above were produced by `cargo bench --workspace` on the environment
recorded in this file (raw log `target/bench-run.txt`). Rerunning on a
different machine will produce different numbers; do not treat these as a
portable performance claim.

## Measurement limitations
- Single machine, single run: Criterion medians are not portable across CPUs,
  operating systems, or container runtimes.
- Container runs are virtualized (Docker Desktop on WSL2) and produce
  different absolute values than host runs; compare results only within one
  recorded run, never across environments.
- The 100 MiB envelope benches collect 10 samples, so their confidence
  intervals are wider than the 100-sample benches.
- Wall-clock timing includes allocator, scheduler and OS noise; no CPU
  pinning or frequency scaling control was applied.
- Numbers are for the optimized `bench` profile; debug builds are not
  representative.
- No statistical comparison between KEMVYRA versions is made here; Criterion
  saves baselines under `target/criterion/` for that purpose.
