# KEMVYRA CLI reference

`kemvyra` is the command-line front end for the KEMVYRA toolkit. It performs
key generation, `.kvy` envelope encryption/decryption, ML-DSA-65 signatures,
header inspection and in-process microbenchmarks.

Global flags accepted by every subcommand:

| Flag | Effect |
|------|--------|
| `--json` | Emit one JSON object on stdout |
| `-q`, `--quiet` | Suppress informational text (errors still go to stderr) |

Next to `--json` failures, the process exits nonzero and prints
`{"ok":false,"error":{"code":"<stable_code>","message":"..."}}`. The
`code` is the stable string taxonomy from `kemvyra_core::Error::code()`
(for example `already_exists`, `authentication_failed`, `invalid_key`); the
process exit code is the numeric value in the table at the end of this file.

## version

```text
kemvyra version [--json]
```

Human output lists the version, envelope format version and the algorithm
implementers. JSON:

```json
{"name":"kemvyra","version":"0.1.0","format_version":1,"profile":"release"}
```

## keygen

```text
kemvyra keygen --out <dir> [--type kem|signing] [--mode auto|pqc|hybrid]
               [--password <pw>] [--force]
```

- `--type kem` (default): writes `kem.pub` / `kem.key`. With `--mode hybrid`
  (default) it also writes `x25519.pub` / `x25519.key`. `--mode pqc` writes only
  the ML-KEM pair.
- `--type signing`: writes `signing.pub` / `signing.key` (ML-DSA-65).
- `--password` or `KEMVYRA_PASSWORD` protects secret key files with Argon2id +
  AES-256-GCM. Without a password, `keygen` warns on stderr.
- Existing files abort with exit 7 unless `--force`.

JSON:

```json
{
  "ok": true,
  "type": "kem",
  "mode": "hybrid",
  "files": [
    {"kind":"ml-kem-768-public","path":"keys\\kem.pub","fingerprint":"…","secret":false},
    {"kind":"ml-kem-768-secret","path":"keys\\kem.key","secret":true,"protected":true}
  ]
}
```

`fingerprint` is the first 8 bytes of SHA-256 over the public key, hex encoded.

## encrypt

```text
kemvyra encrypt --input <file> --output <file.kvy> --kem-pub <file>
                [--x25519-pub <file>] [--mode auto|pqc|hybrid]
                [--chunk-size <bytes>] [--force]
```

- `--mode auto` picks hybrid when `--x25519-pub` is supplied, otherwise pqc.
- Hybrid envelopes require `--x25519-pub`; pqc rejects it.
- `--chunk-size` is the plaintext bytes per chunk, 4096 ..= 16777216, default
  1048576.
- The output is written to a temporary file in the destination directory and
  renamed only after the full envelope is flushed.

JSON:

```json
{"ok":true,"output":"secret.kvy","mode":"hybrid","chunk_count":2,"chunk_size":1048576,"header_len":1241}
```

## decrypt

```text
kemvyra decrypt --input <file.kvy> --output <file> --kem-key <file>
                [--x25519-key <file>] [--password <pw>] [--force]
```

The header decides the mode: pqc envelopes reject `--x25519-key`; hybrid
envelopes require it. Plaintext is written to a temporary file and renamed only
after every chunk and the final record authenticate, so a failed decryption
leaves nothing at `--output`.

JSON:

```json
{"ok":true,"output":"secret.txt","mode":"hybrid","chunks":2}
```

## sign

```text
kemvyra sign --input <file> --output <file.sig> --signing-key <file>
             [--password <pw>] [--force]
```

Produces a `KSIG` detached signature container (magic, version, algorithm,
signature, SHA-256 digest).

JSON:

```json
{"ok":true,"signature":"secret.sig","algorithm":"ML-DSA-65"}
```

## verify

```text
kemvyra verify --input <file> --signature <file.sig> --signing-pub <file>
```

A valid signature exits 0 and prints `signature valid` (or
`{"ok":true,"valid":true}`). An invalid signature prints `signature INVALID`
(or `{"ok":true,"valid":false,"reason":"signature mismatch"}`) and exits 1. A
malformed file returns the normal error path with exit 4.

## inspect

```text
kemvyra inspect --input <file>
```

Sniffs the magic: `KVY1` is a `.kvy` envelope, `KKEY` is a key file. Only the
header is read; content is not decrypted and not authenticated here.

Envelope JSON:

```json
{
  "ok": true, "type": "envelope", "version": 1, "mode": "hybrid",
  "chunk_count": 2, "chunk_size": 1048576, "kem_ciphertext_len": 1088,
  "ephemeral_public_len": 32, "salt_len": 32, "wrapped_fek_len": 48,
  "header_len": 1241
}
```

Key JSON:

```json
{
  "ok": true, "type": "key", "kind": "ml-kem-768-secret",
  "protection": "argon2id+aes-256-gcm", "payload_len": 80,
  "argon2": {"m_kib":19456,"t":2,"p":1}
}
```

## benchmark

```text
kemvyra benchmark [--large] [--json]
```

Runs an in-process wall-clock microbenchmark (not Criterion) so a build can be
sanity-checked without a separate harness. It covers ML-KEM keygen/encap/decap,
X25519 agreement, hybrid encap/decap, ML-DSA sign/verify, AES-256-GCM at
1 KiB / 1 MiB / 10 MiB, and envelope encrypt/decrypt at 1 MiB (pqc) and 10 MiB
(hybrid). `--large` adds the 100 MiB pqc envelope case.

Every number is measured at runtime on the current machine. Criterion benches
live in `benches/` and are the authoritative benchmark source; see
`BENCHMARKS.md`.

JSON:

```json
{"ok":true,"engine":"kemvyra-cli microbench","results":[{"name":"…","ops_per_sec":1234.5,"mib_per_sec":42.0,"notes":"…"}]}
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | generic/internal error; `verify` also uses 1 for an invalid signature |
| 3 | authentication failed |
| 4 | invalid format/key/ciphertext/version/algorithm |
| 5 | I/O error |
| 6 | key-protection failure |
| 7 | destination already exists |

## Environment

| Variable | Meaning |
|----------|---------|
| `KEMVYRA_PASSWORD` | Password for protected key files; `--password` overrides it |
| `RUST_BACKTRACE` | Standard Rust panic backtrace control (debug builds) |

## Examples

```powershell
# hybrid keypair, password from the environment
$env:KEMVYRA_PASSWORD = "correct horse battery staple"
kemvyra keygen --out keys --mode hybrid

# encrypt with both public keys
kemvyra encrypt --input report.pdf --output report.kvy `
  --kem-pub keys/kem.pub --x25519-pub keys/x25519.pub --json

# decrypt
kemvyra decrypt --input report.kvy --output report.out.pdf `
  --kem-key keys/kem.key --x25519-key keys/x25519.key

# sign and verify
kemvyra keygen --out keys --type signing
kemvyra sign --input report.pdf --output report.sig --signing-key keys/signing.key
kemvyra verify --input report.pdf --signature report.sig --signing-pub keys/signing.pub
```
