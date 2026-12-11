# kemvyra-cli

The `kemvyra` command-line interface for the
[KEMVYRA](https://github.com/BTF-Kabir-2020/KEMVYRA) post-quantum cryptography
toolkit.

Eight subcommands: `version`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`,
`inspect`, `benchmark`. Every command supports `--json` for machine-readable
output and `--quiet` to suppress informational text. Errors still go to stderr.

## Install

From the workspace:

```text
cargo build --release -p kemvyra-cli
```

The binary is `target/release/kemvyra`.

## Usage

```text
kemvyra keygen --type kem --mode hybrid --out keys --password "$env:KEMVYRA_PASSWORD"
kemvyra encrypt --input secret.txt --output secret.kvy --kem-pub keys/kem.pub --x25519-pub keys/x25519.pub
kemvyra decrypt --input secret.kvy --output secret.txt --kem-key keys/kem.key --x25519-key keys/x25519.key
kemvyra inspect --input secret.kvy
kemvyra sign --input secret.txt --output secret.sig --signing-key keys/signing.key
kemvyra verify --input secret.txt --signature secret.sig --signing-pub keys/signing.pub
kemvyra benchmark
```

For signing keys, use `keygen --type signing`; for pqc-only KEM keys use
`--mode pqc` (no X25519 key is written).

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | success |
| 1 | generic/internal error, or signature invalid (`verify` prints `valid: false`) |
| 3 | authentication failed (wrong key or password, tampered data) |
| 4 | invalid format, key, ciphertext or unsupported version/algorithm |
| 5 | I/O error |
| 6 | key-protection failure (e.g. empty password) |
| 7 | output already exists (use `--force`) |

## Secrets

- `--password` or the `KEMVYRA_PASSWORD` environment variable unlocks protected
  key files. Prefer the environment variable to keep the password out of shell
  history.
- Secrets are never printed. `keygen` warns on stderr when secret keys are
  written without password protection.

## JSON output

Every command emits one JSON object on stdout with `"ok": true` or
`"ok": false` plus an `error` object. See `docs/CLI.md` for the exact shapes.

## Security notes

- `inspect` reads headers only; it does not decrypt or authenticate content.
- Encryption and decryption write to a temporary file and rename atomically, so
  a failed operation never leaves partial output at the destination.
- Not CMVP-validated. See `SECURITY.md`.

License: MIT OR Apache-2.0.
