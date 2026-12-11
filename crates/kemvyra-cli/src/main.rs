//! KEMVYRA command-line interface.
//!
//! Commands: `version`, `keygen`, `encrypt`, `decrypt`, `sign`, `verify`,
//! `inspect`, `benchmark`. Every command supports `--json` for machine-readable
//! output. Exit codes are documented in `docs/CLI.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bench;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use kemvyra_core::{EnvelopeConfig, Error, KeyKind, Mode, Result};
use kemvyra_encryption::{
    decrypt_file, encrypt_file, inspect_file, IdentitySecret, RecipientPublic,
};
use kemvyra_keystore::{read_public, read_secret, write_public, write_secret};
use kemvyra_signatures::{file as sigfile, SigningKeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Post-quantum cryptography toolkit.
#[derive(Debug, Parser)]
#[command(name = "kemvyra", version, about, long_about = None)]
struct Cli {
    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Suppress informational output (errors still go to stderr).
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print version and format information.
    Version,
    /// Generate a KEM or signing keypair.
    Keygen(KeygenArgs),
    /// Encrypt a file into a `.kvy` envelope.
    Encrypt(EncryptArgs),
    /// Decrypt a `.kvy` envelope.
    Decrypt(DecryptArgs),
    /// Sign a file with ML-DSA-65.
    Sign(SignArgs),
    /// Verify a detached ML-DSA-65 signature.
    Verify(VerifyArgs),
    /// Inspect a `.kvy` envelope or a key file header.
    Inspect(InspectArgs),
    /// Run in-process microbenchmarks.
    Benchmark(BenchArgs),
}

/// Keypair type for `keygen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KeyType {
    /// ML-KEM-768 (and X25519 for hybrid mode).
    Kem,
    /// ML-DSA-65.
    Signing,
}

/// Envelope mode selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    /// Infer from the supplied key material.
    Auto,
    /// ML-KEM-768 only.
    Pqc,
    /// X25519 + ML-KEM-768 hybrid.
    Hybrid,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Keypair type.
    #[arg(long = "type", value_enum, default_value_t = KeyType::Kem)]
    key_type: KeyType,
    /// KEM mode (ignored for signing keys).
    #[arg(long, value_enum, default_value_t = ModeArg::Hybrid)]
    mode: ModeArg,
    /// Output directory.
    #[arg(short, long)]
    out: PathBuf,
    /// Password for secret-key protection (or set `KEMVYRA_PASSWORD`).
    #[arg(long)]
    password: Option<String>,
    /// Overwrite existing files.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct EncryptArgs {
    /// Plaintext input file.
    #[arg(short, long)]
    input: PathBuf,
    /// Envelope output file (typically `.kvy`).
    #[arg(short, long)]
    output: PathBuf,
    /// Envelope mode; `auto` picks hybrid when an X25519 key is supplied.
    #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
    mode: ModeArg,
    /// Recipient ML-KEM-768 public key file.
    #[arg(long)]
    kem_pub: PathBuf,
    /// Recipient X25519 public key file (hybrid mode).
    #[arg(long)]
    x25519_pub: Option<PathBuf>,
    /// Plaintext bytes per chunk.
    #[arg(long, default_value_t = kemvyra_core::DEFAULT_CHUNK_SIZE)]
    chunk_size: usize,
    /// Overwrite an existing output file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct DecryptArgs {
    /// Envelope input file.
    #[arg(short, long)]
    input: PathBuf,
    /// Plaintext output file.
    #[arg(short, long)]
    output: PathBuf,
    /// Recipient ML-KEM-768 secret key file.
    #[arg(long)]
    kem_key: PathBuf,
    /// Recipient X25519 secret key file (hybrid envelopes).
    #[arg(long)]
    x25519_key: Option<PathBuf>,
    /// Password for protected key files (or set `KEMVYRA_PASSWORD`).
    #[arg(long)]
    password: Option<String>,
    /// Overwrite an existing output file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct SignArgs {
    /// File to sign.
    #[arg(short, long)]
    input: PathBuf,
    /// Signature output file.
    #[arg(short, long)]
    output: PathBuf,
    /// Signing secret key file.
    #[arg(long)]
    signing_key: PathBuf,
    /// Password for protected key files (or set `KEMVYRA_PASSWORD`).
    #[arg(long)]
    password: Option<String>,
    /// Overwrite an existing signature file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// File whose signature is checked.
    #[arg(short, long)]
    input: PathBuf,
    /// Detached signature file.
    #[arg(long)]
    signature: PathBuf,
    /// Signing public key file.
    #[arg(long)]
    signing_pub: PathBuf,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Envelope or key file to inspect.
    #[arg(short, long)]
    input: PathBuf,
}

#[derive(Debug, Args)]
struct BenchArgs {
    /// Include the 100 MiB envelope case.
    #[arg(long)]
    large: bool,
}

fn resolve_password(cli_value: Option<String>) -> Option<String> {
    cli_value
        .or_else(|| std::env::var("KEMVYRA_PASSWORD").ok())
        .filter(|p| !p.is_empty())
}

fn fingerprint(public: &[u8]) -> String {
    let digest = Sha256::digest(public);
    hex::encode(&digest[..8])
}

fn exit_code(err: &Error) -> u8 {
    match err {
        Error::AuthenticationFailed => 3,
        Error::KeyProtection => 6,
        Error::InvalidKey(_)
        | Error::InvalidCiphertext(_)
        | Error::InvalidFormat(_)
        | Error::UnsupportedVersion(_)
        | Error::UnsupportedAlgorithm(_) => 4,
        Error::AlreadyExists(_) => 7,
        Error::Io(_) => 5,
        _ => 1,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            if cli.json {
                let payload = json!({
                    "ok": false,
                    "error": { "code": err.code(), "message": err.to_string() }
                });
                println!("{payload}");
            }
            eprintln!("error: {err}");
            ExitCode::from(exit_code(&err))
        }
    }
}

fn run(cli: &Cli) -> Result<u8> {
    match &cli.command {
        Command::Version => {
            if cli.json {
                let value = json!({
                    "name": "kemvyra",
                    "version": kemvyra_core::VERSION,
                    "format_version": kemvyra_core::FORMAT_VERSION,
                    "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
                });
                println!("{value}");
            } else if !cli.quiet {
                println!("{}", kemvyra_core::version_string());
                println!("envelope format: v{}", kemvyra_core::FORMAT_VERSION);
                println!("ml-kem-768: FIPS 203 (RustCrypto ml-kem)");
                println!("ml-dsa-65: FIPS 204 (RustCrypto ml-dsa)");
                println!("x25519: RFC 7748 (x25519-dalek)");
                println!("aead: AES-256-GCM (SP 800-38D)");
                println!("kdf: HKDF-SHA-256 (RFC 5869)");
                println!("kek: Argon2id (RFC 9106)");
            }
            Ok(0)
        }
        Command::Keygen(args) => cmd_keygen(cli, args),
        Command::Encrypt(args) => cmd_encrypt(cli, args),
        Command::Decrypt(args) => cmd_decrypt(cli, args),
        Command::Sign(args) => cmd_sign(cli, args),
        Command::Verify(args) => cmd_verify(cli, args),
        Command::Inspect(args) => cmd_inspect(cli, args),
        Command::Benchmark(args) => {
            bench::run(cli.json, cli.quiet, args.large)?;
            Ok(0)
        }
    }
}

/// One keypair's public/secret material and its file kinds.
#[derive(Clone, Copy)]
struct KeyMaterial<'a> {
    public_kind: KeyKind,
    public: &'a [u8],
    secret_kind: KeyKind,
    secret: &'a [u8],
}

fn write_pair(
    dir: &Path,
    prefix: &str,
    keys: KeyMaterial<'_>,
    password: Option<&str>,
    force: bool,
    written: &mut Vec<Value>,
) -> Result<()> {
    let public_path = dir.join(format!("{prefix}.pub"));
    let secret_path = dir.join(format!("{prefix}.key"));
    if !force {
        for path in [&public_path, &secret_path] {
            if path.exists() {
                return Err(Error::AlreadyExists(path.display().to_string()));
            }
        }
    }
    write_public(&public_path, keys.public_kind, keys.public)?;
    write_secret(&secret_path, keys.secret_kind, keys.secret, password)?;
    written.push(json!({
        "kind": keys.public_kind.to_string(),
        "path": public_path.display().to_string(),
        "fingerprint": fingerprint(keys.public),
        "secret": false,
    }));
    written.push(json!({
        "kind": keys.secret_kind.to_string(),
        "path": secret_path.display().to_string(),
        "secret": true,
        "protected": password.is_some(),
    }));
    Ok(())
}

fn cmd_keygen(cli: &Cli, args: &KeygenArgs) -> Result<u8> {
    std::fs::create_dir_all(&args.out)?;
    let password = resolve_password(args.password.clone());
    let mut written = Vec::new();
    match args.key_type {
        KeyType::Kem => match args.mode {
            ModeArg::Pqc => {
                let keys = kemvyra_kem::kem_keygen();
                write_pair(
                    &args.out,
                    "kem",
                    KeyMaterial {
                        public_kind: KeyKind::KemEncapsulation,
                        public: &keys.public,
                        secret_kind: KeyKind::KemDecapsulation,
                        secret: &keys.secret,
                    },
                    password.as_deref(),
                    args.force,
                    &mut written,
                )?;
            }
            ModeArg::Hybrid | ModeArg::Auto => {
                let keys = kemvyra_kem::hybrid_keygen();
                write_pair(
                    &args.out,
                    "kem",
                    KeyMaterial {
                        public_kind: KeyKind::KemEncapsulation,
                        public: &keys.kem_public,
                        secret_kind: KeyKind::KemDecapsulation,
                        secret: &keys.kem_secret,
                    },
                    password.as_deref(),
                    args.force,
                    &mut written,
                )?;
                write_pair(
                    &args.out,
                    "x25519",
                    KeyMaterial {
                        public_kind: KeyKind::X25519Public,
                        public: &keys.x25519_public,
                        secret_kind: KeyKind::X25519Secret,
                        secret: &keys.x25519_secret,
                    },
                    password.as_deref(),
                    args.force,
                    &mut written,
                )?;
            }
        },
        KeyType::Signing => {
            let SigningKeyPair { public, secret } = kemvyra_signatures::keygen();
            write_pair(
                &args.out,
                "signing",
                KeyMaterial {
                    public_kind: KeyKind::SigningPublic,
                    public: &public,
                    secret_kind: KeyKind::SigningSecret,
                    secret: &secret,
                },
                password.as_deref(),
                args.force,
                &mut written,
            )?;
        }
    }

    if password.is_none() && !cli.quiet {
        eprintln!("warning: secret keys written without password protection");
    }
    if cli.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "type": format!("{:?}", args.key_type).to_lowercase(),
                "mode": format!("{:?}", args.mode).to_lowercase(),
                "files": written,
            })
        );
    } else if !cli.quiet {
        for entry in &written {
            let kind = entry["kind"].as_str().unwrap_or("key");
            let path = entry["path"].as_str().unwrap_or("");
            println!("{kind:<24} {path}");
        }
    }
    Ok(0)
}

fn mode_from_arg(mode: ModeArg, x25519: bool) -> Mode {
    match mode {
        ModeArg::Pqc => Mode::Pqc,
        ModeArg::Hybrid => Mode::Hybrid,
        ModeArg::Auto => {
            if x25519 {
                Mode::Hybrid
            } else {
                Mode::Pqc
            }
        }
    }
}

fn cmd_encrypt(cli: &Cli, args: &EncryptArgs) -> Result<u8> {
    let (kind, kem_public) = read_public(&args.kem_pub)?;
    if kind != KeyKind::KemEncapsulation {
        return Err(Error::InvalidKey(format!(
            "{} is {kind}, expected ml-kem-768-public",
            args.kem_pub.display()
        )));
    }
    let mode = mode_from_arg(args.mode, args.x25519_pub.is_some());
    let x25519_public = match (&args.x25519_pub, mode) {
        (Some(path), Mode::Hybrid) => {
            let (kind, bytes) = read_public(path)?;
            if kind != KeyKind::X25519Public {
                return Err(Error::InvalidKey(format!(
                    "{} is {kind}, expected x25519-public",
                    path.display()
                )));
            }
            bytes
        }
        (Some(_), Mode::Pqc) => {
            return Err(Error::InvalidKey(
                "pqc mode does not use --x25519-pub".into(),
            ))
        }
        (None, Mode::Hybrid) => {
            return Err(Error::InvalidKey(
                "hybrid mode requires --x25519-pub".into(),
            ))
        }
        (None, Mode::Pqc) => Vec::new(),
    };
    let recipient = RecipientPublic::new(mode, kem_public, x25519_public)?;
    let config = EnvelopeConfig::new(args.chunk_size)?;
    let info = encrypt_file(&args.input, &args.output, &recipient, config, args.force)?;
    if cli.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "output": args.output.display().to_string(),
                "mode": mode.to_string(),
                "chunk_count": info.chunk_count,
                "chunk_size": info.chunk_size,
                "header_len": info.header_len,
            })
        );
    } else if !cli.quiet {
        println!("output      {}", args.output.display());
        println!("mode        {mode}");
        println!("chunks      {}", info.chunk_count);
        println!("chunk size  {}", info.chunk_size);
        println!("header      {} bytes", info.header_len);
    }
    Ok(0)
}

fn cmd_decrypt(cli: &Cli, args: &DecryptArgs) -> Result<u8> {
    let info = inspect_file(&args.input)?;
    let password = resolve_password(args.password.clone());
    let (kind, kem_secret) = read_secret(&args.kem_key, password.as_deref())?;
    if kind != KeyKind::KemDecapsulation {
        return Err(Error::InvalidKey(format!(
            "{} is {kind}, expected ml-kem-768-secret",
            args.kem_key.display()
        )));
    }
    let x25519_secret = match info.mode {
        Mode::Pqc => {
            if args.x25519_key.is_some() {
                return Err(Error::InvalidKey(
                    "pqc envelope does not use --x25519-key".into(),
                ));
            }
            Zeroizing::new(Vec::new())
        }
        Mode::Hybrid => {
            let path = args
                .x25519_key
                .as_ref()
                .ok_or_else(|| Error::InvalidKey("hybrid envelope requires --x25519-key".into()))?;
            let (kind, bytes) = read_secret(path, password.as_deref())?;
            if kind != KeyKind::X25519Secret {
                return Err(Error::InvalidKey(format!(
                    "{} is {kind}, expected x25519-secret",
                    path.display()
                )));
            }
            bytes
        }
    };
    let identity = IdentitySecret::new(info.mode, kem_secret, x25519_secret)?;
    let written = decrypt_file(&args.input, &args.output, &identity, args.force)?;
    if cli.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "output": args.output.display().to_string(),
                "mode": info.mode.to_string(),
                "chunks": written.chunk_count,
            })
        );
    } else if !cli.quiet {
        println!("output      {}", args.output.display());
        println!("mode        {}", info.mode);
        println!("chunks      {}", written.chunk_count);
    }
    Ok(0)
}

fn cmd_sign(cli: &Cli, args: &SignArgs) -> Result<u8> {
    let password = resolve_password(args.password.clone());
    let (kind, secret) = read_secret(&args.signing_key, password.as_deref())?;
    if kind != KeyKind::SigningSecret {
        return Err(Error::InvalidKey(format!(
            "{} is {kind}, expected ml-dsa-65-secret",
            args.signing_key.display()
        )));
    }
    sigfile::sign_file(&args.input, &args.output, &secret, args.force)?;
    if cli.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "signature": args.output.display().to_string(),
                "algorithm": "ML-DSA-65",
            })
        );
    } else if !cli.quiet {
        println!("signature   {}", args.output.display());
        println!("algorithm   ML-DSA-65");
    }
    Ok(0)
}

fn cmd_verify(cli: &Cli, args: &VerifyArgs) -> Result<u8> {
    let (kind, public) = read_public(&args.signing_pub)?;
    if kind != KeyKind::SigningPublic {
        return Err(Error::InvalidKey(format!(
            "{} is {kind}, expected ml-dsa-65-public",
            args.signing_pub.display()
        )));
    }
    match sigfile::verify_file(&args.input, &args.signature, &public) {
        Ok(()) => {
            if cli.json {
                println!("{}", json!({ "ok": true, "valid": true }));
            } else if !cli.quiet {
                println!("signature valid");
            }
            Ok(0)
        }
        Err(Error::AuthenticationFailed) => {
            if cli.json {
                println!(
                    "{}",
                    json!({ "ok": true, "valid": false, "reason": "signature mismatch" })
                );
            } else if !cli.quiet {
                println!("signature INVALID");
            }
            Ok(1)
        }
        Err(err) => Err(err),
    }
}

fn cmd_inspect(cli: &Cli, args: &InspectArgs) -> Result<u8> {
    let mut header = [0u8; 4];
    {
        use std::io::Read;
        let mut file = std::fs::File::open(&args.input)?;
        file.read_exact(&mut header)
            .map_err(|_| Error::InvalidFormat("file is too short to identify".into()))?;
    }
    match &header {
        b"KVY1" => {
            let info = inspect_file(&args.input)?;
            if cli.json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "type": "envelope",
                        "version": info.version,
                        "mode": info.mode.to_string(),
                        "chunk_count": info.chunk_count,
                        "chunk_size": info.chunk_size,
                        "kem_ciphertext_len": info.kem_ciphertext_len,
                        "ephemeral_public_len": info.ephemeral_public_len,
                        "salt_len": info.salt_len,
                        "wrapped_fek_len": info.wrapped_fek_len,
                        "header_len": info.header_len,
                    })
                );
            } else if !cli.quiet {
                println!("type                envelope (.kvy)");
                println!("format version      {}", info.version);
                println!("mode                {}", info.mode);
                println!("chunks              {}", info.chunk_count);
                println!("chunk size          {}", info.chunk_size);
                println!("kem ciphertext      {} bytes", info.kem_ciphertext_len);
                println!("ephemeral key       {} bytes", info.ephemeral_public_len);
                println!("salt                {} bytes", info.salt_len);
                println!("wrapped FEK         {} bytes", info.wrapped_fek_len);
                println!("header              {} bytes", info.header_len);
            }
        }
        b"KKEY" => {
            let info = kemvyra_keystore::inspect(&args.input)?;
            if cli.json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "type": "key",
                        "kind": info.kind.to_string(),
                        "protection": match info.protection {
                            kemvyra_keystore::Protection::None => "none",
                            kemvyra_keystore::Protection::Argon2id => "argon2id+aes-256-gcm",
                        },
                        "payload_len": info.payload_len,
                        "argon2": info.argon2.map(|p| json!({
                            "m_kib": p.m_kib, "t": p.t, "p": p.p
                        })),
                    })
                );
            } else if !cli.quiet {
                println!("type                key file");
                println!("kind                {}", info.kind);
                println!(
                    "protection          {}",
                    match info.protection {
                        kemvyra_keystore::Protection::None => "none",
                        kemvyra_keystore::Protection::Argon2id => "argon2id + aes-256-gcm",
                    }
                );
                println!("payload             {} bytes", info.payload_len);
                if let Some(params) = info.argon2 {
                    println!(
                        "argon2id            m={} KiB t={} p={}",
                        params.m_kib, params.t, params.p
                    );
                }
            }
        }
        _ => {
            return Err(Error::InvalidFormat(
                "unrecognized file magic (expected KVY1 or KKEY)".into(),
            ))
        }
    }
    Ok(0)
}
