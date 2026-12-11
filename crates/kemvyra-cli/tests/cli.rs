//! End-to-end process tests for the `kemvyra` binary.
//!
//! These spawn the real executable and assert on stdout JSON and exit codes.
//! They do not touch the network or any path outside their own temp directory.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kemvyra"))
}

fn run(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(dir.path())
        .env_remove("KEMVYRA_PASSWORD")
        .output()
        .expect("spawn kemvyra")
}

fn stdout_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON: {e}\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exited normally")
}

fn keygen_hybrid(dir: &TempDir, password: Option<&str>) {
    let mut args = vec!["keygen", "--out", "keys", "--mode", "hybrid", "--json"];
    if let Some(pw) = password {
        args.extend_from_slice(&["--password", pw]);
    }
    let out = run(dir, &args);
    assert_eq!(
        code(&out),
        0,
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_file(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).expect("write fixture");
    path
}

fn p(dir: &Path) -> String {
    dir.to_string_lossy().into_owned()
}

#[test]
fn version_json_reports_format_and_version() {
    let dir = TempDir::new().unwrap();
    let out = run(&dir, &["version", "--json"]);
    assert_eq!(code(&out), 0);
    let value = stdout_json(&out);
    assert_eq!(value["name"].as_str(), Some("kemvyra"));
    assert_eq!(value["format_version"].as_u64(), Some(1));
    assert!(value["version"].is_string());
}

#[test]
fn hybrid_encrypt_decrypt_roundtrip() {
    let dir = TempDir::new().unwrap();
    keygen_hybrid(&dir, None);
    let keys = dir.path().join("keys");
    let plaintext = vec![0x42u8; 10_000];
    write_file(&dir, "input.bin", &plaintext);

    let out = run(
        &dir,
        &[
            "encrypt",
            "--input",
            "input.bin",
            "--output",
            "input.kvy",
            "--kem-pub",
            &p(&keys.join("kem.pub")),
            "--x25519-pub",
            &p(&keys.join("x25519.pub")),
            "--json",
        ],
    );
    assert_eq!(
        code(&out),
        0,
        "encrypt: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value = stdout_json(&out);
    assert_eq!(value["ok"].as_bool(), Some(true));
    assert_eq!(value["mode"].as_str(), Some("hybrid"));
    assert!(value["chunk_count"].as_u64().unwrap() >= 1);

    let out = run(
        &dir,
        &[
            "decrypt",
            "--input",
            "input.kvy",
            "--output",
            "output.bin",
            "--kem-key",
            &p(&keys.join("kem.key")),
            "--x25519-key",
            &p(&keys.join("x25519.key")),
            "--json",
        ],
    );
    assert_eq!(
        code(&out),
        0,
        "decrypt: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(dir.path().join("output.bin")).unwrap(),
        plaintext
    );
}

#[test]
fn pqc_encrypt_decrypt_with_protected_keys() {
    let dir = TempDir::new().unwrap();
    let out = run(
        &dir,
        &[
            "keygen",
            "--out",
            "keys",
            "--mode",
            "pqc",
            "--password",
            "correct horse",
            "--json",
        ],
    );
    assert_eq!(code(&out), 0);
    let keys = dir.path().join("keys");
    assert!(
        !keys.join("x25519.pub").exists(),
        "pqc keygen must not write x25519 keys"
    );

    write_file(&dir, "msg.txt", b"post-quantum payload");
    let out = run(
        &dir,
        &[
            "encrypt",
            "--input",
            "msg.txt",
            "--output",
            "msg.kvy",
            "--kem-pub",
            &p(&keys.join("kem.pub")),
            "--json",
        ],
    );
    assert_eq!(code(&out), 0);
    assert_eq!(stdout_json(&out)["mode"].as_str(), Some("pqc"));

    let out = run(
        &dir,
        &[
            "decrypt",
            "--input",
            "msg.kvy",
            "--output",
            "msg.out",
            "--kem-key",
            &p(&keys.join("kem.key")),
            "--password",
            "correct horse",
            "--json",
        ],
    );
    assert_eq!(
        code(&out),
        0,
        "decrypt: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run(
        &dir,
        &[
            "decrypt",
            "--input",
            "msg.kvy",
            "--output",
            "msg.bad",
            "--kem-key",
            &p(&keys.join("kem.key")),
            "--password",
            "wrong",
            "--json",
        ],
    );
    assert_eq!(code(&out), 3, "wrong password must be an auth failure");
    assert!(!dir.path().join("msg.bad").exists());
}

#[test]
fn sign_verify_and_tamper() {
    let dir = TempDir::new().unwrap();
    let out = run(
        &dir,
        &["keygen", "--out", "keys", "--type", "signing", "--json"],
    );
    assert_eq!(
        code(&out),
        0,
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let keys = dir.path().join("keys");
    write_file(&dir, "doc.txt", b"signed document");

    let out = run(
        &dir,
        &[
            "sign",
            "--input",
            "doc.txt",
            "--output",
            "doc.sig",
            "--signing-key",
            &p(&keys.join("signing.key")),
            "--json",
        ],
    );
    assert_eq!(code(&out), 0);
    assert_eq!(stdout_json(&out)["algorithm"].as_str(), Some("ML-DSA-65"));

    let out = run(
        &dir,
        &[
            "verify",
            "--input",
            "doc.txt",
            "--signature",
            "doc.sig",
            "--signing-pub",
            &p(&keys.join("signing.pub")),
            "--json",
        ],
    );
    assert_eq!(code(&out), 0);
    assert_eq!(stdout_json(&out)["valid"].as_bool(), Some(true));

    write_file(&dir, "doc.txt", b"signed documenT");
    let out = run(
        &dir,
        &[
            "verify",
            "--input",
            "doc.txt",
            "--signature",
            "doc.sig",
            "--signing-pub",
            &p(&keys.join("signing.pub")),
            "--json",
        ],
    );
    assert_eq!(code(&out), 1);
    assert_eq!(stdout_json(&out)["valid"].as_bool(), Some(false));
}

#[test]
fn inspect_distinguishes_envelope_and_key() {
    let dir = TempDir::new().unwrap();
    keygen_hybrid(&dir, None);
    let keys = dir.path().join("keys");
    write_file(&dir, "payload.bin", b"inspect me");
    let out = run(
        &dir,
        &[
            "encrypt",
            "--input",
            "payload.bin",
            "--output",
            "payload.kvy",
            "--kem-pub",
            &p(&keys.join("kem.pub")),
            "--x25519-pub",
            &p(&keys.join("x25519.pub")),
            "--json",
        ],
    );
    assert_eq!(code(&out), 0);

    let out = run(&dir, &["inspect", "--input", "payload.kvy", "--json"]);
    assert_eq!(code(&out), 0);
    let value = stdout_json(&out);
    assert_eq!(value["type"].as_str(), Some("envelope"));
    assert_eq!(value["mode"].as_str(), Some("hybrid"));
    assert_eq!(value["kem_ciphertext_len"].as_u64(), Some(1088));
    assert_eq!(value["ephemeral_public_len"].as_u64(), Some(32));

    let out = run(
        &dir,
        &["inspect", "--input", &p(&keys.join("kem.pub")), "--json"],
    );
    assert_eq!(code(&out), 0);
    let value = stdout_json(&out);
    assert_eq!(value["type"].as_str(), Some("key"));
    assert_eq!(value["kind"].as_str(), Some("ml-kem-768-public"));
}

#[test]
fn refuses_overwrite_without_force() {
    let dir = TempDir::new().unwrap();
    keygen_hybrid(&dir, None);
    let keys = dir.path().join("keys");
    write_file(&dir, "a.bin", b"one");

    let encrypt = || {
        run(
            &dir,
            &[
                "encrypt",
                "--input",
                "a.bin",
                "--output",
                "a.kvy",
                "--kem-pub",
                &p(&keys.join("kem.pub")),
                "--x25519-pub",
                &p(&keys.join("x25519.pub")),
                "--json",
            ],
        )
    };
    assert_eq!(code(&encrypt()), 0);
    let out = encrypt();
    assert_eq!(code(&out), 7, "second write must be refused with exit 7");
    assert_eq!(
        stdout_json(&out)["error"]["code"].as_str(),
        Some("already_exists")
    );
}

#[test]
fn rejects_hybrid_without_x25519_key() {
    let dir = TempDir::new().unwrap();
    keygen_hybrid(&dir, None);
    let keys = dir.path().join("keys");
    write_file(&dir, "a.bin", b"one");
    let out = run(
        &dir,
        &[
            "encrypt",
            "--input",
            "a.bin",
            "--output",
            "a.kvy",
            "--mode",
            "hybrid",
            "--kem-pub",
            &p(&keys.join("kem.pub")),
            "--json",
        ],
    );
    assert_eq!(
        code(&out),
        4,
        "missing x25519 key must be an invalid-key error"
    );
}

#[test]
fn missing_input_file_is_io_error() {
    let dir = TempDir::new().unwrap();
    let out = run(&dir, &["inspect", "--input", "nope.kvy", "--json"]);
    assert_eq!(code(&out), 5);
}
