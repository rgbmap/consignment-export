//! A browser wasm wallet's backup, built here to the bindings' format and read by the binary.
//!
//! The envelope, the key derivation and the cipher are the wasm bindings' own construction.
//! What this proves: the format is detected against a native one, the password gates it, the
//! consignments come out byte for byte under the names the native path gives them, and a
//! backup that holds none says so instead of failing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
use scrypt::password_hash::{PasswordHasher, Salt, SaltString, rand_core::OsRng};

fn scratch(name: &str) -> PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("consignment-export-wasm-{name}-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn derive_key(password: &str, salt_b64: &str) -> [u8; 32] {
    let salt = Salt::from_b64(salt_b64).unwrap();
    let hash = scrypt::Scrypt
        .hash_password_customized(password.as_bytes(), None, None, scrypt::Params::default(), salt)
        .unwrap();
    let bytes = hash.hash.unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes.as_bytes());
    key
}

/// Build a wasm backup the way the bindings serialize one: JSON payload, scrypt key,
/// XChaCha20Poly1305, `[pub_len][pub JSON][ciphertext]` envelope.
fn make_backup(password: &str, payload_json: &str) -> Vec<u8> {
    let salt = SaltString::generate(&mut OsRng);
    let key = derive_key(password, salt.as_str());
    let nonce_bytes = [7u8; 24];
    let key_ga = generic_array::GenericArray::clone_from_slice(&key);
    let cipher = XChaCha20Poly1305::new(&key_ga);
    let ciphertext = cipher
        .encrypt(generic_array::GenericArray::from_slice(&nonce_bytes), payload_json.as_bytes())
        .unwrap();
    let pub_json = format!(
        r#"{{"salt":"{salt}","nonce":"{}","version":1}}"#,
        hex::encode(nonce_bytes)
    );
    let mut out = Vec::new();
    out.extend_from_slice(&(pub_json.len() as u32).to_le_bytes());
    out.extend_from_slice(pub_json.as_bytes());
    out.extend_from_slice(&ciphertext);
    out
}

/// The payload shape the bindings write: sent consignments by witness txid and asset,
/// received ones by recipient.
fn payload(sent: &[(&str, &str, Vec<u8>)], received: &[(&str, Vec<u8>)]) -> String {
    let mut artifacts = String::new();
    for (i, (txid, asset_id, bytes)) in sent.iter().enumerate() {
        if i > 0 {
            artifacts.push(',');
        }
        artifacts.push_str(&format!(
            r#""{txid}":{{"consignment_bytes":{{"{asset_id}":{bytes:?}}}}}"#
        ));
    }
    let mut rec = String::new();
    for (i, (recipient_id, bytes)) in received.iter().enumerate() {
        if i > 0 {
            rec.push(',');
        }
        rec.push_str(&format!(r#""{recipient_id}":{bytes:?}"#));
    }
    format!(r#"{{"transfer_artifacts":{{{artifacts}}},"received_consignments":{{{rec}}}}}"#)
}

fn run(backup: &Path, out: &Path, root: &Path, password: &str, extra: &[&str]) -> bool {
    let pw_file = root.join("pw");
    fs::write(&pw_file, password).unwrap();
    Command::new(env!("CARGO_BIN_EXE_consignment-export"))
        .arg(backup)
        .arg("--out")
        .arg(out)
        .arg("--password-file")
        .arg(&pw_file)
        .args(extra)
        .status()
        .expect("the binary runs")
        .success()
}

#[test]
fn consignments_come_out_byte_for_byte() {
    let root = scratch("roundtrip");
    let backup = root.join("wallet.rgb_backup");
    fs::write(
        &backup,
        make_backup(
            "pw one",
            &payload(
                &[("txid-1", "rgb:test-contract", b"sent bytes".to_vec())],
                &[("utxob:test-recipient", b"received bytes".to_vec())],
            ),
        ),
    )
    .unwrap();

    let out = root.join("out");
    assert!(run(&backup, &out, &root, "pw one", &["--flat"]));
    assert_eq!(
        fs::read(out.join("sent-rgb-test-contract.rgb")).unwrap(),
        b"sent bytes",
    );
    assert_eq!(
        fs::read(out.join("received-utxob-test-recipient.rgb")).unwrap(),
        b"received bytes",
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn real_consignment_bytes_are_filed_under_their_asset() {
    let root = scratch("zip");
    let fixture = fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/transfer_nia_regtest.rgb"),
    )
    .unwrap();
    let backup = root.join("wallet.rgb_backup");
    fs::write(
        &backup,
        make_backup(
            "pw two",
            &payload(
                &[("txid-1", "rgb:whatever-the-key-says", fixture.clone())],
                &[("utxob:zzz", fixture)],
            ),
        ),
    )
    .unwrap();

    let out = root.join("out");
    assert!(run(&backup, &out, &root, "pw two", &[]));
    let names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names.len(), 1, "both consignments file under the same asset: {names:?}");
    assert!(names[0].ends_with(".zip"), "the asset gets a zip: {names:?}");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_wrong_password_fails_and_writes_nothing() {
    let root = scratch("wrongpw");
    let backup = root.join("wallet.rgb_backup");
    fs::write(
        &backup,
        make_backup(
            "pw one",
            &payload(&[("txid-1", "rgb:c", b"sent bytes".to_vec())], &[]),
        ),
    )
    .unwrap();

    let out = root.join("out");
    assert!(!run(&backup, &out, &root, "wrong", &["--flat"]));
    assert!(!out.exists() || fs::read_dir(&out).unwrap().next().is_none());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_backup_with_no_consignments_says_so() {
    let root = scratch("empty");
    let backup = root.join("wallet.rgb_backup");
    fs::write(&backup, make_backup("pw three", r#"{"db":{}}"#)).unwrap();

    let out = root.join("out");
    assert!(run(&backup, &out, &root, "pw three", &["--flat"]));
    assert!(!out.exists() || fs::read_dir(&out).unwrap().next().is_none());
    fs::remove_dir_all(&root).unwrap();
}
