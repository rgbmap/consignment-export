//! The whole path, with a real wallet and a real backup.
//!
//! The unit tests cover the scan on a directory built by hand. This one builds an actual
//! rgb-lib wallet, has rgb-lib encrypt it, and then runs the compiled binary against that
//! archive — so the part nothing else exercises, `restore_backup` on a file rgb-lib itself
//! produced, is exercised here.
//!
//! No network: the wallet is created offline and never syncs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rgb_lib::keys::{generate_keys, WitnessVersion};
use rgb_lib::wallet::{
    restore_backup, DatabaseType, RgbWalletOpsOffline, SinglesigKeys, Wallet, WalletData,
};
use rgb_lib::{AssetSchema, BitcoinNetwork};

fn scratch(name: &str) -> PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("consignment-export-it-{name}-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The wallet directory rgb-lib made: the single entry under the data directory, named after
/// the master fingerprint.
fn wallet_dir(data_dir: &Path) -> PathBuf {
    fs::read_dir(data_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("rgb-lib created no wallet directory")
}

#[test]
fn consignments_survive_a_backup_and_come_back_out() {
    let root = scratch("roundtrip");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet = Wallet::new(
        WalletData {
            data_dir: data_dir.to_str().unwrap().to_string(),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 5,
            // An empty list is rejected here; naming the three is what a wallet does anyway.
            supported_schemas: vec![AssetSchema::Nia, AssetSchema::Cfa, AssetSchema::Uda],
        },
        SinglesigKeys {
            account_xpub_vanilla: keys.account_xpub_vanilla.clone(),
            account_xpub_colored: keys.account_xpub_colored.clone(),
            vanilla_keychain: None,
            master_fingerprint: keys.master_fingerprint.clone(),
            mnemonic: Some(keys.mnemonic.clone()),
            witness_version: WitnessVersion::Taproot,
        },
    )
    .expect("a wallet can be created offline");

    // Stand in for consignments this wallet would hold after issuing, sending and receiving.
    // Their contents do not matter here; that they come back byte for byte does.
    let dir = wallet_dir(&data_dir);
    let assets = dir.join("assets");
    fs::create_dir_all(&assets).unwrap();
    fs::write(assets.join("rgb-contract-one"), b"contract bytes").unwrap();
    let sent = dir.join("transfers").join("42").join("rgb-contract-one");
    fs::create_dir_all(&sent).unwrap();
    fs::write(sent.join("consignment_out"), b"sent bytes").unwrap();
    let received = dir.join("transfers").join("utxob_zzz");
    fs::create_dir_all(&received).unwrap();
    fs::write(received.join("rcv_compose.rgbc"), b"received bytes").unwrap();
    fs::write(received.join("rcv_compose.valid.rgbc"), b"received bytes").unwrap();

    let backup = root.join("wallet.rgb_backup");
    let password = "correct horse battery staple";
    wallet
        .backup(backup.to_str().unwrap(), password)
        .expect("the wallet can back itself up");
    assert!(backup.is_file(), "no backup file was written");

    // rgb-lib reads its own archive back. This is the step the unit tests cannot reach.
    let restored = root.join("restored");
    fs::create_dir_all(&restored).unwrap();
    restore_backup(
        backup.to_str().unwrap(),
        password,
        restored.to_str().unwrap(),
    )
    .expect("the backup restores");

    // And the binary, run the way a user runs it.
    let out = root.join("out");
    let pw_file = root.join("pw");
    fs::write(&pw_file, password).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_consignment-export"))
        .arg(&backup)
        .arg("--out")
        .arg(&out)
        .arg("--password-file")
        .arg(&pw_file)
        .status()
        .expect("the binary runs");
    assert!(status.success(), "the binary failed");

    let mut names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "contract-rgb-contract-one.rgb",
            "received-utxob_zzz.rgb",
            "sent-rgb-contract-one.rgb",
        ],
        "one file per consignment, and the validated copy is not a second one",
    );
    assert_eq!(
        fs::read(out.join("sent-rgb-contract-one.rgb")).unwrap(),
        b"sent bytes",
        "consignments must come out byte for byte",
    );

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_wrong_password_fails_and_writes_nothing() {
    let root = scratch("wrongpw");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet = Wallet::new(
        WalletData {
            data_dir: data_dir.to_str().unwrap().to_string(),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 5,
            // An empty list is rejected here; naming the three is what a wallet does anyway.
            supported_schemas: vec![AssetSchema::Nia, AssetSchema::Cfa, AssetSchema::Uda],
        },
        SinglesigKeys {
            account_xpub_vanilla: keys.account_xpub_vanilla.clone(),
            account_xpub_colored: keys.account_xpub_colored.clone(),
            vanilla_keychain: None,
            master_fingerprint: keys.master_fingerprint.clone(),
            mnemonic: Some(keys.mnemonic.clone()),
            witness_version: WitnessVersion::Taproot,
        },
    )
    .unwrap();

    let backup = root.join("wallet.rgb_backup");
    wallet.backup(backup.to_str().unwrap(), "the real one").unwrap();

    let out = root.join("out");
    let pw_file = root.join("pw");
    fs::write(&pw_file, "not the real one").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_consignment-export"))
        .arg(&backup)
        .arg("--out")
        .arg(&out)
        .arg("--password-file")
        .arg(&pw_file)
        .status()
        .unwrap();
    assert!(!status.success(), "a wrong password must not look like success");
    assert!(!out.exists(), "nothing is written when the backup cannot be read");

    fs::remove_dir_all(&root).unwrap();
}

/// The default output: real consignments are parsed, filed under their asset, and packed into
/// one zip named after it.
#[test]
fn real_consignments_come_out_as_one_zip_per_asset() {
    let root = scratch("zip");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet = Wallet::new(
        WalletData {
            data_dir: data_dir.to_str().unwrap().to_string(),
            bitcoin_network: BitcoinNetwork::Regtest,
            database_type: DatabaseType::Sqlite,
            max_allocations_per_utxo: 5,
            supported_schemas: vec![AssetSchema::Nia, AssetSchema::Cfa, AssetSchema::Uda],
        },
        SinglesigKeys {
            account_xpub_vanilla: keys.account_xpub_vanilla.clone(),
            account_xpub_colored: keys.account_xpub_colored.clone(),
            vanilla_keychain: None,
            master_fingerprint: keys.master_fingerprint.clone(),
            mnemonic: Some(keys.mnemonic.clone()),
            witness_version: WitnessVersion::Taproot,
        },
    )
    .unwrap();

    // A real NIA consignment standing in all three roles. Its asset is "USD Tether" — the
    // zip's name must be that, not any id.
    let fixture = include_bytes!("fixtures/transfer_nia_regtest.rgb");
    let dir = wallet_dir(&data_dir);
    let assets = dir.join("assets");
    fs::create_dir_all(&assets).unwrap();
    fs::write(assets.join("rgb-one"), fixture).unwrap();
    let sent = dir.join("transfers").join("42").join("rgb-one");
    fs::create_dir_all(&sent).unwrap();
    fs::write(sent.join("consignment_out"), fixture).unwrap();
    let received = dir.join("transfers").join("utxob_zzz");
    fs::create_dir_all(&received).unwrap();
    fs::write(received.join("rcv_compose.rgbc"), fixture).unwrap();

    let backup = root.join("wallet.rgb_backup");
    let password = "correct horse battery staple";
    wallet.backup(backup.to_str().unwrap(), password).unwrap();

    let out = root.join("out");
    let pw_file = root.join("pw");
    fs::write(&pw_file, password).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_consignment-export"))
        .arg(&backup)
        .arg("--out")
        .arg(&out)
        .arg("--password-file")
        .arg(&pw_file)
        .status()
        .unwrap();
    assert!(status.success(), "the binary failed");

    let names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["USD Tether.zip"], "one package, named after the asset");

    // The zip holds the three consignments, bytes untouched. System `unzip` is part of the
    // deal being tested here: if it cannot read the archive, neither can a user's machine.
    let zip = out.join("USD Tether.zip");
    let listing = Command::new("unzip").arg("-l").arg(&zip).output().unwrap();
    assert!(listing.status.success(), "unzip rejects the archive");
    let listing = String::from_utf8_lossy(&listing.stdout);
    for entry in ["contract-rgb-one.rgb", "sent-rgb-one.rgb", "received-utxob_zzz.rgb"] {
        assert!(listing.contains(entry), "missing {entry} in:\n{listing}");
    }
    let body = Command::new("unzip")
        .arg("-p")
        .arg(&zip)
        .arg("sent-rgb-one.rgb")
        .output()
        .unwrap();
    assert_eq!(body.stdout, fixture, "consignments come out byte for byte");

    fs::remove_dir_all(&root).unwrap();
}
