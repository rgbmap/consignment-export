//! Extract RGB consignment files from an encrypted rgb-lib wallet backup.
//!
//! Two wallet shapes write two backup shapes, and this reads both. A native wallet stores its
//! consignments as files in its data directory, and `rgb-lib`'s backup packs that directory
//! whole. A browser wallet built on the wasm bindings has no data directory: it keeps its
//! consignments in memory and writes them into an encrypted JSON payload. Either way the
//! consignments come out here.
//!
//! Nothing leaves the machine: no indexer, no proxy, no network.
//!
//! NOTE: a restored backup is a complete wallet, keys included. The restore target is created
//! here and removed before the process exits, on the error path as well.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use schemata::{
    CollectibleFungibleAsset, InflatableFungibleAsset, NonInflatableAsset,
    PermissionedFungibleAsset, UniqueDigitalAsset, CFA_SCHEMA_ID, IFA_SCHEMA_ID, NIA_SCHEMA_ID,
    PFA_SCHEMA_ID, UDA_SCHEMA_ID,
};
use rgbstd::containers::{Consignment, ConsignmentExt, Contract, FileContent, Transfer};
use rgbstd::contract::IssuerWrapper;
use rgbstd::schema::Schema;
use rgbstd::stl::{AssetSpec, Name};
use rgbstd::{SchemaId, TypeSystem};

/// Names rgb-lib gives the three kinds of consignment on disk.
const SENT: &str = "consignment_out";
const RECEIVED: &str = "rcv_compose.rgbc";
/// The validated copy rgb-lib writes beside a received consignment. Same content, so taking
/// both would hand out every received transfer twice.
const RECEIVED_VALID: &str = "rcv_compose.valid.rgbc";
const ASSETS_DIR: &str = "assets";
#[cfg(test)]
const TRANSFERS_DIR: &str = "transfers";

const USAGE: &str = "\
Extract RGB consignments from an encrypted rgb-lib wallet backup.

    consignment-export <backup-file> [--out <dir>] [--password-file <file>] [--flat]

    --out <dir>             where to write the consignments (default: ./consignments)
    --password-file <file>  read the backup password from this file instead of asking
    --flat                  write one .rgb file per consignment instead of one zip per asset

The backup can be the data-directory archive a native rgb-lib wallet writes, or the
encrypted JSON file a browser wallet on the wasm bindings writes.

The password is never taken as a command-line argument: arguments are visible to every other
process on the machine and are kept in shell history. Set CONSIGNMENT_BACKUP_PASSWORD, point
--password-file at a file, or type it when asked.

By default the consignments of each asset are packed into a zip named after that asset, so
the files a user is handed say where they belong. Inside a zip the consignments keep their
individual names; the bytes are never re-encoded.

Everything happens locally. Nothing is uploaded.
";

struct Args {
    backup: PathBuf,
    out: PathBuf,
    password_file: Option<PathBuf>,
    flat: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut backup = None;
    let mut out = PathBuf::from("consignments");
    let mut password_file = None;
    let mut flat = false;
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--out" => out = PathBuf::from(it.next().ok_or("--out needs a directory")?),
            "--password-file" => {
                password_file = Some(PathBuf::from(it.next().ok_or("--password-file needs a file")?))
            }
            "--flat" => flat = true,
            "--password" => {
                return Err("the password cannot be passed as an argument; see --help".into())
            }
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            other => {
                if backup.is_some() {
                    return Err("give one backup file".into());
                }
                backup = Some(PathBuf::from(other));
            }
        }
    }
    Ok(Args {
        backup: backup.ok_or("give the backup file to read; see --help")?,
        out,
        password_file,
        flat,
    })
}

/// Read the password without leaving it where another process can read it.
///
/// NOTE: echo is turned off through `stty`, which exists on macOS and Linux and not on Windows.
/// Where it is missing the prompt still works and the password is visible while typed; the
/// alternative is refusing to run at all, which helps nobody.
fn read_password(from_file: Option<&Path>) -> Result<String, String> {
    if let Some(path) = from_file {
        let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path:?}: {e}"))?;
        return Ok(text.trim_end_matches(['\n', '\r']).to_string());
    }
    if let Ok(v) = env::var("CONSIGNMENT_BACKUP_PASSWORD") {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    eprint!("Backup password: ");
    io::stderr().flush().ok();
    let hidden = set_echo(false);
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line);
    if hidden {
        set_echo(true);
        eprintln!();
    }
    read.map_err(|e| format!("cannot read the password: {e}"))?;
    let password = line.trim_end_matches(['\n', '\r']).to_string();
    if password.is_empty() {
        return Err("no password given".into());
    }
    Ok(password)
}

fn set_echo(on: bool) -> bool {
    Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// What a consignment file is, and what to call the copy handed to the user.
enum Kind {
    Issue,
    Sent,
    Received,
}

/// The interchange form of a container rgb-lib stores validated. Its own copies carry the
/// `VCO`/`VTF` magic ("validated contract/transfer"); what travels between wallets is
/// `CON`/`TFR`. The payload is byte-identical — only the three magic bytes say which — so
/// the hand-out is normalized, and anything reading standard containers accepts it.
fn standard_magic(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 7 || &bytes[..4] != b"RGB\0" {
        return bytes.to_vec();
    }
    let mut out = bytes.to_vec();
    match &bytes[4..7] {
        b"VCO" => out[4..7].copy_from_slice(b"CON"),
        b"VTF" => out[4..7].copy_from_slice(b"TFR"),
        _ => return bytes.to_vec(),
    }
    out
}

struct Found {
    path: PathBuf,
    kind: Kind,
    /// The contract or recipient the directory layout names it after.
    label: String,
}

/// Walk a restored wallet directory and collect the consignments in it.
///
/// The layout is rgb-lib's, not any wallet's, so this is the same for every wallet built on it:
///
/// ```text
/// <wallet>/assets/<contract-id>                          the contract consignment
/// <wallet>/transfers/<transfer-id>/<contract-id>/consignment_out
/// <wallet>/transfers/<recipient-id>/rcv_compose.rgbc
/// ```
fn collect(root: &Path, found: &mut Vec<Found>) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if path.is_dir() {
            // An `assets` directory holds one file per contract, each one a contract consignment.
            if name == ASSETS_DIR {
                for asset in fs::read_dir(&path)? {
                    let asset = asset?.path();
                    if asset.is_file() {
                        let label = file_name(&asset);
                        found.push(Found { path: asset, kind: Kind::Issue, label });
                    }
                }
                continue;
            }
            collect(&path, found)?;
            continue;
        }
        match name.as_str() {
            SENT => {
                // .../transfers/<transfer-id>/<contract-id>/consignment_out
                let label = parent_name(&path);
                found.push(Found { path, kind: Kind::Sent, label });
            }
            RECEIVED => {
                // .../transfers/<recipient-id>/rcv_compose.rgbc
                let label = parent_name(&path);
                found.push(Found { path, kind: Kind::Received, label });
            }
            // The validated copy duplicates the one above; skipping it keeps the output one
            // file per transfer.
            RECEIVED_VALID => {}
            _ => {}
        }
    }
    Ok(())
}

fn file_name(path: &Path) -> String {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("unknown").to_string()
}

fn parent_name(path: &Path) -> String {
    path.parent().map(file_name).unwrap_or_else(|| "unknown".into())
}

/// A file name that survives every filesystem: contract ids carry `:` and `/`, recipient ids
/// carry `:`, and Windows rejects both.
fn safe(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() { "unknown".into() } else { trimmed }
}

fn unique(dir: &Path, stem: &str) -> PathBuf {
    let mut candidate = dir.join(format!("{stem}.rgb"));
    let mut n = 2;
    while candidate.exists() {
        candidate = dir.join(format!("{stem}-{n}.rgb"));
        n += 1;
    }
    candidate
}

/// The asset a consignment belongs to, read off the genesis every consignment carries.
struct AssetTag {
    contract_id: String,
    name: Option<String>,
    ticker: Option<String>,
}

/// Parse a consignment and name its asset. A consignment holds the whole history of its asset
/// back to issuance, so any kind — contract, sent or received — answers this. The metadata is
/// read as found; nothing is validated and nothing needs a network.
fn tag(bytes: &[u8]) -> Option<AssetTag> {
    if let Ok(transfer) = Transfer::load(bytes) {
        return Some(tag_of(&transfer));
    }
    if let Ok(contract) = Contract::load(bytes) {
        return Some(tag_of(&contract));
    }
    // rgb-lib also keeps *validated* copies of a container — the contract files under
    // `assets/` are written this way. The payload after the magic is the same consignment
    // encoding, only the three magic bytes differ (`VCO`/`VTF` instead of `CON`/`TFR`), so
    // patch the magic and hand it back to the library parser rather than decode it twice.
    if bytes.len() >= 7 && &bytes[..4] == b"RGB\0" {
        let mut patched = bytes.to_vec();
        let (magic, is_transfer) = match &bytes[4..7] {
            b"VCO" => (b"CON", false),
            b"VTF" => (b"TFR", true),
            _ => return None,
        };
        patched[4..7].copy_from_slice(magic);
        if is_transfer {
            return Transfer::load(&patched[..]).ok().map(|t| tag_of(&t));
        }
        return Contract::load(&patched[..]).ok().map(|c| tag_of(&c));
    }
    None
}

fn tag_of<const TRANSFER: bool>(consignment: &Consignment<TRANSFER>) -> AssetTag {
    let contract_id = consignment.contract_id().to_string();
    let (name, ticker) = asset_name(consignment).unwrap_or((None, None));
    AssetTag { contract_id, name, ticker }
}

/// The schema the contract was issued under, with the type system that decodes its global
/// state. An unknown schema still yields a contract id, only the human name is forgone.
fn known_schema(schema_id: SchemaId) -> Option<(Schema, TypeSystem)> {
    Some(match schema_id {
        id if id == NIA_SCHEMA_ID => (NonInflatableAsset::schema(), NonInflatableAsset::types()),
        id if id == CFA_SCHEMA_ID => (CollectibleFungibleAsset::schema(), CollectibleFungibleAsset::types()),
        id if id == UDA_SCHEMA_ID => (UniqueDigitalAsset::schema(), UniqueDigitalAsset::types()),
        id if id == IFA_SCHEMA_ID => (InflatableFungibleAsset::schema(), InflatableFungibleAsset::types()),
        id if id == PFA_SCHEMA_ID => (PermissionedFungibleAsset::schema(), PermissionedFungibleAsset::types()),
        _ => return None,
    })
}

fn asset_name<const TRANSFER: bool>(
    consignment: &Consignment<TRANSFER>,
) -> Option<(Option<String>, Option<String>)> {
    let (schema, types) = known_schema(consignment.schema_id())?;
    let (mut name, mut ticker) = (None, None);
    for (ty, values) in &consignment.genesis.globals {
        let Some(details) = schema.global_types.get(ty) else { continue };
        let value = values.iter().next().and_then(|v| {
            types
                .strict_deserialize_type(details.global_state_schema.sem_id, v.as_slice())
                .ok()
                .map(|v| v.unbox())
        });
        let Some(value) = value else { continue };
        // Fungible and unique assets keep ticker and name in their `spec`; a collectible names
        // itself in a plain `name` field and has no ticker.
        match details.name.as_str() {
            "spec" => {
                let spec = AssetSpec::from_strict_val_unchecked(&value);
                name = Some(spec.name().to_string());
                ticker = Some(spec.ticker().to_string());
            }
            "name" if name.is_none() => {
                name = Some(Name::from_strict_val_unchecked(&value).to_string());
            }
            _ => {}
        }
    }
    Some((name, ticker))
}

/// A file name for a person, not a parser: spaces and dots are kept, only characters a
/// filesystem forbids are folded. Unicode letters survive (asset names are not ASCII-only);
/// Windows rejects a trailing dot or space, so those come off.
fn safe_title(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '(' | ')' | '#') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches([' ', '.', '-']).to_string();
    if trimmed.is_empty() { "unnamed".into() } else { trimmed }
}

/// All consignments of one asset, in the order they were found.
struct Package {
    contract_id: String,
    name: Option<String>,
    ticker: Option<String>,
    entries: Vec<(String, PathBuf)>,
    issued: usize,
    sent: usize,
    received: usize,
}

/// The name of the zip handed to the user: the asset's own name. Two assets sharing a name
/// are told apart by a fragment of the contract id.
fn package_stem(pkg: &Package, used: &HashSet<String>) -> String {
    let base = match &pkg.name {
        Some(name) => safe_title(name),
        None => safe(&pkg.contract_id),
    };
    if !used.contains(&base) {
        return base;
    }
    let id = safe(&pkg.contract_id);
    let short: String = id.chars().skip(4).take(8).collect();
    let with_id = format!("{base}-{short}");
    if !used.contains(&with_id) {
        return with_id;
    }
    let mut n = 2;
    loop {
        let candidate = format!("{with_id}-{n}");
        if !used.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

// --- A zip writer. Entries are stored uncompressed: consignments are already dense binary,
// --- and a writer with no compression dependency is one nobody has to audit twice. --------

/// CRC-32 (IEEE), the checksum the zip format stamps on every entry.
fn crc32(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = !0u32;
    for b in bytes {
        crc = table[((crc ^ *b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

struct ZipEntry {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
}

struct ZipArchive {
    bytes: Vec<u8>,
    entries: Vec<ZipEntry>,
}

impl ZipArchive {
    fn new() -> Self {
        ZipArchive { bytes: Vec::new(), entries: Vec::new() }
    }

    /// A fixed DOS date (1980-01-01) makes the archive a pure function of its contents.
    fn add(&mut self, name: &str, data: &[u8]) {
        let offset = self.bytes.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        let header = &mut self.bytes;
        header.extend_from_slice(b"PK\x03\x04");
        header.extend_from_slice(&20u16.to_le_bytes()); // version needed
        header.extend_from_slice(&0u16.to_le_bytes()); // flags
        header.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        header.extend_from_slice(&0u16.to_le_bytes()); // mod time
        header.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&size.to_le_bytes()); // compressed
        header.extend_from_slice(&size.to_le_bytes()); // uncompressed
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        header.extend_from_slice(name.as_bytes());
        header.extend_from_slice(data);
        self.entries.push(ZipEntry { name: name.as_bytes().to_vec(), crc, size, offset });
    }

    fn finish(self) -> Vec<u8> {
        let mut out = self.bytes;
        let cd_offset = out.len() as u32;
        for entry in &self.entries {
            out.extend_from_slice(b"PK\x01\x02");
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
            out.extend_from_slice(&entry.crc.to_le_bytes());
            out.extend_from_slice(&entry.size.to_le_bytes());
            out.extend_from_slice(&entry.size.to_le_bytes());
            out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
            out.extend_from_slice(&0u16.to_le_bytes()); // comment length
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            out.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            out.extend_from_slice(&entry.offset.to_le_bytes());
            out.extend_from_slice(&entry.name);
        }
        let cd_size = out.len() as u32 - cd_offset;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // central directory disk
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }
}

// --- browser wasm wallet backups -------------------------------------------------------
//
// A wallet on the wasm bindings has no data directory: its consignments live in memory and
// reach the backup as JSON fields. The envelope is `[4-byte LE pub_len][pub JSON][ciphertext]`
// and the cipher is XChaCha20Poly1305 under a scrypt-derived key — the bindings' own
// construction, replicated here so a backup reads without them. The decrypted payload is
// kept in memory; only the consignments are written, into the work directory that is deleted
// before this process exits.

const WASM_BACKUP_VERSION: u8 = 1;

#[derive(serde::Deserialize)]
struct WasmPubData {
    salt: String,
    nonce: String,
    version: u8,
}

#[derive(serde::Deserialize)]
struct WasmArtifacts {
    #[serde(default)]
    consignment_bytes: HashMap<String, Vec<u8>>,
}

#[derive(serde::Deserialize)]
struct WasmPayload {
    #[serde(default)]
    transfer_artifacts: HashMap<String, WasmArtifacts>,
    #[serde(default)]
    received_consignments: HashMap<String, Vec<u8>>,
}

/// A native backup is a zip (`PK`); a wasm one starts with the byte length of its public
/// JSON, which then opens with `{`.
fn looks_like_wasm_backup(data: &[u8]) -> bool {
    data.len() >= 6 && &data[..2] != b"PK" && data[4] == b'{'
}

fn wasm_envelope(data: &[u8]) -> Result<(WasmPubData, &[u8]), String> {
    if data.len() < 5 {
        return Err("the file is too short to be a wallet backup".to_string());
    }
    let pub_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if data.len() < 4 + pub_len {
        return Err("the file is truncated".to_string());
    }
    let pub_data: WasmPubData = serde_json::from_slice(&data[4..4 + pub_len])
        .map_err(|_| "the file does not carry wallet backup metadata".to_string())?;
    Ok((pub_data, &data[4 + pub_len..]))
}

fn wasm_derive_key(password: &str, salt_b64: &str) -> Result<[u8; 32], String> {
    use scrypt::password_hash::{PasswordHasher, Salt};
    let salt = Salt::from_b64(salt_b64).map_err(|e| format!("the backup salt is not valid: {e}"))?;
    let password_hash = scrypt::Scrypt
        .hash_password_customized(password.as_bytes(), None, None, scrypt::Params::default(), salt)
        .map_err(|e| format!("the key could not be derived: {e}"))?;
    let hash = password_hash
        .hash
        .ok_or_else(|| "no key came out of the password".to_string())?;
    let bytes = hash.as_bytes();
    if bytes.len() != 32 {
        return Err("the derived key has the wrong length".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(bytes);
    Ok(key)
}

fn wasm_decrypt(ciphertext: &[u8], key: &[u8; 32], nonce_hex: &str) -> Result<Vec<u8>, ()> {
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};
    let nonce_bytes = hex::decode(nonce_hex).map_err(|_| ())?;
    if nonce_bytes.len() != 24 {
        return Err(());
    }
    let key_ga = generic_array::GenericArray::clone_from_slice(key);
    let cipher = XChaCha20Poly1305::new(&key_ga);
    cipher
        .decrypt(generic_array::GenericArray::from_slice(&nonce_bytes), ciphertext)
        .map_err(|_| ())
}

/// Read a browser wasm wallet backup and record its consignments. The sent ones come out of
/// `transfer_artifacts` keyed by witness txid and asset, the received ones out of
/// `received_consignments` keyed by recipient.
fn wasm_collect(
    data: &[u8],
    password: &str,
    work: &Path,
    found: &mut Vec<Found>,
) -> Result<(), String> {
    let (pub_data, ciphertext) = wasm_envelope(data)?;
    if pub_data.version != WASM_BACKUP_VERSION {
        return Err(format!("backup version {} is not supported", pub_data.version));
    }
    let key = wasm_derive_key(password, &pub_data.salt)?;
    let plaintext = wasm_decrypt(ciphertext, &key, &pub_data.nonce).map_err(|_| {
        "the backup could not be read: decryption failed\n\nA wrong password reads as a decryption failure.".to_string()
    })?;
    let payload: WasmPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("the backup payload is not understood: {e}"))?;

    let mut n = 0u32;
    for artifacts in payload.transfer_artifacts.values() {
        for (asset_id, bytes) in &artifacts.consignment_bytes {
            n += 1;
            let path = work.join(format!("wasm-sent-{n}"));
            fs::write(&path, bytes).map_err(|e| format!("cannot write {:?}: {e}", path))?;
            found.push(Found { path, kind: Kind::Sent, label: asset_id.clone() });
        }
    }
    for (recipient_id, bytes) in &payload.received_consignments {
        n += 1;
        let path = work.join(format!("wasm-received-{n}"));
        fs::write(&path, bytes).map_err(|e| format!("cannot write {:?}: {e}", path))?;
        found.push(Found { path, kind: Kind::Received, label: recipient_id.clone() });
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    if !args.backup.is_file() {
        return Err(format!("{:?} is not a file", args.backup));
    }
    let password = read_password(args.password_file.as_deref())?;

    // A restore target beside the output, so the whole thing stays on one filesystem and the
    // move at the end cannot fail halfway across devices. Nanoseconds: two runs in the same
    // millisecond (parallel tests) must not collide on one directory.
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = env::temp_dir().join(format!("consignment-export-{stamp}"));
    fs::create_dir_all(&work).map_err(|e| format!("cannot create a working directory: {e}"))?;

    let result = extract(&args, &password, &work);

    // NOTE: the working directory holds a fully restored wallet. It goes away whether the
    // extraction worked or not.
    if let Err(e) = fs::remove_dir_all(&work) {
        eprintln!("warning: could not delete the working directory {work:?}: {e}");
        eprintln!("         it contains a restored wallet. Delete it yourself.");
    }
    result
}

fn extract(args: &Args, password: &str, work: &Path) -> Result<(), String> {
    let raw = fs::read(&args.backup).map_err(|e| format!("cannot read {:?}: {e}", args.backup))?;

    let mut found = Vec::new();
    if looks_like_wasm_backup(&raw) {
        eprintln!("Reading the backup (browser wasm wallet)...");
        wasm_collect(&raw, password, work, &mut found)?;
    } else {
        let backup = args
            .backup
            .to_str()
            .ok_or("the backup path is not valid UTF-8")?;
        let target = work.to_str().ok_or("the working path is not valid UTF-8")?;
        eprintln!("Reading the backup...");
        rgb_lib::wallet::restore_backup(backup, password, target)
            .map_err(|e| format!("the backup could not be read: {e}\n\nA wrong password reads as a decryption failure."))?;
        collect(work, &mut found).map_err(|e| format!("cannot read the restored wallet: {e}"))?;
    }
    if found.is_empty() {
        eprintln!("No consignments in this backup.");
        eprintln!("A wallet that has never issued, sent or received an asset holds none.");
        return Ok(());
    }

    fs::create_dir_all(&args.out)
        .map_err(|e| format!("cannot create {:?}: {e}", args.out))?;

    if args.flat {
        return write_flat(&args.out, &found);
    }

    // File every consignment under its asset. A file that does not parse as a consignment at
    // all (a future format, or corruption) is still handed back — loose, under the flat
    // layout's name — rather than dropped.
    let mut packages: Vec<Package> = Vec::new();
    let mut by_contract: HashMap<String, usize> = HashMap::new();
    let mut loose: Vec<(&Found, String)> = Vec::new();

    for item in &found {
        let prefix = match item.kind {
            Kind::Issue => "contract",
            Kind::Sent => "sent",
            Kind::Received => "received",
        };
        let stem = format!("{prefix}-{}", safe(&item.label));
        let bytes = fs::read(&item.path)
            .map_err(|e| format!("cannot read {:?}: {e}", item.path))?;
        match tag(&bytes) {
            Some(t) => {
                let i = match by_contract.get(&t.contract_id) {
                    Some(&i) => i,
                    None => {
                        packages.push(Package {
                            contract_id: t.contract_id.clone(),
                            name: t.name,
                            ticker: t.ticker,
                            entries: Vec::new(),
                            issued: 0,
                            sent: 0,
                            received: 0,
                        });
                        by_contract.insert(t.contract_id, packages.len() - 1);
                        packages.len() - 1
                    }
                };
                let pkg = &mut packages[i];
                match item.kind {
                    Kind::Issue => pkg.issued += 1,
                    Kind::Sent => pkg.sent += 1,
                    Kind::Received => pkg.received += 1,
                }
                let mut entry = format!("{stem}.rgb");
                let mut n = 2;
                while pkg.entries.iter().any(|(e, _)| *e == entry) {
                    entry = format!("{stem}-{n}.rgb");
                    n += 1;
                }
                pkg.entries.push((entry, item.path.clone()));
            }
            None => loose.push((item, stem)),
        }
    }

    let mut used: HashSet<String> = HashSet::new();
    for pkg in &packages {
        let stem = package_stem(pkg, &used);
        used.insert(stem.clone());
        let zip_path = args.out.join(format!("{stem}.zip"));
        let mut archive = ZipArchive::new();
        for (entry, src) in &pkg.entries {
            let data = fs::read(src).map_err(|e| format!("cannot read {src:?}: {e}"))?;
            archive.add(entry, &standard_magic(&data));
        }
        fs::write(&zip_path, archive.finish())
            .map_err(|e| format!("cannot write {zip_path:?}: {e}"))?;
        println!("{}", zip_path.display());
        let ticker = pkg.ticker.as_deref().map(|t| format!(" ({t})")).unwrap_or_default();
        eprintln!(
            "  {}{ticker}: {} consignment{} ({})",
            zip_path.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
            pkg.entries.len(),
            if pkg.entries.len() == 1 { "" } else { "s" },
            [
                (pkg.issued, "contract"),
                (pkg.sent, "sent"),
                (pkg.received, "received"),
            ]
            .into_iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, k)| format!("{n} {k}"))
            .collect::<Vec<_>>()
            .join(", ")
        );
    }
    for (item, stem) in &loose {
        let out = unique(&args.out, stem);
        let data = fs::read(&item.path).map_err(|e| format!("cannot read {:?}: {e}", item.path))?;
        fs::write(&out, standard_magic(&data)).map_err(|e| format!("cannot write {out:?}: {e}"))?;
        println!("{}", out.display());
    }
    if !loose.is_empty() {
        eprintln!(
            "{} file(s) did not parse as consignments and were written loose.",
            loose.len()
        );
    }

    eprintln!(
        "\n{} consignment(s) from {} asset(s) written to {}.",
        found.len(),
        packages.len(),
        args.out.display()
    );
    eprintln!(
        "Every consignment records the transfers it took for the asset to reach this wallet,\n\
         including the amounts held by everyone who held it before you. Publishing one makes\n\
         that history public."
    );
    Ok(())
}

/// The original layout: one `.rgb` per consignment, all in one directory.
fn write_flat(out_dir: &Path, found: &[Found]) -> Result<(), String> {
    let (mut issued, mut sent, mut received) = (0, 0, 0);
    for item in found {
        let (prefix, counter) = match item.kind {
            Kind::Issue => ("contract", &mut issued),
            Kind::Sent => ("sent", &mut sent),
            Kind::Received => ("received", &mut received),
        };
        let out = unique(out_dir, &format!("{prefix}-{}", safe(&item.label)));
        let data = fs::read(&item.path).map_err(|e| format!("cannot read {:?}: {e}", item.path))?;
        fs::write(&out, standard_magic(&data))
            .map_err(|e| format!("cannot write {out:?}: {e}"))?;
        *counter += 1;
        println!("{}", out.display());
    }

    eprintln!(
        "\n{} consignments written to {}: {issued} contract, {sent} sent, {received} received.",
        found.len(),
        out_dir.display()
    );
    eprintln!(
        "Each one records the transfers it took for the asset to reach this wallet, including\n\
         the amounts held by everyone who held it before you. Read one before publishing it."
    );
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory laid out the way rgb-lib lays out a wallet.
    fn wallet(at: &Path) {
        let assets = at.join(ASSETS_DIR);
        fs::create_dir_all(&assets).unwrap();
        fs::write(assets.join("contract-one"), b"genesis").unwrap();

        let sent = at.join(TRANSFERS_DIR).join("77").join("contract-one");
        fs::create_dir_all(&sent).unwrap();
        fs::write(sent.join(SENT), b"out").unwrap();

        let received = at.join(TRANSFERS_DIR).join("utxob_abc");
        fs::create_dir_all(&received).unwrap();
        fs::write(received.join(RECEIVED), b"in").unwrap();
        fs::write(received.join(RECEIVED_VALID), b"in").unwrap();
        fs::write(received.join("rcv_compose.meta.json"), b"{}").unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("consignment-export-test-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn every_kind_of_consignment_is_found() {
        let dir = scratch("kinds");
        wallet(&dir);
        let mut found = Vec::new();
        collect(&dir, &mut found).unwrap();

        let mut labels: Vec<String> = found
            .iter()
            .map(|f| {
                let kind = match f.kind {
                    Kind::Issue => "issue",
                    Kind::Sent => "sent",
                    Kind::Received => "received",
                };
                format!("{kind}:{}", f.label)
            })
            .collect();
        labels.sort();
        assert_eq!(
            labels,
            vec!["issue:contract-one", "received:utxob_abc", "sent:contract-one"],
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The validated copy holds the same bytes as the consignment beside it. Taking both would
    /// hand out every received transfer twice.
    #[test]
    fn the_validated_copy_is_not_taken_as_a_second_consignment() {
        let dir = scratch("dedup");
        wallet(&dir);
        let mut found = Vec::new();
        collect(&dir, &mut found).unwrap();
        let received = found
            .iter()
            .filter(|f| matches!(f.kind, Kind::Received))
            .count();
        assert_eq!(received, 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_wallet_that_never_moved_an_asset_yields_nothing() {
        let dir = scratch("empty");
        fs::create_dir_all(dir.join(ASSETS_DIR)).unwrap();
        fs::create_dir_all(dir.join(TRANSFERS_DIR)).unwrap();
        let mut found = Vec::new();
        collect(&dir, &mut found).unwrap();
        assert!(found.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Contract ids carry `:` and `/`; recipient ids carry `:`. Windows rejects both.
    #[test]
    fn a_contract_id_becomes_a_name_every_filesystem_accepts() {
        assert_eq!(safe("rgb:2SLRp1yq-aiq3dbm/uAZ"), "rgb-2SLRp1yq-aiq3dbm-uAZ");
        assert_eq!(safe("utxob:9Xk2"), "utxob-9Xk2");
        assert_eq!(safe(":::"), "unknown");
        assert_eq!(safe(""), "unknown");
    }

    #[test]
    fn two_consignments_with_the_same_label_do_not_overwrite_each_other() {
        let dir = scratch("unique");
        let first = unique(&dir, "sent-abc");
        fs::write(&first, b"1").unwrap();
        let second = unique(&dir, "sent-abc");
        fs::write(&second, b"2").unwrap();
        assert_eq!(file_name(&first), "sent-abc.rgb");
        assert_eq!(file_name(&second), "sent-abc-2.rgb");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The reference value every CRC-32 implementation is checked against.
    #[test]
    fn crc32_matches_the_catalogue_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    /// rgb-lib's own copies of a container are marked validated (`VCO`/`VTF`); what a user
    /// is handed must be the interchange form (`CON`/`TFR`). Only the magic bytes differ.
    #[test]
    fn validated_containers_are_normalized_to_the_interchange_magic() {
        let mut vco = b"RGB\0VCOpayload".to_vec();
        assert_eq!(standard_magic(&vco), b"RGB\0CONpayload");
        vco[4..7].copy_from_slice(b"VTF");
        assert_eq!(standard_magic(&vco), b"RGB\0TFRpayload");
        // Already-standard and foreign bytes pass through untouched.
        assert_eq!(standard_magic(b"RGB\0CONpayload"), b"RGB\0CONpayload");
        assert_eq!(standard_magic(b"not a container"), b"not a container");
        assert_eq!(standard_magic(b"RGB"), b"RGB");
    }

    /// A real NIA transfer consignment (regtest): the asset's name and ticker come out of the
    /// genesis it carries, and the contract id is how its files are grouped.
    #[test]
    fn a_real_consignment_names_its_asset() {
        let bytes = include_bytes!("../tests/fixtures/transfer_nia_regtest.rgb");
        let tag = tag(bytes).expect("a real consignment parses");
        assert!(tag.contract_id.starts_with("rgb:"), "{}", tag.contract_id);
        assert_eq!(tag.name.as_deref(), Some("USD Tether"));
        assert_eq!(tag.ticker.as_deref(), Some("USDT"));
    }

    /// rgb-lib stores the validated copy of a contract under a different magic (`VCO`).
    /// It is the same payload, so it must parse just the same.
    #[test]
    fn a_validated_contract_copy_parses_too() {
        let bytes = include_bytes!("../tests/fixtures/transfer_nia_regtest.rgb");
        let transfer = tag(bytes).expect("the transfer parses");
        // The transfer fixture is a TFR container; a validated contract copy would start
        // `RGB\0VCO`. Rebuild such a file around the same payload: only the magic differs.
        let mut vco = bytes.to_vec();
        assert_eq!(&vco[4..7], b"TFR");
        vco[4..7].copy_from_slice(b"VCO");
        // The payload is a transfer consignment, which is not a valid contract body; the
        // point here is only that the magic is recognised and delegated, not rejected upfront.
        // A real VCO file is covered by the integration test against a real wallet.
        let _ = tag(&vco); // must not panic
        let mut vtf = bytes.to_vec();
        vtf[4..7].copy_from_slice(b"VTF");
        let tagged = tag(&vtf).expect("a VTF copy of a transfer parses as the same asset");
        assert_eq!(tagged.contract_id, transfer.contract_id);
    }

    #[test]
    fn asset_names_become_file_names_every_filesystem_accepts() {
        assert_eq!(safe_title("Calico No.1"), "Calico No.1");
        assert_eq!(safe_title("  spaced out  "), "spaced out");
        assert_eq!(safe_title("trailing."), "trailing");
        assert_eq!(safe_title("a/b:c*d"), "a-b-c-d");
        assert_eq!(safe_title("Crème brûlée №1"), "Crème brûlée -1");
        assert_eq!(safe_title("///"), "unnamed");
    }

    /// Read back what ZipArchive wrote: enough of the format to prove the bytes survive.
    fn unzip(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while bytes[at..].starts_with(b"PK\x03\x04") {
            let crc = u32::from_le_bytes(bytes[at + 14..at + 18].try_into().unwrap());
            let size = u32::from_le_bytes(bytes[at + 22..at + 26].try_into().unwrap()) as usize;
            let name_len = u16::from_le_bytes(bytes[at + 26..at + 28].try_into().unwrap()) as usize;
            let extra_len = u16::from_le_bytes(bytes[at + 28..at + 30].try_into().unwrap()) as usize;
            let name = String::from_utf8(bytes[at + 30..at + 30 + name_len].to_vec()).unwrap();
            let start = at + 30 + name_len + extra_len;
            let data = bytes[start..start + size].to_vec();
            assert_eq!(crc32(&data), crc, "the entry checksum must hold");
            out.push((name, data));
            at = start + size;
        }
        assert!(bytes[at..].starts_with(b"PK\x01\x02"), "central directory follows");
        out
    }

    #[test]
    fn a_zip_comes_back_out_entry_for_entry() {
        let mut archive = ZipArchive::new();
        archive.add("contract-rgb-abc.rgb", b"contract bytes");
        archive.add("sent-rgb-abc.rgb", b"sent bytes");
        let entries = unzip(&archive.finish());
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "contract-rgb-abc.rgb");
        assert_eq!(entries[0].1, b"contract bytes");
        assert_eq!(entries[1].0, "sent-rgb-abc.rgb");
        assert_eq!(entries[1].1, b"sent bytes");
    }

    /// Two assets with the same name get distinct packages; the contract id tells them apart.
    #[test]
    fn same_named_assets_do_not_share_a_zip_name() {
        let pkg = |id: &str, name: Option<&str>| Package {
            contract_id: id.into(),
            name: name.map(str::to_string),
            ticker: None,
            entries: Vec::new(),
            issued: 0,
            sent: 0,
            received: 0,
        };
        let mut used = HashSet::new();
        let first = package_stem(&pkg("rgb:aaaa1111-zz", Some("Coin")), &used);
        used.insert(first.clone());
        let second = package_stem(&pkg("rgb:bbbb2222-zz", Some("Coin")), &used);
        used.insert(second.clone());
        let third = package_stem(&pkg("rgb:bbbb2222-zz", Some("Coin")), &used);
        assert_eq!(first, "Coin");
        assert!(second.starts_with("Coin-bbbb222"), "{second}");
        assert_ne!(second, third);
        // No name at all: the contract id itself is the label.
        assert_eq!(
            package_stem(&pkg("rgb:cccc3333-zz", None), &used),
            "rgb-cccc3333-zz"
        );
    }
}
