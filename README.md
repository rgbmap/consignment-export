# consignment-export

Extract RGB consignments from an encrypted `rgb-lib` wallet backup — the data-directory archive a
native wallet writes, or the encrypted file a browser wallet on the wasm bindings writes.

Runs locally. The backup, the password and the consignments are never sent anywhere.

## Background

An RGB wallet built natively stores every consignment it has issued, sent or received as a file in
its own data directory, and `rgb-lib`'s backup packs that directory whole. The methods that return
a consignment's path live in `rgb-lib`'s `rust_only` module and are not exposed through the FFI,
so wallets built on the language bindings cannot offer an export. Reading a backup is the only
route for those wallets.

A browser wallet on the wasm bindings has no data directory: it keeps its consignments in memory
and writes them into its encrypted backup as JSON fields, in a smaller envelope of its own. This
reads that envelope too, with the same key derivation and cipher the bindings use. A backup made
by a build that does not record its consignments decrypts fine and simply holds none.

## Install

Requires a Rust toolchain.

```sh
cargo install --path .
```

Or build without installing:

```sh
cargo build --release      # ./target/release/consignment-export
```

## Usage

```
consignment-export <backup-file> [--out <dir>] [--password-file <file>] [--flat]

  --out <dir>             where to write the consignments (default: ./consignments)
  --password-file <file>  read the backup password from this file instead of asking
  --flat                  one .rgb file per consignment instead of one zip per asset
```

The backup shape is detected from the file: the data-directory archive a native wallet writes,
or the encrypted JSON a browser wasm wallet writes.

```sh
consignment-export wallet-backup.rgb_backup
```

The password is read from `--password-file`, from `CONSIGNMENT_BACKUP_PASSWORD`, or from the
terminal. It is not accepted as a command-line argument: arguments are visible to other processes
and are kept in shell history.

## Output

One zip per asset, named after the asset as its genesis declares it:

```
consignments/
  Calico No.1.zip
  USD Tether.zip
```

Inside a zip there is one file per consignment of that asset — the contract as the issuer
published it, one per transfer this wallet sent, one per transfer it received:

```
Calico No.1.zip
  contract-rgb-2SLRp1yq-....rgb
  sent-rgb-2SLRp1yq-....rgb
  received-utxob-9Xk2....rgb
```

Grouping is read off the consignments themselves: each one carries the genesis of its asset,
so the name and the grouping survive even for assets this wallet only received and passed on.
Payloads are copied byte for byte and nothing is re-encoded; the one normalization is the
container magic — rgb-lib's own validated copies are marked `VCO`/`VTF`, and what is handed
out uses the interchange form `CON`/`TFR`, so any tool that reads standard containers accepts
them. Entries are stored uncompressed and with
a fixed timestamp, so the same backup produces the same zip every time.

A file that does not parse as a consignment (a newer format, or corruption) is not dropped: it
is written loose, under its layout name, and reported. `--flat` skips the packaging entirely and
writes every consignment as its own `.rgb` file.

## Security

**A consignment carries its whole ancestry.** Client-side validation requires every transfer to
ship the operations it descends from, so a consignment records the amounts held by everyone who
held the asset before you. Publishing one discloses their holdings as well as your own. Read a
consignment before publishing it; offline viewers can show its contents without a wallet or a
network connection.

**A restored backup is a complete wallet, keys included.** The restore target is created under the
system temporary directory and removed before the tool exits, on the success and the error path
alike. If removal fails the path is printed.

**No network.** No indexer, no proxy, no telemetry.

## Compatibility

Built against `rgb-lib` 0.3.0-beta.7, the RGB v0.11.1 line. Wallets on that line share one backup
format and one data layout, so the wallet a backup came from does not matter.

RGB v0.12 uses a different format and is not read here. Its command-line tool writes consignments
as ordinary files.

## Development

```sh
cargo test
```

Five unit tests cover the scan and the naming. Two integration tests build a real wallet, have
`rgb-lib` encrypt a backup of it, and run the compiled binary against that archive.

## License

MIT, copyright RGBMap. `rgb-lib` is MIT licensed; see its notice for the terms it travels under.
