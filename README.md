# HackWalletData

[![CI](https://github.com/slimwang/HackWalletData/actions/workflows/ci.yml/badge.svg)](https://github.com/slimwang/HackWalletData/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/slimwang/HackWalletData?sort=semver)](https://github.com/slimwang/HackWalletData/releases/latest) [![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) ![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-informational)

A research tool that collects encrypted browser-extension wallet vaults into one portable file, then recovers checksum-valid mnemonic phrases offline **when the wallet password is among the candidates you supply** — one password or a list. It reproduces each wallet's own unlock path for those candidates only: no brute force, no GPU cracking.

> [!WARNING] Use this only on systems and wallet data you own or are explicitly authorized to test. A recovered mnemonic grants full control over a wallet's assets.

## How it works

```text
archive (on the origin host)        inspect / restore (offline, anywhere)
  chrome profiles ─▶ case.hwd  ─────▶  describe vaults, recover mnemonics
```

`archive` reads the browser on the origin host and writes a single `.hwd` bundle. `inspect` and `restore` then run entirely offline from that bundle — the password never leaves the analyst host, and the browser is only ever read, never modified.

## Supported

|               |                                                       |
| ------------- | ----------------------------------------------------- |
| **Browser**   | Google Chrome                                         |
| **Wallets**   | MetaMask · OKX · Phantom · Binance · Trust · Coinbase |
| **Platforms** | macOS (arm64) · Linux (amd64) · Windows (amd64)       |

Each wallet was archived, inspected, and restored end to end from a real Chrome profile. Extension versions in the macOS arm64 lab on 2026-11-24:

| Wallet   | Extension | Key derivation, as `inspect` reports it        |
| -------- | --------- | ---------------------------------------------- |
| MetaMask | 13.53.0.0 | PBKDF2-SHA256, recorded                        |
| OKX      | 4.21.0    | PBKDF2-SHA256, recorded; bound to the device   |
| Phantom  | 26.34.0   | scrypt, assumed (two layers)                   |
| Binance  | 1.27.0    | PBKDF2-SHA256, recorded                        |
| Trust    | 26.42.4   | PBKDF2-SHA512, then PBKDF2-SHA256, then scrypt |
| Coinbase | 3.150.0   | PBKDF2-SHA256, assumed                         |

The Linux amd64 lab passed the same run on 2026-11-24, with Trust 26.47.1. The Windows amd64 lab was last run in 2026-07, on earlier versions. Evidence holds only for the versions it was gathered on; see [Wallet version drift](#wallet-version-drift).

## Install

```console
# From source (Rust 1.99+)
cargo install --git https://github.com/slimwang/HackWalletData --locked hwd-cli

# Or build the repo
just build        # or: cargo build -p hwd-cli --release
```

Prebuilt archives for each platform are attached to every [release](https://github.com/slimwang/HackWalletData/releases).

## Quick start

```console
# 1. On the target host: collect every supported wallet into one bundle
hack-wallet-data archive -o case.hwd

# 2. Anywhere, offline: see what the bundle holds (no password needed)
hack-wallet-data inspect case.hwd

# 3. Recover mnemonics with the wallet password(s)
hack-wallet-data restore case.hwd --password-file passwords.txt
```

Recovered phrases land in `results/mnemonic.json`. The password that matched is never written.

## Commands

Run `hack-wallet-data --help` for the full reference. `-v` adds debug logging to any command.

### `archive` — collect vaults into a bundle

```console
hack-wallet-data archive -o case.hwd
hack-wallet-data archive -b chrome -p /path/to/user-data-dir -w metamask,trust -o case.hwd
```

| Flag | Meaning |
| --- | --- |
| `-b, --browser` | Browser to read (default `all`). |
| `-p, --profile-path` | Read a specific user-data dir instead of the installed default; requires a single `-b`. |
| `-w, --wallet` | Restrict to named wallets, e.g. `metamask,trust`. |
| `-o, --output` | Bundle path (default `wallet-data.hwd`); an existing file is refused. |

Chrome may stay open; its storage is copied to a private temp dir before anything reads it. `archive` ends with a per-profile summary table and exits `3` if any wallet ended in `error` or `partial`.

### `inspect` — describe a bundle without a password

```console
hack-wallet-data inspect case.hwd
hack-wallet-data inspect case.hwd --json
```

Prints one row per key derivation — algorithm, cost, and whether that cost was `recorded` in the vault, a wallet `default`, or `assumed` from the extension's code. `--json` emits the full structured report. No password is read and no recovery is attempted.

### `restore` — recover mnemonics offline

```console
hack-wallet-data restore case.hwd --password-file passwords.txt
hack-wallet-data restore case.hwd -w metamask,trust -f csv -d out
```

| Flag | Meaning |
| --- | --- |
| `--password-file` | One candidate password per line (preferred). |
| `--password` | A single candidate — lands in shell history, so prefer the file. |
| `-w, --wallet` | Restore only the named wallets. |
| `-f, --format` | `json` (default) or `csv`. |
| `-d, --dir` | Result directory (default `results`). |
| `--workers` | Parallel attempts per vault (`0` = all CPUs). |

`--password-file` and `--password` are mutually exclusive; with neither, `restore` prompts on an interactive terminal. An existing result file is refused before any candidate is tried. A vault whose recorded cost exceeds fixed bounds (10M PBKDF2 blocks; scrypt ≤1 GiB and ≤2²⁴ blocks) is refused before any attempt, so a crafted bundle cannot stall the machine.

## Exit codes

|  Code | Meaning                                                |
| ----: | ------------------------------------------------------ |
|   `0` | Complete success                                       |
|   `1` | Failed with no valid result                            |
|   `2` | Command-line usage error                               |
|   `3` | Partial success — a valid result plus a failure        |
| `130` | Interrupted with Ctrl+C; a second Ctrl+C exits at once |

## The `.hwd` bundle

A bundle holds one record per encrypted vault found (one per wallet and profile, and one per seed for Phantom) plus the collection context recovery needs — never the raw LevelDB directory, and nothing that is not required to recover. Each record keeps only its encrypted blob and the facts a wallet's own unlock path reads, so without the password a bundle reveals no address or public key.

Every record carries a deterministic **vault ID** hashing its identity fields with the canonical ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) form of the raw vault, so loading recomputes it and rejects any record whose contents were altered. Each wallet exposes a stable format tag, shown by `inspect --json`; a build decodes only the formats it lists and refuses any other instead of guessing:

| Wallet   | Format                                 |
| -------- | -------------------------------------- |
| binance  | `binance-keyring-vault-v1`             |
| coinbase | `coinbase-indexeddb-secrets-v1`        |
| metamask | `metamask-keyring-controller-vault-v1` |
| okx      | `okx-keyring-controller-v2`            |
| phantom  | `phantom-encrypted-storage-v1`         |
| trust    | `trust-wallet-extension-v2`            |

<details>
<summary>Architecture &amp; package layout</summary>

```text
archive:  discover ─▶ per user-data dir: plan ─▶ capture ─▶ extract ─▶ bundle ─▶ .hwd
restore:  .hwd ─▶ parse each vault once ─▶ try candidates against it ─▶ checksum-valid mnemonics
```

Imports point one way: `hwd-cli` depends on `hwd-core` and `hwd-wallets`, and `hwd-wallets` depends on `hwd-core`; no wallet module imports another. To follow a run, read `crates/hwd-cli/src/app/archive.rs` top to bottom; `restore.rs` is the way back.

```text
crates/hwd-cli             the CLI: flags, password candidates, mnemonic export, messages, exit codes
  src/app                  one module per command, each read top to bottom
  tests                    end-to-end runs of the binary and their output snapshots
crates/hwd-wallets         the wallet registry: one module per supported wallet and its vault formats
crates/hwd-core            the shared library:
  src/browser              browser table, user-data dirs, profiles
  src/storage              private copies of extension storage, opened as LevelDB
  src/storage/indexeddb    Chrome's IndexedDB key order and encoding (Coinbase)
  src/crypto               browser-passworder vaults, keyrings, BIP-39 checksum validation
  src/vault                what a wallet hands the pipeline: a sealed vault and its description
  src/bundle               the .hwd file and its records
  src/recovery             password candidates against one sealed vault, in parallel
```

Wallet modules parse third-party extension data with `serde_json`, requiring every field the extension always writes and defaulting only the ones older versions omit. The bundle, this tool's own format, is read strictly, and its vault IDs are canonicalized with RFC 8785 (JCS) so the same vault hashes identically on every platform.

</details>

## Wallet version drift

Recovery reproduces a wallet's own unlock path, so a wallet that changes a key-derivation parameter changes what recovery must do. Where the parameter is recorded with the vault, HackWalletData reads it; where a wallet never records it (Phantom's scrypt cost, Coinbase's iteration count), the value comes from the distributed extension, and `inspect` marks it `assumed` rather than presenting it as observed. When a parameter this build does not follow rejects every candidate, `restore` says so instead of letting the output read as a wrong-password list.

## Development

```console
just verify      # local CI checks
just build-all   # cross-build the three release targets
just build-dist  # cross-build and copy binaries to dist/hack-wallet-data-<target>[.exe]
```

Run the cross-build recipes on macOS with its SDK installed. `just build-dist` leaves any release archives in `dist/release/` untouched.

## Limitations (v0.1)

- Google Chrome only; no Firefox or other Chromium browsers.
- All six wallets complete the full recovery path in **wallet-password** mode. A Windows Hello–bound Trust profile is preserved and identified but cannot be recovered from the offline copy alone.
- Current logical LevelDB entries only; overwritten entries, GPU cracking, and direct LevelDB or vault-JSON input are out of scope.
- No desktop or mobile wallets. Imported private keys are not recovered, only mnemonics.

An `.hwd` file still contains sensitive encrypted wallet material and may carry recovery-critical device metadata. Store and transfer it accordingly, and never commit one to source control.

## License

Licensed under the [Apache License 2.0](LICENSE).
