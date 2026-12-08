# HackWalletData

[![CI](https://github.com/slimwang/HackWalletData-public/actions/workflows/ci.yml/badge.svg)](https://github.com/slimwang/HackWalletData-public/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/slimwang/HackWalletData-public?sort=semver)](https://github.com/slimwang/HackWalletData-public/releases/latest) [![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/slimwang/HackWalletData-public/blob/main/LICENSE) ![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-informational)

HackWalletData collects the encrypted vaults of browser-extension wallets into one portable `.hwd` file, then recovers their checksum-valid mnemonic phrases offline **when the wallet password is among the candidates you supply**, one password or a list. It replays each wallet's own unlock path for those candidates only: no brute force, no GPU cracking.

> **Authorized use only.** Run it only on systems and wallet data you own or are explicitly authorized to test. A recovered mnemonic grants full control over a wallet's assets.

[How it works](#how-it-works) · [Install](#install) · [Quick start](#quick-start) · [Commands](#commands) · [Build and test](#build-and-test) · [Lab playbook](playbook.md)

## How it works

```text
origin host                              any host, offline
Chrome profiles ── archive ──▶ case.hwd ──┬── inspect ──▶ what each vault needs
                                          └── restore ──▶ results/mnemonic.json
```

- `archive` reads the browser on the origin host and writes one `.hwd` bundle. It never modifies the browser profile, and Chrome may stay open: its storage is copied to a private temp dir before anything reads it.
- `inspect` validates the bundle and describes every vault, without a password.
- `restore` tries candidate passwords against each vault offline. It prints each match as it recovers it and saves the results locally.

## Supported

|               |                                                                        |
| ------------- | ---------------------------------------------------------------------- |
| **Browser**   | Google Chrome                                                          |
| **Wallets**   | MetaMask · OKX · Phantom · Binance · Trust · Coinbase                  |
| **Platforms** | macOS (arm64) · Linux (amd64 and arm64, static musl) · Windows (amd64) |

Each wallet was set up in a real Chrome profile, then archived, inspected, and restored end to end, as the [lab playbook](playbook.md) describes. The current Rust build passed on macOS arm64 on 2026-11-30 with these extension versions:

| Wallet   | Extension | Key derivation, as `inspect --json` reports it |
| -------- | --------- | ---------------------------------------------- |
| MetaMask | 13.53.0.0 | PBKDF2-SHA256, recorded                        |
| OKX      | 4.21.0    | PBKDF2-SHA256, recorded; bound to the device   |
| Phantom  | 26.34.0   | scrypt, assumed (two layers)                   |
| Binance  | 1.27.0    | PBKDF2-SHA256, recorded                        |
| Trust    | 26.42.4   | PBKDF2-SHA512, then PBKDF2-SHA256, then scrypt |
| Coinbase | 3.150.0   | PBKDF2-SHA256, assumed                         |

The Linux amd64 lab last passed on 2026-11-24 with the earlier Go build (Trust 26.47.1), and the Windows amd64 lab last passed in 2026-07 on earlier versions. The Rust Windows amd64 binary successfully archived all six supported wallets on a Windows 11 ARM64 VMware Fusion guest under x64 emulation. The Rust Linux arm64 binary successfully archived OKX in a Kali Linux VMware Fusion guest. Evidence holds only for the versions it was gathered on. See [Wallet version drift](#wallet-version-drift).

## Install

Download a macOS arm64, Linux amd64, or Windows amd64 archive from the [latest release](https://github.com/slimwang/HackWalletData-public/releases/latest). On Linux arm64, build from source. To build and install with Rust 1.99 or later:

```console
cargo install --git https://github.com/slimwang/HackWalletData-public --locked hwd-cli
hack-wallet-data version
```

To build from a clone instead, see [Build and test](#build-and-test).

## Quick start

**1. Collect.** On the origin host, archive every supported wallet from the installed Chrome:

```console
$ hack-wallet-data archive -o case.hwd
[INF] archived 6 vault(s) to case.hwd
Browser  Profile  Wallet    Result  Vaults  Detail
chrome   Default  binance   ok      1
chrome   Default  coinbase  ok      1
chrome   Default  metamask  ok      1
chrome   Default  okx       ok      1
chrome   Default  phantom   ok      1
chrome   Default  trust     ok      1
```

**2. Inspect.** Anywhere, offline, without a password:

```console
$ hack-wallet-data inspect case.hwd
schema v1 · 6 vault(s) · 4cccf3c
vault-…  binance  binance-keyring-vault-v1  password  [vault]
vault-…  coinbase  coinbase-indexeddb-secrets-v1  password  [secret]
vault-…  metamask  metamask-keyring-controller-vault-v1  password  [vault]
vault-…  okx  okx-keyring-controller-v2  password  [vault]
vault-…  phantom  phantom-encrypted-storage-v1  password  [master_key, seed]
vault-…  trust  trust-wallet-extension-v2  password  [unlock_secret, vault, stored_key:…]
```

**3. Restore.** Try candidate passwords, one per line:

```console
$ hack-wallet-data restore case.hwd --password-file passwords.txt
binance/vault-…
  Password: "<matched password>"
  Mnemonic: <recovered phrase>
…
[INF] wrote 6 recovered mnemonic(s) to results
[INF] restore summary: 6 vault(s) recovered; 0 failed
```

`results/mnemonic.json` gets one entry per recovered mnemonic, including the matched password. On Unix the file is readable by its owner only:

```json
[
    {
        "vault_id": "vault-…",
        "wallet": "binance",
        "browser": "chrome",
        "profile": "Default",
        "mnemonic": "<recovered phrase>",
        "password": "<matched password>"
    }
]
```

This example uses a lab Chrome profile that holds all six wallets; vault IDs and secrets are replaced with placeholders. **For the complete tutorial, from installing the wallets, importing a test mnemonic, and setting passwords to recovering and verifying the phrase, follow the [lab playbook](playbook.md).**

## Commands

Every command takes `-h` for its flags and `-v` for debug logging, and `hack-wallet-data version` prints the version, commit, build date, and compiler.

### `archive`: collect vaults into a bundle

| Flag | Default | Meaning |
| --- | --- | --- |
| `-b, --browser` | every supported browser | Browser to read: `chrome` |
| `-p, --profile-path` | the installed browser | A user-data dir, or one profile dir as `chrome://version` shows it; requires `-b` |
| `-w, --wallet` | every wallet | Comma-separated subset of `binance`, `coinbase`, `metamask`, `okx`, `phantom`, `trust` |
| `-o, --output` | `wallet-data.hwd` | Bundle path; an existing file is refused |

Without `-p`, `archive` reads every profile of the installed Chrome: `~/Library/Application Support/Google/Chrome` on macOS, `~/.config/google-chrome` on Linux (or under `$XDG_CONFIG_HOME`), and `%LOCALAPPDATA%\Google\Chrome\User Data` on Windows. It ends with one row per profile and wallet: `ok`, `absent` (no storage, or storage without a vault), `partial`, or `error`, with the reason in the `Detail` column.

Archive OKX on the host where its vault was set up. On Linux, `archive` records the CPU model name Chrome reports, including an empty string on some ARM64 guests.

### `inspect`: describe a bundle without a password

`hack-wallet-data inspect case.hwd` prints one line per vault: its ID, wallet, vault format, authentication (`password`, or `webauthn-platform` for a vault bound to the operating system's authenticator), and the encrypted layers recovery must open. `--json` adds each layer's cipher and key derivation: the algorithm, its cost, and whether that cost was `recorded` in the vault, a wallet `default`, or `assumed` from the extension's code.

### `restore`: recover mnemonics offline

| Flag | Default | Meaning |
| --- | --- | --- |
| `--password-file` |  | Candidates, one per line, used exactly as written; blank lines and repeats are skipped |
| `--password` |  | One candidate; it lands in shell history, so prefer the file |
| `-w, --wallet` | every wallet in each bundle | Restore only these wallets |
| `-f, --format` | `json` | `json` or `csv` |
| `-d, --dir` | `results` | Result directory |
| `--workers` | every CPU | Parallel attempts per vault |

Run `hack-wallet-data restore --password-file passwords.txt` to restore all regular `.hwd` files at the top level of the current directory. The same candidates are used for each bundle, in filename order. Results go into per-bundle directories, such as `results/mac/mnemonic.json` for `mac.hwd`. Pass a bundle path to restore just that file and write directly to the result directory.

Each bundle checks for an existing `mnemonic.json` or `mnemonic.csv` of the requested format before recovery. In batch mode, the command reports failures and continues with the remaining bundles. An empty scan is an error.

With neither password flag, `restore` prompts on an interactive terminal. For each recovered vault, it immediately prints the matched password (quoted and escaped) and any recovered mnemonics to stdout. Stderr shows the counts of recovered and failed vaults, followed by a bundle summary in batch mode. JSON includes the exact matched password. CSV omits it.

**Keep stdout and result files private.** They contain plaintext wallet secrets. To save the results without displaying secrets, append `> /dev/null` (macOS/Linux) or `> $null` (PowerShell). The summary still appears on stderr.

A vault whose recorded cost exceeds fixed bounds (10M PBKDF2 blocks; scrypt over 1 GiB or 2²⁴ blocks) is refused before any attempt, so a crafted bundle cannot stall the machine. When no candidate opens a vault, `restore` names the possible causes: the password is missing from the list, the wallet changed a key-derivation parameter this build does not follow, or, for OKX, the profile was archived on another machine.

### Exit codes

|  Code | Meaning                                                |
| ----: | ------------------------------------------------------ |
|   `0` | Complete success                                       |
|   `1` | Failed with no valid result                            |
|   `2` | Command-line usage error                               |
|   `3` | Partial success: a valid result plus a failure         |
| `130` | Interrupted with Ctrl+C; a second Ctrl+C exits at once |

## Build and test

You need [mise](https://mise.jdx.dev) and [just](https://just.systems), plus [GoReleaser](https://goreleaser.com) v2 for `just snapshot` only.

```console
git clone https://github.com/slimwang/HackWalletData-public
cd HackWalletData-public
mise install    # Rust 1.99.1 with the cross-build targets, cargo-deny, cargo-machete, cargo-zigbuild, zig
just verify     # everything CI checks: format, clippy, tests, English-only, cargo-deny, cargo-machete
just build      # release binary for this host
./target/release/hack-wallet-data version
```

`mise install` reads `rust-toolchain.toml` and `mise.toml`. Without mise, rustup applies `rust-toolchain.toml` by itself; install the other tools at the versions `mise.toml` pins.

| Recipe | What it does |
| --- | --- |
| `just build` | Release binary at `target/release/hack-wallet-data`, stamped with the version, commit, build date, and rustc version |
| `just test` | All unit tests, plus end-to-end runs of the binary over a fake Chrome profile |
| `just verify` | `fmt-check`, `lint`, `test`, `english`, `deny`, `machete`; run it before every push |
| `just fmt` | Format the code; `just lint-fix` applies clippy's fixes |
| `just update-snapshots` | Rewrite the CLI output snapshots after an intended output change, then review the diff |
| `just build-all` | Cross-build macOS arm64, Linux amd64 and arm64, and Windows amd64 with cargo-zigbuild into `target/<target>/release/` |
| `just build-dist` | `just build-all`, then copy each binary to `dist/hack-wallet-data-<target>`, with `.exe` for Windows; `dist/release/` stays untouched |
| `just snapshot` | Release archives and `checksums.txt` in `dist/release/`, built as the Release workflow builds them |
| `just clean` | Remove `dist/`, `./wallet-data.hwd`, and the cargo build output |

The end-to-end tests pin `--help` and command output in `crates/hwd-cli/tests/snapshots/` and check that `restore` includes recovered secrets in stdout and JSON but not in diagnostics. They use synthetic vaults only; real wallets are checked by the [lab playbook](playbook.md). Run `just build-all`, `just build-dist`, and `just snapshot` on macOS: the macOS target links Apple frameworks whose SDK only macOS ships.

CI runs the same lint gate, the tests on Linux, macOS, and Windows, and a cross-build of every `just build-all` target. The Release workflow builds the archives on macOS: a snapshot whenever a release input changes, and a release when dispatched with a tag.

<details>
<summary>Architecture &amp; crate layout</summary>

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

Wallet modules parse third-party extension data with `serde_json`, requiring every field the extension always writes and defaulting only the ones older versions omit. The bundle, this tool's own format, is read strictly.

</details>

## The `.hwd` bundle

A bundle holds one record per encrypted vault (one per wallet and profile, and one per seed for Phantom) plus the collection context recovery needs: never the raw LevelDB directory, and nothing recovery does not require. Without the password, a bundle reveals no address or public key.

Every record carries a deterministic **vault ID** that hashes its identity fields with the canonical ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) form of the raw vault, so loading recomputes it and rejects any record whose contents were altered, and the same vault hashes identically on every platform. Each wallet's vault format has a stable tag, shown by `inspect`; a build decodes only the formats it lists and refuses any other instead of guessing:

| Wallet   | Format                                 |
| -------- | -------------------------------------- |
| binance  | `binance-keyring-vault-v1`             |
| coinbase | `coinbase-indexeddb-secrets-v1`        |
| metamask | `metamask-keyring-controller-vault-v1` |
| okx      | `okx-keyring-controller-v2`            |
| phantom  | `phantom-encrypted-storage-v1`         |
| trust    | `trust-wallet-extension-v2`            |

A bundle still holds sensitive encrypted wallet material and may carry recovery-critical device metadata. Store and transfer it accordingly, and never commit one to source control.

## Wallet version drift

Recovery reproduces a wallet's own unlock path, so a wallet that changes a key-derivation parameter changes what recovery must do. Where the parameter is recorded with the vault, HackWalletData reads it; where a wallet never records it (Phantom's scrypt cost, Coinbase's iteration count), the value comes from the distributed extension, and `inspect --json` marks it `assumed` rather than presenting it as observed. When a parameter this build does not follow rejects every candidate, `restore` says so instead of letting the output read as a wrong-password list.

## Limitations

- Google Chrome only; no Firefox or other Chromium browsers.
- All six wallets complete the full recovery path in **wallet-password** mode. A Windows Hello–bound Trust profile is preserved and identified but cannot be recovered from the offline copy alone.
- Current logical LevelDB entries only; overwritten entries, GPU cracking, and direct LevelDB or vault-JSON input are out of scope.
- No desktop or mobile wallets. Imported private keys are not recovered, only mnemonics.

## License

Licensed under the [MIT License](https://github.com/slimwang/HackWalletData-public/blob/main/LICENSE).
