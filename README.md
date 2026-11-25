# HackWalletData

HackWalletData is a research tool that collects encrypted browser-extension wallet vaults and recovers checksum-valid mnemonic phrases when supplied with the correct wallet password.

Collection runs on the origin host and writes a single `.hwd` bundle; inspection and recovery run offline on the analyst host from that bundle alone.

> Use this tool only on systems and wallet data you own or are explicitly authorized to test. A recovered mnemonic grants full control over a wallet's assets.

## Scope

The current v0.1 scope is intentionally narrow:

- **Browser:** Google Chrome.
- **Wallets:** MetaMask, OKX Wallet, Phantom, Binance Wallet, Trust Wallet, Coinbase Wallet.
- **Platforms:** Windows AMD64, macOS ARM64, Linux AMD64.

All six wallets complete the full encrypted-data-to-mnemonic path when configured for wallet-password login. Trust Wallet has also been exercised with Windows Hello: its encrypted passkey bridge is preserved and inspected, while recovery reports the platform-authentication dependency as unsupported rather than as a wrong password.

## Build

Go 1.27 is required.

```console
just build
# or
go build -o hack-wallet-data ./cmd/hack-wallet-data
```

A plain build reports its VCS revision as the version, or `dev` when none is available; release metadata is injected with `-ldflags`. Cross-platform binaries build into `dist/` with `just build-all`. `just snapshot` builds the release archives (`tar.gz`, `zip` for Windows) and `checksums.txt` into `dist/release/` with GoReleaser, as the manually run Release workflow does before it publishes a tag.

## Usage

Three commands cover the whole flow: `archive` collects, `inspect` describes, `restore` recovers. `-v` enables debug logging on any command.

### archive — collect vaults into a bundle

```console
hack-wallet-data archive
hack-wallet-data archive -o case.hwd
hack-wallet-data archive -b chrome -p /path/to/user-data-dir -o case.hwd
```

- `-b, --browser` selects the browser (`all` by default).
- `-p, --profile-path` reads a specific user data directory instead of the installed default — how a controlled test profile is collected without touching a daily browser profile. A profile directory, the Profile Path that `chrome://version` shows, reads that one profile alone. It requires a single `-b`.
- `-w, --wallet` restricts the wallets, e.g. `-w metamask,trust`.
- `-o, --output` sets the bundle path (default `wallet-data.hwd`); an existing file is refused before any profile is read.

Collection runs in stages: it discovers every Chrome profile that holds storage for a supported wallet, plans one extraction per selected wallet and profile, copies each planned LevelDB directory into an isolated temporary directory, extracts the vaults from the current logical entries, writes the bundle, and removes the copies. Chrome may stay open. The collector never opens the source LevelDB for writing, and rejects a copy whose source file set, size, or modification time changed mid-copy.

`archive` ends with a summary table on stderr, one row per profile and wallet:

```text
Browser  Profile  Wallet    Result  Vaults  Detail
chrome   Default  metamask  ok      1
chrome   Default  okx       absent  0       no vault in extension storage: no KeyringController or backupKeyring entry
chrome   Default  phantom   absent  0
```

- `ok` / `partial` contributed vaults; `partial` also skipped a storage entry it could not read.
- `absent` means the extension keeps no storage in that profile, or storage without a wallet in it (as before onboarding).
- `error` means the storage could not be read, copied, or recognized.

Every `error` and `partial` row makes the exit status `3`; `absent` never does. The bundle stores the same summary, so whoever restores it sees what collection missed.

### inspect — describe a bundle without a password

```console
hack-wallet-data inspect wallet-data.hwd
hack-wallet-data inspect wallet-data.hwd --json
```

Prints one row per key derivation, so vaults of unrelated wallets compare side by side: the algorithm, its cost, and whether that cost was `recorded` in the vault, a `default` the wallet used before recording one, or `assumed` from the extension's code. No password is required and no recovery is attempted.

```text
Bundle schema 1, written by hack-wallet-data v0.1.0: 6 vault(s)

Vault                   Wallet    Profile         Auth      KDF            Cost               Source    Layer
vault-32b70ccbf6c0229c  binance   chrome/Default  password  pbkdf2-sha256  600000 iterations  recorded  vault
vault-fb962b2c869d66c9  coinbase  chrome/Default  password  pbkdf2-sha256  300000 iterations  assumed   secret
vault-daeaa7efdd4e9d17  metamask  chrome/Default  password  pbkdf2-sha256  600000 iterations  recorded  vault
vault-b7fb5de545f3a855  okx       chrome/Default  password  pbkdf2-sha256  661791 iterations  recorded  vault
vault-2f6b4d05f601a15c  phantom   chrome/Default  password  scrypt         N=4096 r=8 p=1     assumed   master_key
                                                            scrypt         N=4096 r=8 p=1     assumed   seed
vault-4afeff2da8f1feb3  trust     chrome/Default  password  pbkdf2-sha512  210000 iterations  recorded  unlock_secret
                                                            pbkdf2-sha256  10000 iterations   assumed   vault
                                                            scrypt         N=16384 r=8 p=4    recorded  stored_key:1ba7b401-3a48-47ea-b3e2-73e79b3ebbc7
```

`--json` prints the whole report, every vault described in the same terms whatever its wallet: its authentication method, then its encryption layers in unlock order, each a key derivation (algorithm, cost, salt and key size) and the cipher the derived key opens. Wallet-specific facts, such as OKX's device binding or the Trust Wallet StoredKeys, follow under `details`, and the archive summary the bundle keeps follows the vaults.

```json
{
    "id": "vault-…",
    "wallet": "metamask",
    "browser": "chrome",
    "profile": "Default",
    "format": "metamask-keyring-controller-vault-v1",
    "authentication": "password",
    "layers": [
        {
            "name": "vault",
            "kdf": {
                "algorithm": "pbkdf2-sha256",
                "iterations": 600000,
                "salt_bytes": 32,
                "key_bytes": 32,
                "params": "recorded"
            },
            "cipher": {
                "algorithm": "aes-256-gcm",
                "nonce_bytes": 16,
                "data_bytes": 3100
            }
        }
    ]
}
```

Each key derivation says where its cost parameters come from: `recorded` in the vault, a `default` the wallet used before it recorded them, or `assumed` from the extension's code because the wallet never records them.

### restore — recover mnemonics offline

```console
hack-wallet-data restore wallet-data.hwd --password-file passwords.txt
hack-wallet-data restore wallet-data.hwd --password 'wallet password'
hack-wallet-data restore wallet-data.hwd -w metamask,trust -f csv -d out
```

- `--password-file` takes one candidate per line; `--password` takes a single candidate (it lands in shell history — prefer the file). The two are mutually exclusive, and `restore` prompts on an interactive terminal when neither is given.
- `-w, --wallet` restores only the named wallets.
- `-f, --format` is `json` (default) or `csv`; `-d, --dir` sets the result directory (default `results`).
- `--workers` caps parallel attempts per vault (`0`, the default, uses every CPU).

Recovered mnemonics are written to `results/mnemonic.json` (or `mnemonic.csv`). The matched password is never written to the result.

A raw vault records its own key-derivation cost, so `restore` refuses a vault that would cost more than fixed bounds before trying any candidate: 10,000,000 PBKDF2 hash blocks, and for scrypt 1 GiB of memory and 2^24 blocks. Every vault in the lab costs a small fraction of that, so a crafted bundle cannot stall the machine.

### Other commands

```console
hack-wallet-data version
hack-wallet-data --help
```

Exit status is `0` on full success, `2` on a usage error, `3` on partial success (a valid result plus a failure), and `1` otherwise. Output files are never intentionally overwritten: a `.hwd` or result file is written through a same-directory temporary file, synchronized, renamed, and created `0600` on Unix.

## The `.hwd` bundle (schema v1)

The bundle is schema version 1, and this build reads only that version. It holds wallet-specific encrypted vault records, recovery-critical collection context, and source labels — not the copied LevelDB directory and not a normalized cryptographic model. Each record carries:

- a deterministic **vault ID**, derived from the identity fields and the canonical (RFC 8785) form of the raw vault;
- wallet, browser, non-absolute profile label, and wallet-specific format;
- the raw encrypted vault JSON.

Beside the records, `summary` keeps one row per browser, profile, and wallet that `archive` looked at: its outcome, the number of vaults it contributed, and — for any row that is not `ok` — the error text and any storage entries the extractor skipped.

The raw vault is the source of truth; `inspect` and `restore` invoke the wallet-specific parser each time. The vault ID doubles as an integrity check: it hashes the identity fields with the canonical form of the raw vault, so loading recomputes it and rejects any record whose contents no longer match, while reformatting the same JSON — whitespace, string escaping, or member order — never invalidates a bundle. The reader rejects duplicate object members and invalid UTF-8, so a tampered record cannot decode two ways. A wallet may define its own raw JSON envelope when recovery depends on facts outside the encrypted blob: an OKX record, for example, preserves the exact `KeyringController` value plus the Chrome platform, extension ID, and CPU model its device-bound password derivation needs, and the ID covers those fields too. Each raw vault keeps only what recovery reads, so without its password a bundle shows no wallet address or public key: Trust's envelope keeps each StoredKey's cipher and KDF but not its account list, and records whether a passkey is set instead of copying the extension's 280 KB store.

Each wallet exposes a stable format tag, surfaced by `inspect --json`:

| Wallet   | Format                                 |
| -------- | -------------------------------------- |
| binance  | `binance-keyring-vault-v1`             |
| coinbase | `coinbase-indexeddb-secrets-v1`        |
| metamask | `metamask-keyring-controller-vault-v1` |
| okx      | `okx-keyring-controller-v2`            |
| phantom  | `phantom-encrypted-storage-v1`         |
| trust    | `trust-wallet-extension-v2`            |

## Architecture

```text
archive:  discover -> for each user data dir: plan -> capture -> extract -> bundle records -> .hwd
restore:  .hwd -> parse each vault once -> try the candidates against it -> checksum-valid mnemonics -> result file
```

To follow a run, start at `internal/app/archive.go` and read it top to bottom; `internal/app/restore.go` is the way back. Each command is one `app` function that returns what it did, and `cmd/hack-wallet-data` prints it and picks the exit code.

Imports point one way: `cmd` → `app` → the Chromium base and the wallet packages → shared packages. `internal/app` is the only package that knows both, and no wallet package imports another.

```text
cmd/hack-wallet-data                                     the CLI: flags, password candidates, every message, exit codes
internal/app                                             one file per command, each read top to bottom
internal/browser                                         the browser table, user data dirs, and profiles
  chromium                                               where Chromium keeps profiles and extension storage, and how to open it
internal/snapshot                                        private copies of extension storage, taken before anything reads it
internal/wallet                                          the wallet registry: one row per supported wallet
  binance, coinbase, metamask, okx, phantom, trust       one wallet each: its storage entries, vault format, and unlock
  passworder, keyring, storedjson                        formats several wallets share
  wallettest                                             synthetic storage and vaults for tests
internal/vault                                           what a wallet hands the pipeline: a sealed vault and its description
internal/bundle                                          the .hwd file and its records
internal/recovery                                        password candidates against one sealed vault, in parallel
internal/export                                          inspect's JSON and restore's result file
internal/indexeddb, mnemonic, privatefile, log, golden   small helpers
```

Each word means one thing throughout the code:

- A **browser** is a row of the browser table, and its **base** is what it is built on (Chromium).
- A **user data dir** is a browser's data directory, and unqualified, "dir" means one. A **profile** is one profile inside it.
- An **entry** is one key and value an extension keeps in its LevelDB storage. A **raw vault** is the encrypted JSON a wallet extracts from its entries.
- An **extraction** is one wallet's storage in one profile, and a **snapshot** is the private copy of a dir's planned storage.
- A **record** is one vault as the bundle keeps it, and a **candidate** is one password tried against it.

Wallet packages parse third-party extension data with `encoding/json`, whose lenient semantics match what extensions write; the bundle, this tool's own format, is read strictly with `encoding/json/v2`. The two meet at `jsontext.Value`, the raw vault, and `.golangci.yml` keeps each side to its packages.

## Exit codes

| Code | Meaning                                      |
| ---: | -------------------------------------------- |
|    0 | Complete success                             |
|    1 | Execution failed with no valid result        |
|    2 | Command-line usage error                     |
|    3 | Partial success with a valid result produced |

## Verification

```console
just verify
# or
go test ./...
go vet ./...
```

`just verify` is the core local gate: format check, lint, vet, and race tests.

## Wallet versions and parameter drift

Recovery reproduces a wallet's own unlock path, so a wallet that changes a key-derivation parameter changes what recovery must do. Where the parameter is recorded alongside the vault, HackWalletData reads it: MetaMask, OKX, Binance, and Trust are all driven by the stored value. Phantom does not record its scrypt cost parameters and Coinbase does not record its iteration count, so for those two the values are read from the distributed extension instead. `inspect` reports which case applies in each key derivation's `params` (`recorded`, `default`, or `assumed`), and never presents an assumed value as an observed one.

A parameter this build does not follow rejects every password candidate exactly as a wrong password does. `restore` says so when candidates are exhausted, rather than letting the result read as a wrong-password list. Trust Wallet has done this twice: it raised its unlock-secret count from 20000 to 210000 while leaving the Wallet Core StoredKey at 20000, so a single profile carries both, and 26.47.1 began recording a trust:vault count of 900000 where earlier versions derived with a fixed 10000.

## v0.1 limitations

- Google Chrome only; no Firefox or other Chromium browsers.
- All six wallets complete the full recovery path in wallet-password mode.
- Trust Wallet was validated on all three platforms against extension 2.91.2, then re-validated on macOS ARM64 against 26.42.4 and on Linux AMD64 against 26.47.1 after its key derivation changed; Windows has not been re-validated since 2.91.2.
- Coinbase Wallet was validated on all three platforms against extension 3.141.1, including all six cross-platform bundle directions.
- A Windows Hello-enabled Trust Wallet profile is preserved in `.hwd` and identified as `webauthn-platform`, but cannot currently be recovered from its offline LevelDB copy alone (established against 2.91.2, not re-checked since).
- A Trust Wallet profile whose wallet was deleted and re-imported leaves the vault naming a wallet list that was never written; recovery falls back to the StoredKeys that are present.
- Current logical LevelDB entries only; recovering overwritten entries is out of scope.
- No desktop/mobile wallets, imported-keyring recovery, GPU cracking, direct LevelDB input, or direct vault JSON input.
- Legacy MetaMask vault formats are best-effort.

An `.hwd` file still contains sensitive encrypted wallet material and may contain recovery-critical device metadata. Store and transfer it accordingly, and never commit it to source control.
