# HackWalletData

HackWalletData is a research tool that collects encrypted browser-extension wallet Vaults and recovers checksum-valid mnemonic phrases when supplied with the correct wallet password.

The current v0.1 scope is intentionally narrow: Google Chrome; MetaMask, OKX Wallet, Phantom, Binance Wallet, Trust Wallet, and Coinbase Wallet; and Windows AMD64, macOS ARM64, and Linux AMD64. The immediate goal is a stable, reproducible Black Hat Europe CFP demonstration. All six wallets implement the full encrypted-data-to-mnemonic recovery path when configured for wallet-password login. Trust Wallet has additionally been tested with Windows Hello: its encrypted passkey bridge is preserved and inspected, while recovery reports the platform-authentication dependency as unsupported instead of treating it as a wrong password.

> Use this tool only on systems and wallet data that you own or are explicitly authorized to test. A recovered mnemonic grants control over wallet assets.

## Build

Go 1.27 is required by the current module:

```console
go build -o HackWalletData ./cmd/HackWalletData
```

Release metadata can be injected with `-ldflags` later; development builds report version `dev`.

## Usage

Running the binary without a command is equivalent to `collect`:

```console
HackWalletData
HackWalletData collect
HackWalletData collect -o case.hwd
```

The default output is `Vaults.hwd`. Collection scans every Chrome profile for every currently supported wallet extension, copies each matching LevelDB directory into an isolated temporary directory, extracts current logical Vault records, writes the bundle, and removes the temporary directory. Chrome may remain open during collection. The collector never opens the source LevelDB for writing, and it rejects a target copy if the source file set, size, or modification time changes while that target is being copied.

Inspect an encrypted bundle without attempting recovery:

```console
HackWalletData inspect Vaults.hwd
```

Recover with one password or a file containing one candidate per line:

```console
HackWalletData recover --password 'wallet password' Vaults.hwd
HackWalletData recover --password-file passwords.txt Vaults.hwd
HackWalletData recover --password-file passwords.txt -o recovered.json Vaults.hwd
```

When neither password option is supplied, HackWalletData prompts on an interactive terminal. `--password` and `--password-file` are mutually exclusive. Password-file recovery includes the matched password in its JSON result; single-password recovery does not.

Other commands are deliberately minimal:

```console
HackWalletData version
HackWalletData --help
```

Output files are never intentionally overwritten. `.hwd` and recovery files are created through a same-directory temporary file, synchronized, and renamed; Unix permissions are `0600`.

## Current `.hwd` schema (v1)

The bundle uses schema version 1. MetaMask and the structurally different, device-bound OKX Wallet format validated this public record contract before it was frozen; Phantom, Binance, both Trust Wallet authentication shapes, and Coinbase's IndexedDB record subsequently fit the same contract without changes. The bundle contains only wallet-specific encrypted Vault records, recovery-critical collection context, and source labels. It does not contain the copied LevelDB directory or a normalized cryptographic model. Each record includes:

- a deterministic Vault ID;
- wallet, browser, non-absolute profile label, and wallet-specific format;
- the raw encrypted Vault JSON;
- SHA-256 of the compact raw Vault JSON;
- optional extraction warnings.

The raw Vault is the source of truth. `inspect` and `recover` invoke the wallet-specific parser each time, and bundle loading rejects an invalid Vault hash. A wallet may define its own raw JSON envelope when recovery depends on facts outside the encrypted blob. For example, an OKX record preserves the exact `KeyringController` value plus the Chrome platform, extension ID, and CPU model used by its device-bound password derivation; these fields are covered by the record SHA-256.

## Internal boundaries

```text
Collection:
Chrome Collector -> temporary LevelDB copy -> Wallet Extractor -> VaultRecord -> .hwd

Recovery:
.hwd -> Wallet Parser -> Password Candidates -> Wallet Decryptor
     -> Wallet Recovery -> checksum-valid mnemonic
```

- `internal/collector/chrome` discovers profiles and copies LevelDB files. It does not parse wallet records or decrypt data.
- `internal/wallet/metamask` owns MetaMask extraction, Vault parsing, decryption, and mnemonic recovery.
- `internal/wallet/okx` independently owns OKX extraction, device-factor capture, Vault parsing, decryption, and mnemonic recovery.
- `internal/wallet/phantom` independently owns Phantom master-key/seed extraction, two-layer decryption, and entropy-to-mnemonic recovery.
- `internal/wallet/binance` independently owns Binance keyring-Vault extraction, PBKDF2/AES-GCM decryption, and HD-keyring recovery.
- `internal/wallet/trust` owns Trust Wallet record aggregation, the password-derived Vault path, Wallet Core StoredKey decryption, and mnemonic recovery.
- `internal/wallet/coinbase` owns Coinbase IndexedDB record extraction, V8 string-property parsing, per-account PBKDF2/AES-GCM decryption, and mnemonic recovery.
- `internal/types` defines the shared vocabulary every other package speaks: Vault records, warnings, extension storage kinds, the authentication methods, and the rejected-candidate sentinel.
- `internal/wallet` is the registry. It declares the `Wallet` interface each wallet package implements and is the single place a new wallet is registered; the CLI dispatches through it and never names a wallet directly.
- `internal/bundle` owns `.hwd` validation and writing.
- `internal/recovery` owns password candidate scheduling and result aggregation.
- `internal/app` connects those components to the single CLI binary.

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Complete success |
| 1 | Execution failed with no valid result |
| 2 | Command-line usage error |
| 3 | Partial success with a valid result produced |

## Verification

Run the automated suite with:

```console
go test ./...
go vet ./...
```

The current real-environment matrix is recorded in [docs/CFP_TEST_MATRIX.md](docs/CFP_TEST_MATRIX.md).
The MetaMask `chrome.storage.local` LevelDB layouts, browser-passworder Vault format, PBKDF2/AES-GCM recovery, and cross-platform security implications are documented in [docs/METAMASK_TECHNICAL_ANALYSIS.md](docs/METAMASK_TECHNICAL_ANALYSIS.md).
The OKX storage format, device-bound key derivation, recovery formula, implementation choices, and security implications are documented in [docs/OKX_TECHNICAL_ANALYSIS.md](docs/OKX_TECHNICAL_ANALYSIS.md).
The Phantom encrypted-storage format, two-layer key hierarchy, scrypt/SecretBox recovery, and entropy conversion are documented in [docs/PHANTOM_TECHNICAL_ANALYSIS.md](docs/PHANTOM_TECHNICAL_ANALYSIS.md).
The Binance keyring-Vault format, browser-passworder encryption flow, HD-keyring schema, and cross-platform recovery are documented in [docs/BINANCE_TECHNICAL_ANALYSIS.md](docs/BINANCE_TECHNICAL_ANALYSIS.md).
The Trust Wallet password path, Wallet Core StoredKey format, and Windows Hello/WebAuthn boundary are documented in [docs/TRUST_WALLET_TECHNICAL_ANALYSIS.md](docs/TRUST_WALLET_TECHNICAL_ANALYSIS.md).
The Coinbase IndexedDB record shape, V8 serialization boundary, per-secret PBKDF2/AES-GCM recovery, and security implications are documented in [docs/COINBASE_TECHNICAL_ANALYSIS.md](docs/COINBASE_TECHNICAL_ANALYSIS.md).

## v0.1 limitations

- Google Chrome only; no Firefox or other Chromium browsers.
- MetaMask, OKX Wallet, Phantom, Binance Wallet, Trust Wallet password mode, and Coinbase Wallet are implemented; all six complete the full recovery path.
- Trust Wallet password-mode collection and recovery are validated on Windows AMD64, macOS ARM64, and Linux AMD64.
- Coinbase Wallet IndexedDB collection and recovery are validated on Windows AMD64, macOS ARM64, and Linux AMD64, including all six cross-platform bundle directions.
- A Windows Hello-enabled Trust Wallet Profile is preserved in `.hwd` and identified as `webauthn-platform`, but cannot currently be recovered from its offline LevelDB copy alone.
- Current logical LevelDB records only; overwritten-record recovery is out of scope.
- No desktop/mobile wallets, imported-keyring recovery, GPU cracking, direct LevelDB input, or direct Vault JSON input.
- Legacy MetaMask Vault formats are best-effort and do not block the CFP demo.

An `.hwd` file still contains sensitive encrypted wallet material and may contain recovery-critical device metadata. Store and transfer it accordingly, and never commit it to source control.
