# CFP Test Matrix

Last updated: 2026-07-17

This matrix records tests performed against real Chrome and MetaMask profiles. Test passwords, Vault contents, and mnemonic phrases are intentionally omitted.

## MetaMask end-to-end

| Platform | Browser | MetaMask | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | Chrome 146.0.7680.80 | 13.39.1 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| macOS 26.5.2 ARM64 | Chrome 150.0.7871.115 | 13.39.1 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | Chrome 150.0.7871.124 | 13.39.2 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

The Windows profile stores `KeyringController` as a logical LevelDB record. The macOS/Linux-era extension state can also use a `data` aggregate containing `KeyringController`. Both layouts are covered by Extractor tests without changing `VaultRecord` or `.hwd`.

## Cross-platform bundle recovery

| Producer | Consumer | Result |
| --- | --- | --- |
| Windows AMD64 | macOS ARM64 | Inspect and recovery pass |
| Windows AMD64 | Linux AMD64 | Inspect and recovery pass |
| Linux AMD64 | macOS ARM64 | Inspect and recovery pass |

The same `.hwd` bytes were transferred between systems; no platform conversion was performed.

## Automated coverage

- MetaMask string mnemonic and numeric-array mnemonic recovery.
- BIP-39 checksum rejection.
- PBKDF2 iteration parsing, including 600000 and legacy default behavior.
- Wrong-password authentication failure.
- Top-level and aggregate-state MetaMask extraction layouts.
- Collector profile discovery, isolated copy, source immutability, and cleanup.
- `.hwd` round trip, SHA-256 validation, refusal to overwrite, and temporary-file cleanup.
- Password-file candidate scheduling and partial-result aggregation.
- CLI help, version, inspect, correct-password recovery, wrong-password rejection, and usage exits.

## CFP work still pending

- Complete recovery loops for two additional extension wallets; candidate brands are Coinbase Wallet, TronLink, and Binance Wallet, but brands are not hard requirements.
- Multi-profile and multi-wallet real-environment validation after the second wallet is implemented.
- Freeze `.hwd` v1 only after MetaMask and one structurally different wallet validate the record shape.
- Convert these results into the final demo script and CFP evidence table.

Windows ARM64 real-machine validation, formal release checksums, GoReleaser, final acknowledgements/license text, and public Git-history cleanup remain post-CFP release work.
