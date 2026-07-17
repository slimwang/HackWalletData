# CFP Test Matrix

Last updated: 2026-07-17

This matrix records tests performed against real Chrome profiles containing MetaMask, OKX Wallet, and Phantom. Test passwords, Vault contents, and mnemonic phrases are intentionally omitted.

## MetaMask end-to-end

| Platform | Browser | MetaMask | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | Chrome 146.0.7680.80 | 13.39.1 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| macOS 26.5.2 ARM64 | Chrome 150.0.7871.115 | 13.39.1 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | Chrome 150.0.7871.124 | 13.39.2 | Pass, 1 Vault | Pass, SHA-256 before/after identical | Pass, PBKDF2 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

The Windows profile stores `KeyringController` as a logical LevelDB record. The macOS/Linux-era extension state can also use a `data` aggregate containing `KeyringController`. Both layouts are covered by Extractor tests without changing `VaultRecord` or `.hwd`.

## OKX Wallet end-to-end

All three environments used OKX Wallet 4.8.9. The real Vaults enabled OKX device-bound password derivation with Chrome platform OS, extension ID, and CPU model.

| Platform | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | Pass, OKX plus MetaMask in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA256 895660 / AES-GCM / device factor v1 | Pass, expected checksum-valid mnemonic | Pass, no mnemonic output |
| macOS 26.5.2 ARM64 | Pass, OKX plus MetaMask in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA256 727664 / AES-GCM / device factor v1 | Pass, expected checksum-valid mnemonic | Pass, no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | Pass, OKX plus MetaMask in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA512 647475 / AES-GCM / device factor v1 | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

A password file containing both wallet passwords recovered both Vaults from the same macOS-produced bundle and returned complete success. OKX therefore validates multi-wallet collection and recovery as well as a cryptographic/storage shape that is not modeled after MetaMask.

## Phantom end-to-end

All three environments used Phantom 26.21.1. Phantom stores a password-encrypted random master key and separately encrypts each seed record with that master key. Both layers use scrypt (`N=4096`, `r=8`, `p=1`, 32-byte output) and XSalsa20-Poly1305 SecretBox. The decrypted seed stores BIP-39 entropy rather than mnemonic text.

| Platform | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | Pass, Phantom plus MetaMask and OKX in one bundle | Pass, SHA-256 set before/after identical | Pass, two encrypted-storage v1 layers | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| macOS 26.5.2 ARM64 | Pass, Phantom plus MetaMask and OKX in one bundle | Pass, SHA-256 set before/after identical | Pass, two encrypted-storage v1 layers | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | Pass, Phantom plus MetaMask and OKX in one bundle | Pass, SHA-256 set before/after identical | Pass, two encrypted-storage v1 layers | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

A password file containing all three wallet passwords recovered MetaMask, OKX, and Phantom from one macOS-produced bundle and returned complete success. Phantom confirms that `.hwd` v1 also accommodates a shared encrypted master key, multiple independently encrypted seed records, Base58 binary fields, scrypt, SecretBox, and entropy-based recovery without changing the public `VaultRecord`.

## Cross-platform bundle recovery

| Producer | Consumer | Result |
| --- | --- | --- |
| Windows AMD64 | macOS ARM64 | Inspect and recovery pass |
| Windows AMD64 | Linux AMD64 | Inspect and recovery pass |
| Linux AMD64 | macOS ARM64 | Inspect and recovery pass |
| Linux AMD64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Linux AMD64 | Inspect and recovery pass |

The same `.hwd` bytes were transferred between systems; no platform conversion was performed. All six producer/consumer directions were exercised independently with both OKX and Phantom. OKX proves that collection-time device inputs can make a device-bound Vault portable; Phantom proves that an ordinary two-layer Vault is naturally portable when all required records are preserved together.

## Automated coverage

- MetaMask string mnemonic and numeric-array mnemonic recovery.
- BIP-39 checksum rejection.
- PBKDF2 iteration parsing, including 600000 and legacy default behavior.
- Wrong-password authentication failure.
- Top-level and aggregate-state MetaMask extraction layouts.
- OKX `KeyringController` and `backupKeyring` extraction without source writes.
- OKX device-factor v1 derivation, PBKDF2-SHA256 and PBKDF2-SHA512, device-factor validation, and no-device-binding mode.
- OKX string mnemonic recovery and BIP-39 checksum validation.
- Phantom encryption-key plus seed-record extraction, including multiple seed records and per-seed warnings.
- Phantom Base58 decoding, two scrypt/XSalsa20-Poly1305 layers, wrong-password authentication failure, and seed-layer corruption detection.
- Phantom numeric-object and array entropy decoding, identifier consistency, entropy-length validation, and BIP-39 generation.
- Collector profile discovery, isolated copy, source immutability, and cleanup.
- `.hwd` round trip, SHA-256 validation, refusal to overwrite, and temporary-file cleanup.
- Password-file candidate scheduling and partial-result aggregation.
- CLI help, version, inspect, correct-password recovery, wrong-password rejection, and usage exits.

## CFP work still pending

- Multi-profile real-environment validation.
- Convert these results into the final demo script and CFP evidence table.

The three-wallet target is complete. The `.hwd` v1 public record shape and core CLI remain frozen: MetaMask, OKX, and Phantom all use wallet-specific `RawVault` JSON without changing the common `VaultRecord` fields or adding a public normalized cryptographic model.

Windows ARM64 real-machine validation, formal release checksums, GoReleaser, final acknowledgements/license text, and public Git-history cleanup remain post-CFP release work.
