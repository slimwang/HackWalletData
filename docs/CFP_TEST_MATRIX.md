# CFP Test Matrix

Last updated: 2026-07-17

This matrix records tests performed against real Chrome profiles containing MetaMask, OKX Wallet, Phantom, Binance Wallet, and the later Trust Wallet experiment. Test passwords, Vault contents, and mnemonic phrases are intentionally omitted.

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

## Binance Wallet end-to-end

All three environments used Binance Wallet 1.18.0. Binance stores a browser-passworder-style `keyring-vault`: PBKDF2-HMAC-SHA256 derives a 32-byte key from the wallet password and a 32-byte salt, then AES-256-GCM authenticates and decrypts the HD keyring array. Current real Vaults use 600000 PBKDF2 iterations and a 16-byte IV.

| Platform | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | Pass, Binance plus the other three wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA256 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| macOS 26.5.2 ARM64 | Pass, Binance plus the other three wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA256 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | Pass, Binance plus the other three wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, PBKDF2-SHA256 600000 / AES-GCM | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

Each real decrypted payload contained an explicit `type: "hd"` keyring with `data.mnemonic`. Recovery accepts only that wallet-specific path and requires a valid BIP-39 checksum; it does not recursively search arbitrary strings or treat imported/private-key entries as mnemonic sources.

A password file containing all four wallet passwords recovered MetaMask, OKX, Phantom, and Binance from each platform-produced bundle with complete success. Binance was added after `.hwd` v1 was frozen and required no changes to the public `VaultRecord` or CLI.

## Trust Wallet experiment

Both analyzed environments used Trust Wallet 2.91.2. The Linux test Profile uses wallet-password mode. The current Windows test Profile uses a WebAuthn resident credential surfaced as Windows Hello. These are authentication-mode differences, not inherent Linux-versus-Windows storage rules.

| Platform | Authentication | Collect | Source unchanged | Inspect | Recovery result |
| --- | --- | --- | --- | --- | --- |
| Kali Linux AMD64, kernel 6.12.38 | Wallet password | Pass, Trust plus the four core wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, two PBKDF2 layers plus scrypt/AES-CTR StoredKey | Pass with correct password and expected checksum-valid mnemonic; wrong password exits 1 with no mnemonic |
| Windows AMD64 (`win-goad-host`) | Windows Hello | Core Vault and passkey records identified | Analysis-only; not a recovery acceptance row | Core Vault and StoredKey parameters parsed | This Hello-enabled Profile cannot be recovered from LevelDB alone; required WebAuthn `userHandle` is absent from LevelDB |

The password-mode path, validated on Linux, is:

```text
password
  -> PBKDF2-HMAC-SHA512(20000, dkLen=512 bytes)
  -> 0x-prefixed unlock secret
  -> PBKDF2-HMAC-SHA256(10000) / AES-256-GCM Vault
  -> Wallet Core StoredKey
  -> scrypt(N=16384,r=8,p=4) / Keccak MAC / AES-128-CTR
  -> checksum-valid mnemonic
```

The 512 value is bytes, not bits: the extension constant name is misleading, while Wallet Core's C++ binding passes it directly as `dkLen`.

This password-mode formula has no OS input, so a Windows Profile configured for password login should be recoverable by the same implementation. That case has not yet been verified on a real Windows password-mode Profile.

In the current Windows Hello-enabled Profile, `Biometrics.create()` generates a random 32-byte WebAuthn `user.id`. Windows Hello returns it later as `response.userHandle` only after required user verification. Its hex form decrypts `passkey:vault`, whose plaintext is the ordinary Trust Vault unlock secret. The copied LevelDB includes the encrypted passkey Vault and salts but not that random `userHandle`; this is therefore a materially different trust boundary from public device strings or password-only Vaults.

## Cross-platform bundle recovery

| Producer | Consumer | Result |
| --- | --- | --- |
| Windows AMD64 | macOS ARM64 | Inspect and recovery pass |
| Windows AMD64 | Linux AMD64 | Inspect and recovery pass |
| Linux AMD64 | macOS ARM64 | Inspect and recovery pass |
| Linux AMD64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Linux AMD64 | Inspect and recovery pass |

The same `.hwd` bytes were transferred between systems; no platform conversion was performed. All six producer/consumer directions were exercised independently with OKX, Phantom, and Binance present in the bundles. OKX proves that collection-time device inputs can make a device-bound Vault portable; Phantom proves that a two-layer Vault is portable when all required records are preserved together; Binance confirms direct password-encrypted keyring portability without device context.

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
- Binance quoted LevelDB value extraction, PBKDF2-SHA256 parameter parsing, 16-byte AES-GCM IV, and source immutability.
- Binance HD keyring string/numeric-array mnemonic recovery, non-HD exclusion, wrong-password authentication failure, and BIP-39 checksum rejection.
- Trust multi-record extraction, 512-byte PBKDF2-HMAC-SHA512 compatibility, 16-byte AES-GCM IV, Wallet Core scrypt/Keccak/AES-CTR StoredKey recovery, wrong-password rejection, StoredKey MAC corruption detection, BIP-39 checksum validation, and source immutability.
- Collector profile discovery, isolated copy, source immutability, and cleanup.
- `.hwd` round trip, SHA-256 validation, refusal to overwrite, and temporary-file cleanup.
- Password-file candidate scheduling and partial-result aggregation.
- CLI help, version, inspect, correct-password recovery, wrong-password rejection, and usage exits.

## CFP work still pending

- Multi-profile real-environment validation.
- Convert these results into the final demo script and CFP evidence table.

The original three-wallet target is complete and Binance adds a fourth full cross-platform implementation. Trust adds a platform-independent password-mode implementation, currently validated on Linux, plus a documented Windows Hello boundary. The `.hwd` v1 public record shape and core CLI remain frozen: all implementations use wallet-specific `RawVault` JSON without changing the common `VaultRecord` fields or adding a public normalized cryptographic model.

Windows ARM64 real-machine validation, formal release checksums, GoReleaser, final acknowledgements/license text, and public Git-history cleanup remain post-CFP release work.
