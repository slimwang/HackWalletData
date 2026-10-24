# CFP Test Matrix

Last updated: 2026-10-24

This matrix records tests performed against real Chrome profiles containing MetaMask, OKX Wallet, Phantom, Binance Wallet, Trust Wallet, and Coinbase Wallet. Test passwords, Vault contents, and mnemonic phrases are intentionally omitted.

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

## Trust Wallet end-to-end and authentication boundary

All analyzed environments used Trust Wallet 2.91.2. Linux, macOS, and Windows `Profile 1` use wallet-password mode. Windows `Default` uses a WebAuthn resident credential surfaced as Windows Hello. These are authentication-mode differences, not inherent OS storage rules.

| Platform | Authentication | Collect | Source unchanged | Inspect | Recovery result |
| --- | --- | --- | --- | --- | --- |
| Kali Linux AMD64, kernel 6.12.38 | Wallet password | Pass, Trust plus the four core wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, two PBKDF2 layers plus scrypt/AES-CTR StoredKey | Pass with correct password and expected checksum-valid mnemonic; wrong password exits 1 with no mnemonic |
| macOS 26.5.2 ARM64, `Default` | Wallet password | Pass, Trust plus the four core wallets in one bundle | Pass, SHA-256 set before/after identical | Pass, `authentication=password` plus all three cryptographic layers | Pass with correct password and expected checksum-valid mnemonic; wrong password exits 1 with no mnemonic |
| Windows AMD64 (`win-goad-host`), `Profile 1` | Wallet password | Pass, both Trust Profiles plus four core wallets in one bundle | Pass, both Trust LevelDB SHA-256 sets before/after identical | Pass, `authentication=password` plus all three cryptographic layers | Pass with correct password and expected checksum-valid mnemonic; wrong password exits 1 with no mnemonic |
| Windows AMD64 (`win-goad-host`), `Default` | Windows Hello | Pass; ordinary Vault, StoredKeys, `passkey:vault`, and passkey KDF are preserved in `.hwd` | Pass, both Trust LevelDB SHA-256 sets before/after identical | Pass, `authentication=webauthn-platform` | Recovery is explicitly skipped with the shared unsupported-authentication result; it is not reported as a password mismatch |

The password-mode path, validated on all three target platforms, is:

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

This password-mode formula has no OS input. The same implementation recovered the expected mnemonic from real password-mode Profiles on Windows, macOS, and Linux.

In the current Windows Hello-enabled Profile, `Biometrics.create()` generates a random 32-byte WebAuthn `user.id`. Windows Hello returns it later as `response.userHandle` only after required user verification. Its hex form decrypts `passkey:vault`, whose plaintext is the ordinary Trust Vault unlock secret. The copied LevelDB includes the encrypted passkey Vault and salts but not that random `userHandle`; this is therefore a materially different trust boundary from public device strings or password-only Vaults.

The Windows-produced bundle was recovered on macOS, and the macOS-produced bundle was recovered on Windows. Each password-mode Trust Vault produced the same expected checksum-valid mnemonic. The Windows Hello record remained portable and inspectable, but correctly remained unsupported on the other host as well.

## Coinbase Wallet end-to-end

MetaMask and Coinbase Wallet both ultimately use LevelDB. MetaMask uses the `chrome.storage.local` backing store under `Local Extension Settings`; Coinbase uses a separate Chrome IndexedDB LevelDB with `idb_cmp1` keys and V8-serialized values. Its `walletExt/secrets/secrets-id` record contains per-account encrypted mnemonic values. Each current entry uses a separate 32-byte salt and 12-byte IV; PBKDF2-HMAC-SHA256 derives a 32-byte AES-GCM key with 300000 iterations.

| Platform | Coinbase | Collect | Source unchanged | Inspect | Correct password | Wrong password |
| --- | --- | --- | --- | --- | --- | --- |
| Windows AMD64 (`win-goad-host`) | 3.141.1 | Pass, six wallets plus the second Trust Profile in one bundle | Pass, all Coinbase IndexedDB file hashes before/after identical | Pass, PBKDF2-SHA256 300000 / AES-GCM / one mnemonic account | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| macOS 26.5.2 ARM64 | 3.141.1 | Pass, all six wallets in one bundle | Pass, IndexedDB SHA-256 set before/after identical | Pass, PBKDF2-SHA256 300000 / AES-GCM / one mnemonic account | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |
| Kali Linux AMD64, kernel 6.12.38 | 3.141.1 | Pass, all six wallets in one bundle | Pass, IndexedDB SHA-256 set before/after identical | Pass, PBKDF2-SHA256 300000 / AES-GCM / one mnemonic account | Pass, expected checksum-valid mnemonic | Pass, exit 1 and no mnemonic output |

One password file containing the six wallet passwords recovered all six Vaults from the same macOS-produced bundle with exit 0. Every result matched the expected checksum-valid mnemonic.

The three laboratory Profiles now use the same Coinbase test password. Each current Vault was freshly collected and verified against that password; the previous capitalization variant and an unrelated wrong password both produced no mnemonic.

All six producer/consumer directions were then repeated with Coinbase present. Mac and Linux bundles each recovered six wallets with exit 0 on both other systems. The Windows bundle recovered six wallets on macOS and Linux and returned exit 3 only because it also contains the already documented Windows Hello Trust Profile; the Coinbase record recovered successfully in both cases.

## Cross-platform bundle recovery

| Producer | Consumer | Result |
| --- | --- | --- |
| Windows AMD64 | macOS ARM64 | Inspect and recovery pass |
| Windows AMD64 | Linux AMD64 | Inspect and recovery pass |
| Linux AMD64 | macOS ARM64 | Inspect and recovery pass |
| Linux AMD64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Windows AMD64 | Inspect and recovery pass |
| macOS ARM64 | Linux AMD64 | Inspect and recovery pass |

The same `.hwd` bytes were transferred between systems; no platform conversion was performed. All six producer/consumer directions were exercised independently with OKX, Phantom, Binance, Trust, and Coinbase present in the current bundles. OKX proves that collection-time device inputs can make a device-bound Vault portable; Phantom proves that a two-layer Vault is portable when all required records are preserved together; Binance confirms direct password-encrypted keyring portability without device context; Coinbase confirms that exact IndexedDB logical records remain portable without introducing a raw database bundle format.

## 2026-10-24 re-validation on current wallet versions

The sections above were gathered between 2026-06 and 2026-07. A rebuilt macOS ARM64 lab on the then-current Chrome Web Store releases exposed defects that the fixture-only suite could not, so results are now tied explicitly to the wallet version they were observed on.

| Wallet | Collect | Recover | Finding |
| --- | --- | --- | --- |
| MetaMask | Pass | Pass | PBKDF2 600000 read from `keyMetadata`; unchanged |
| OKX Wallet | Pass | Pass | Device-derived count observed at 661791; read from the record |
| Phantom | Pass | Pass | scrypt N=4096 r=8 p=1 still correct, but not recorded by the wallet |
| Binance Wallet | Pass | Pass | Iteration count read from the record; unchanged |
| Trust Wallet | Pass | Pass after fixes | Vault count raised 20000 to 210000; StoredKey still 20000 |
| Coinbase Wallet | Pass after fix | Pass | 300000 still correct, but not recorded by the wallet |

Four defects were found and fixed, each invisible to the fixture-only suite because the fixtures asserted the same assumptions the production code made:

1. The Chrome IndexedDB directory was joined as the literal `types.IndexedDB`, so Coinbase never resolved on a real profile and was skipped without a warning. The test fixture used the same wrong literal. Chrome's directory names are now constants with a test that asserts the real on-disk paths.
2. Trust's password iteration count was hardcoded at 20000 while the record states 210000, and `Inspect` echoed the constant rather than the record. Every candidate was rejected, which is indistinguishable from a wrong password.
3. Trust encrypts its Vault under the 210000-iteration secret and its Wallet Core StoredKey under the 20000-iteration one, so one profile carries both. Established by sweeping iteration counts, digests, salts and encodings against the real StoredKey MAC until exactly one combination matched.
4. A Trust profile whose wallet was deleted and re-imported leaves `trust:vaultId` advanced while the live wallet list stays keyed by the previous id, so the decrypted Vault names a record that was never written. Captured as `testdata/trust/deleted-and-reimported.json`.

Trust's split is a finding in its own right: the Vault cost rose roughly tenfold while the StoredKey that actually holds the mnemonic stayed at 20000, so an attacker who targets the StoredKey never pays the increase.

Windows AMD64 and Linux AMD64 have not been rebuilt on the current wallet versions, and the six cross-platform directions have not been re-run since. The Windows Hello Trust boundary case has likewise not been re-checked since Trust changed its key derivation.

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
- Trust passkey-bridge preservation, shared `webauthn-platform` classification, and typed unsupported-authentication handling without misreporting a password mismatch.
- Coinbase exact IndexedDB array-key recognition, legacy `idb_cmp1` semantic ordering, V8 string-property parsing, per-account PBKDF2-SHA256/AES-GCM decryption, wrong-password authentication failure, BIP-39 checksum rejection, and source immutability.
- Collector profile discovery, isolated copy, source immutability, and cleanup.
- `.hwd` round trip, SHA-256 validation, refusal to overwrite, and temporary-file cleanup.
- Password-file candidate scheduling and partial-result aggregation.
- CLI help, version, inspect, correct-password recovery, wrong-password rejection, and usage exits.

## CFP work still pending

- Rebuild the Windows AMD64 and Linux AMD64 labs on current wallet versions.
- Re-run all six cross-platform bundle directions against those labs.
- Re-check the Windows Hello Trust boundary case on the current Trust extension.
- Convert these results into the final demo script and CFP evidence table.

The original three-wallet target is complete, Binance adds a fourth full cross-platform implementation, Trust adds a fifth password-mode implementation across all three target platforms plus a real Windows Hello boundary case, and Coinbase adds a sixth implementation with a different Chrome storage model and LevelDB record encoding. The `.hwd` v1 public record shape and core CLI remain frozen: all implementations use wallet-specific `RawVault` JSON without changing the common `VaultRecord` fields or adding a public normalized cryptographic model.

Windows ARM64 real-machine validation, formal release checksums, GoReleaser, final acknowledgements/license text, and public Git-history cleanup remain post-CFP release work.
