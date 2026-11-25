# Trust Wallet test data

Fixtures captured from real Trust Wallet profiles, kept so a behaviour that only
appears on a real machine can be reproduced in CI.

Everything here is deliberately public, zero-value material:

- the mnemonic is the project's demo phrase, recorded in `notes.md`, and its
  wallets have never been funded;
- the passwords are the project's demo passwords;
- no file carries a real user's wallet, key, or credential.

Nothing in this directory is sensitive, and nothing here may ever become
sensitive. Capture a new fixture only from a lab profile built on the demo
mnemonic, and strip any entry recovery does not need.

## deleted-and-reimported.json

Trust Wallet 2026 extension, macOS ARM64, captured 2026-10-24. Password:
`TrustWalletP@ssW0rd`.

A profile where a wallet was deleted and the demo mnemonic re-imported.
`trust:vaultId` advanced to `61e1beb4-…`, and the decrypted `trust:vault` names
`trust:wallets:61e1beb4-…`, but that entry was never written: the live wallet
list is still keyed `trust:wallets:99a52e69-…` and holds the current StoredKey
`44f6dafc-…`. Recovery used to fail outright on this shape.

The capture also shows Trust splitting its PBKDF2 work: `trust:pbkdf2` records
210000 iterations for the Vault while the Wallet Core StoredKey is encrypted
under the 20000-iteration secret.

`trust:store` is not here, as it is in no bundle: it is 280 KB of application
state that can carry machine identifiers. Recovery needs only whether it names a
passkey, which the extractor records as `passkey_active`; this capture predates
that field, so its absence reads as unknown and the wallet unlocks by password.
Each StoredKey keeps only `id`, `type`, and `crypto`, as the extractor does:
`activeAccounts` listed every address and extended public key the wallet
derived.
