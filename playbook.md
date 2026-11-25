# HackWalletData Demo Playbook

This playbook covers the cross-platform build, vault collection, inspection, and mnemonic recovery workflow for HackWalletData.

> Use this tool only on wallet data and systems that you own or are explicitly authorized to test. Recovered mnemonic phrases grant direct control over wallet assets. Never disclose them, commit them to version control, or use the demo credentials with a real wallet.

## 1. Prerequisites

- Go 1.27 or newer, matching `go.mod`
- [`just`](https://github.com/casey/just)
- A macOS ARM64 demo environment
- A password dictionary with one candidate password per line, kept outside the repository so no demo password is ever committed; the commands below read its path from `PASSWORDS`, for example `export PASSWORDS=~/hwd-lab/passwordsDict.txt`

Run all commands below from the project root.

## 2. Build all platform binaries

```console
just build-all
```

The recipe cross-compiles with `-trimpath` and stamps the version, commit, and build date from git. After it completes, `dist/` should contain:

```text
hack-wallet-data-darwin-arm64
hack-wallet-data-windows-amd64.exe
hack-wallet-data-linux-amd64
```

## 3. Collect vaults

Enter the build output directory and archive the installed Chrome:

```console
cd dist
./hack-wallet-data-darwin-arm64 archive
```

To collect a dedicated test profile instead of the installed Chrome, name the browser and its user data directory:

```console
./hack-wallet-data-darwin-arm64 archive -b chrome -p "$HOME/hwd-lab/chrome-profile"
```

The bundle is written to `wallet-data.hwd` in the current directory; `-o` chooses another path. An existing file is never overwritten. Running the binary without a subcommand prints help.

Expected output on stderr, ending with one summary row per profile and wallet:

```text
[INF] Extracting Chrome...
[INF] Archived 6 vault(s) to wallet-data.hwd
Browser  Profile  Wallet    Result  Vaults  Detail
chrome   Default  binance   ok      1
chrome   Default  coinbase  ok      1
chrome   Default  metamask  ok      1
chrome   Default  okx       ok      1
chrome   Default  phantom   ok      1
chrome   Default  trust     ok      1
```

## 4. Inspect the bundle

```console
./hack-wallet-data-darwin-arm64 inspect wallet-data.hwd
```

`inspect` needs no password. It prints one row per key derivation: each vault's wallet and authentication, then the algorithm, its cost, and whether that cost was `recorded`, a `default`, or `assumed`. Add `--json` for the full report, including each layer's cipher.

## 5. Recover with a password dictionary

```console
./hack-wallet-data-darwin-arm64 restore wallet-data.hwd --password-file "$PASSWORDS"
```

The bundle is the one positional argument. Expected output:

```text
[INF] wrote 6 recovered mnemonic(s) to results
```

The mnemonics are written to `results/mnemonic.json`, created owner-only; `-d` chooses another directory and `-f csv` writes `mnemonic.csv` instead. The matched password is never written. With the supplied test fixtures, the file holds one row per wallet:

```json
[
  {
    "vault_id": "vault-…",
    "wallet": "binance",
    "browser": "chrome",
    "profile": "Default",
    "mnemonic": "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
  }
]
```

> `results/mnemonic.json` contains plaintext mnemonic phrases and must be treated as highly sensitive. Never commit it to Git. Dispose of it after the demo according to your organization's data-handling policy.

## 6. Expected recovery results

With the supplied test fixtures, recovery should return six wallets:

| Wallet | Browser | Profile | Test password |
| --- | --- | --- | --- |
| Binance | Chrome | Default | `BinanceP@ssW0rd` |
| Coinbase | Chrome | Default | `CoinbaseP@ssW0rd` |
| MetaMask | Chrome | Default | `metamaskP@ssW0rd` |
| OKX | Chrome | Default | `OKXP@ssW0rd` |
| Phantom | Chrome | Default | `PhantomLab#2026` |
| Trust Wallet | Chrome | Default | `TrustWalletP@ssW0rd` |

Phantom rejects passwords that read as "password" even in leetspeak, so its demo password breaks the pattern of the others.

All six test wallets should recover the same mnemonic phrase:

```text
lizard cigar ski okay survey fame ticket camera raven answer tragic legend
```

These passwords and the mnemonic phrase are demo fixtures only. Do not use them with any real wallet.

## 7. Demo checklist

- [ ] The current working directory is the project root
- [ ] `go version` satisfies the project requirement
- [ ] `just build-all` completes successfully
- [ ] `dist/` contains binaries for all three target platforms
- [ ] `archive` prints six `ok` rows and creates `dist/wallet-data.hwd`
- [ ] `inspect` describes six vaults
- [ ] `PASSWORDS` names a dictionary outside the repository, with one candidate password per line
- [ ] `restore` writes `results/mnemonic.json` with all six expected wallets
- [ ] Sensitive output is excluded from recordings, logs, and version control

## 8. Troubleshooting

### `restore needs exactly one <bundle.hwd>`

The bundle is missing from the command. Pass it as the positional argument:

```console
./hack-wallet-data-darwin-arm64 restore wallet-data.hwd --password-file "$PASSWORDS"
```

### `output file already exists`

`archive` never overwrites a bundle and `restore` never overwrites a result. Move the old file aside, or pass `-o` to `archive` or `-d` to `restore`.

### The password dictionary cannot be found

`PASSWORDS` must name the dictionary, which lives outside the repository. Confirm that it exists:

```console
test -f "$PASSWORDS" && echo "password file found"
```

### Not all wallets are collected

Read the summary table `archive` prints. `absent` means the extension keeps no storage in that profile, or storage without a wallet in it; `error` carries the reason in its `Detail` column. The current release supports only the browsers, wallets, and authentication methods listed in the README.

### Check the exit code

```console
echo $?
```

| Exit code | Meaning |
| --: | --- |
| 0 | Complete success |
| 1 | Execution failed with no valid result |
| 2 | Command-line usage error |
| 3 | Partial success with a valid result produced |
