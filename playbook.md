# HackWalletData Demo Playbook

This playbook covers the cross-platform build, Vault collection, and mnemonic recovery workflow for HackWalletData.

> Use this tool only on wallet data and systems that you own or are explicitly authorized to test. Recovered passwords and mnemonic phrases can grant direct control over wallet assets. Never disclose them, commit them to version control, or use the demo credentials with a real wallet.

## 1. Prerequisites

- Go 1.27 or newer, matching `go.mod`
- [`just`](https://github.com/casey/just)
- A macOS ARM64 demo environment
- A password dictionary named `passwordsDict.txt`, with one candidate password per line

Run all commands below from the project root.

## 2. Build all platform binaries

```console
just build-all
```

Expected output:

```text
mkdir -p dist
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-darwin-arm64 ./cmd/HackWalletData
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-windows-amd64.exe ./cmd/HackWalletData
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-linux-amd64 ./cmd/HackWalletData
```

This recipe is equivalent to running:

```console
mkdir -p dist
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-darwin-arm64 ./cmd/HackWalletData
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-windows-amd64.exe ./cmd/HackWalletData
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-linux-amd64 ./cmd/HackWalletData
```

After the build completes, `dist/` should contain:

```text
HackWalletData-darwin-arm64
HackWalletData-windows-amd64.exe
HackWalletData-linux-amd64
```

## 3. Collect Vaults

To collect from a dedicated test profile rather than the installed Chrome, pass `--chrome-user-data-dir`:

```console
./HackWalletData-darwin-arm64 collect --chrome-user-data-dir "$HOME/hwd-lab/chrome-profile" -o lab.hwd
```

Enter the build output directory and run the macOS ARM64 binary:

```console
cd dist
./HackWalletData-darwin-arm64
```

Running the binary without a subcommand is equivalent to running `collect`. The default output is `Vaults.hwd` in the current directory.

Expected output:

```text
wrote 6 vault(s) to Vaults.hwd
```

Confirm that the bundle was created:

```console
ls -lh Vaults.hwd
```

## 4. Recover with a password dictionary

The `recover` command requires the target `.hwd` bundle as its final positional argument. The following command omits that argument, so it only prints the usage message and exits:

```console
./HackWalletData-darwin-arm64 recover --password-file ../passwordsDict.txt
```

```text
Usage: HackWalletData recover [--password value | --password-file path] [-o result] <Vaults.hwd>
```

Use the following command instead:

```console
./HackWalletData-darwin-arm64 recover --password-file ../passwordsDict.txt Vaults.hwd
```

Expected output with the supplied test fixtures:

```json
[
  {
    "vault_id": "vault-7ab27b6b524c41b9",
    "wallet": "binance",
    "browser": "chrome",
    "profile": "Default",
    "password": "BinanceP@ssW0rd",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  },
  {
    "vault_id": "vault-83b4d2486489ced0",
    "wallet": "coinbase",
    "browser": "chrome",
    "profile": "Default",
    "password": "CoinbaseP@ssW0rd",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  },
  {
    "vault_id": "vault-bd0120b3d030e0ec",
    "wallet": "metamask",
    "browser": "chrome",
    "profile": "Default",
    "password": "metamaskP@ssW0rd",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  },
  {
    "vault_id": "vault-c355261bb3c4accf",
    "wallet": "okx",
    "browser": "chrome",
    "profile": "Default",
    "password": "OKXP@ssW0rd",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  },
  {
    "vault_id": "vault-a96a64e75b4a67c0",
    "wallet": "phantom",
    "browser": "chrome",
    "profile": "Default",
    "password": "[REDACTED]",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  },
  {
    "vault_id": "vault-28cb8608a513d48d",
    "wallet": "trust",
    "browser": "chrome",
    "profile": "Default",
    "password": "TrustWalletP@ssW0rd",
    "mnemonics": [
      "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
    ]
  }
]
```

To write the recovery results to a file:

```console
./HackWalletData-darwin-arm64 recover \
  --password-file ../passwordsDict.txt \
  -o recovered.json \
  Vaults.hwd
```

> `recovered.json` contains plaintext passwords and mnemonic phrases and must be treated as highly sensitive. Never commit it to Git. Dispose of it after the demo according to your organization's data-handling policy.

## 5. Expected recovery results

With the supplied test fixtures, recovery should return six wallets:

| Wallet | Browser | Profile | Test password |
| --- | --- | --- | --- |
| Binance | Chrome | Default | `BinanceP@ssW0rd` |
| Coinbase | Chrome | Default | `CoinbaseP@ssW0rd` |
| MetaMask | Chrome | Default | `metamaskP@ssW0rd` |
| OKX | Chrome | Default | `OKXP@ssW0rd` |
| Phantom | Chrome | Default | `[REDACTED]` |
| Trust Wallet | Chrome | Default | `TrustWalletP@ssW0rd` |

All six test wallets should recover the same mnemonic phrase:

```text
lizard cigar ski okay survey fame ticket camera raven answer tragic legend
```

These passwords and the mnemonic phrase are demo fixtures only. Do not use them with any real wallet.

## 6. Demo checklist

- [ ] The current working directory is the project root
- [ ] `go version` satisfies the project requirement
- [ ] `just build-all` completes successfully
- [ ] `dist/` contains binaries for all three target platforms
- [ ] Collection creates `dist/Vaults.hwd`
- [ ] `passwordsDict.txt` contains one candidate password per line
- [ ] The recovery command includes `Vaults.hwd` as its final argument
- [ ] The recovery result contains all six expected wallets
- [ ] Sensitive output is excluded from recordings, logs, and version control

## 7. Troubleshooting

### The command only prints `Usage`

Verify that the `.hwd` bundle is provided at the end of the recovery command:

```console
./HackWalletData-darwin-arm64 recover --password-file ../passwordsDict.txt Vaults.hwd
```

### The password dictionary cannot be found

This workflow runs the binary from `dist/`, so a dictionary stored in the project root is addressed as `../passwordsDict.txt`. Confirm that it exists:

```console
test -f ../passwordsDict.txt && echo "password file found"
```

### Not all wallets are collected

Confirm that the target wallets are installed in a supported Chrome profile and that the current user has permission to read that profile. The current release supports only the browsers, wallets, and authentication methods listed in the README.

### Check the exit code

```console
echo $?
```

| Exit code | Meaning |
| ---: | --- |
| 0 | Complete success |
| 1 | Execution failed with no valid result |
| 2 | Command-line usage error |
| 3 | Partial success with a valid result produced |
