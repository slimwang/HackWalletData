# HackWalletData Lab Playbook

This playbook builds a test lab from nothing and runs HackWalletData against it end to end. You build and test the tool, install six wallets in an isolated Chrome profile, and import one public test mnemonic into every one of them, each under its own password. Then HackWalletData collects, inspects, and recovers all six. A pass recovers the same phrase from all six wallets. The [README](README.md) is the command reference; this file is the procedure.

> **Lab rules.** The lab mnemonic and passwords in step 5 are public test values: anyone can take what is sent to their addresses. Never fund the lab wallets, ignore any token or NFT they show, and never use these values outside the lab. Run the lab in a Chrome profile that serves nothing else, and keep bundles and results out of the repository.

| Phase | Steps |
| --- | --- |
| Prepare the tool and an isolated Chrome | [1–3](#1-build-and-test) |
| Set up all six wallets: install them, then import the lab mnemonic into each with its own password | [4–6](#4-install-the-six-wallets) |
| Recover all six with HackWalletData: archive, inspect, restore, verify | [7–10](#7-archive) |
| When needed: clean up and rerun, other platforms, troubleshooting | [11–13](#11-clean-up-and-rerun) |

Steps 1–6 set up the lab once. Steps 7–10 are the run you repeat, and the part to show in a live demo.

## 1. Build and test

You need Google Chrome, git, [mise](https://mise.jdx.dev), [just](https://just.systems), and `jq` for step 10.

```console
git clone https://github.com/slimwang/HackWalletData
cd HackWalletData
mise install
just verify
just build
export HWD="$PWD/target/release/hack-wallet-data"
"$HWD" version
```

`mise install` installs the pinned Rust toolchain and tools. `just verify` runs what CI checks: formatting, clippy, the test suite, the English-only check, cargo-deny, and cargo-machete. `version` names the commit you built, with `-dirty` when the tree has local changes:

```text
hack-wallet-data 4cccf3c
commit:   4cccf3c
built:    2026-11-30T…Z
rustc:    1.99.1
platform: darwin/arm64
bundle:   schema v1
```

## 2. Create the lab directory

```console
export LAB="$HOME/hwd-lab"
export PASSWORDS="$LAB/passwordsDict.txt"
mkdir -p "$LAB/chrome-profile" "$LAB/runs"
chmod 700 "$LAB"
```

| Path                     | Holds                                            |
| ------------------------ | ------------------------------------------------ |
| `$LAB/chrome-profile/`   | The lab Chrome's user-data dir                   |
| `$LAB/passwordsDict.txt` | The password dictionary `restore` reads (step 5) |
| `$LAB/runs/`             | The bundle and results of the current run        |

In every new shell, export `HWD`, `LAB`, and `PASSWORDS` again, and `cd "$LAB/runs"` before steps 8–10.

## 3. Start an isolated Chrome

Never test against your daily Chrome: `archive` would read every profile in it and pull personal data into the bundle. Start a separate Chrome on the lab directory:

```console
# macOS
open -na "Google Chrome" --args --user-data-dir="$LAB/chrome-profile"

# Linux
google-chrome --user-data-dir="$LAB/chrome-profile" &
```

```powershell
# Windows (PowerShell)
Start-Process chrome "--user-data-dir=$env:USERPROFILE\hwd-lab\chrome-profile"
```

Skip Chrome sign-in and sync. Start the lab Chrome with this command every time; `chrome://version` should show a Profile Path inside `chrome-profile`.

## 4. Install the six wallets

In the lab Chrome, open each store page and choose **Add to Chrome**:

| Wallet | Chrome Web Store |
| --- | --- |
| MetaMask | [`nkbihfbeogaeaoehlefnkodbefgpgknn`](https://chromewebstore.google.com/detail/nkbihfbeogaeaoehlefnkodbefgpgknn) |
| OKX Wallet | [`mcohilncbfahbmgdjkbpemcciiolgcge`](https://chromewebstore.google.com/detail/mcohilncbfahbmgdjkbpemcciiolgcge) |
| Phantom | [`bfnaelmomeimhlpmgjnjophhpkkoljpa`](https://chromewebstore.google.com/detail/bfnaelmomeimhlpmgjnjophhpkkoljpa) |
| Binance Wallet | [`cadiboklkpojfamcoggejbbdjcoiljjk`](https://chromewebstore.google.com/detail/cadiboklkpojfamcoggejbbdjcoiljjk) |
| Trust Wallet | [`egjidjbpglichdcondbcbdnbeeppgdph`](https://chromewebstore.google.com/detail/egjidjbpglichdcondbcbdnbeeppgdph) |
| Coinbase Wallet | [`hnfanknocfeofbddgcijnmhnfnkdnaad`](https://chromewebstore.google.com/detail/hnfanknocfeofbddgcijnmhnfnkdnaad) |

The README's [Supported](README.md#supported) table lists the extension versions the lab last passed with. Chrome updates extensions on its own; if a newer version fails, see [Wallet version drift](README.md#wallet-version-drift).

## 5. Lab credentials

All six wallets get the same mnemonic and each its own password. One phrase makes the six results comparable, and distinct passwords make each match prove that wallet's own unlock path.

The lab mnemonic is a test phrase created for this lab and published here on purpose; its wallets hold nothing and never will:

```text
lizard cigar ski okay survey fame ticket camera raven answer tragic legend
```

Its first Ethereum account is `0x929988476A1a4481a8d9Ebf4915e64836751F7E5`, so a wallet that shows that address imported the phrase correctly.

| Wallet          | Lab password          |
| --------------- | --------------------- |
| MetaMask        | `metamaskP@ssW0rd`    |
| OKX Wallet      | `OKXP@ssW0rd`         |
| Phantom         | `PhantomLab#2026`     |
| Binance Wallet  | `BinanceP@ssW0rd`     |
| Trust Wallet    | `TrustWalletP@ssW0rd` |
| Coinbase Wallet | `CoinbaseP@ssW0rd`    |

Type them exactly: case matters, so MetaMask's starts with a lowercase `m` and Coinbase's has a lowercase `b`. Phantom rejects any password that reads as "password", even in leetspeak such as `P@ssW0rd`, so its password breaks the pattern of the others. Write the six into the dictionary `restore` reads; the single quotes keep the shell from treating `#` as special:

```console
printf '%s\n' 'metamaskP@ssW0rd' 'OKXP@ssW0rd' 'PhantomLab#2026' \
  'BinanceP@ssW0rd' 'TrustWalletP@ssW0rd' 'CoinbaseP@ssW0rd' > "$PASSWORDS"
chmod 600 "$PASSWORDS"
```

The dictionary holds one candidate per line, used exactly as written: spaces and case count, blank lines and repeats are skipped, and Windows line endings are fine. `restore` tries every candidate against every vault, so order does not matter, and each extra decoy costs one more key derivation per vault.

To run the lab with a phrase of your own instead, generate one that will never hold funds and keep it and your passwords outside the repository. Suppress stdout in step 9 and use the comparison in step 10 that does not print the phrase.

## 6. Import the lab mnemonic into all six wallets

Do this for every wallet from step 4. `archive` collects only the wallets that hold a vault, so a wallet skipped here is missing from every later step. MetaMask is spelled out click by click; the other five follow the same pattern.

### MetaMask, step by step

The labels below are from MetaMask 13.53 and change between versions; choose the closest match.

1. In the lab Chrome, click the puzzle-piece icon in the toolbar, then **MetaMask**. Its welcome page opens in a new tab.
2. Agree to the terms and choose **I have an existing wallet**.
3. Choose **Import using Secret Recovery Phrase**. Do not sign in with Google or Apple.
4. Paste the lab mnemonic into the first box; MetaMask fills all 12 boxes. Continue.
5. On **Create password**, enter `metamaskP@ssW0rd` in both fields, tick the box saying MetaMask cannot recover this password, and continue.
6. Decline the optional analytics, then finish the remaining screens until the wallet opens.
7. Check the address under **Account 1**: it starts with `0x9299` and ends with `F7E5`. Any other address means the phrase went in wrong; reset the wallet (step 11) and import it again.

### OKX, Phantom, Binance, Trust, and Coinbase

Repeat the pattern for each of the five:

1. Click the wallet's icon and choose the option to import or restore an existing wallet with a recovery or seed phrase. Do not create a new wallet, and do not use a social sign-in, a hardware wallet, or a keyless (MPC) option.
2. Paste the lab mnemonic.
3. Set the wallet's password from the table in step 5, exactly as written. Some wallets ask for it before the phrase; the order does not matter.
4. Finish onboarding until the wallet shows its home screen.
5. Decline optional unlock methods such as biometrics, passkeys, and Windows Hello.

Two of them need extra care:

- **OKX** mixes facts about the machine (its operating system and CPU model) into the vault key, and `archive` records them from the host it runs on. On Windows, `archive` reads the same `ProcessorNameString` registry value that Chrome reports to the extension. On Linux, it follows Chromium's `/proc/cpuinfo` model name lookup, which can return an empty string on ARM64 guests. Configure OKX on the machine where you will run `archive`. A profile copied to another machine and archived there may not unlock.
- **Trust** offers Windows Hello on Windows. A vault bound to it shows `webauthn-platform` in `inspect` and cannot be recovered with a password.

When all six are done, every wallet in the lab Chrome holds the lab mnemonic under its own password.

## 7. Archive

```console
cd "$LAB/runs"
"$HWD" archive -b chrome -p "$LAB/chrome-profile" -o lab.hwd
```

`archive` collects all six wallets in one pass, and the lab Chrome may stay open. Expected output, on stderr, with exit code 0:

```text
[INF] archived 6 vault(s) to lab.hwd
Browser  Profile  Wallet    Result  Vaults  Detail
chrome   Default  binance   ok      1
chrome   Default  coinbase  ok      1
chrome   Default  metamask  ok      1
chrome   Default  okx       ok      1
chrome   Default  phantom   ok      1
chrome   Default  trust     ok      1
```

Six `ok` rows mean all six wallets hold a vault; a wallet skipped in step 6 reads `absent`. `-p "$LAB/chrome-profile/Default"` archives that one profile and yields the same vaults. Without `-b chrome -p …`, `archive` reads your daily Chrome instead.

## 8. Inspect

```console
"$HWD" inspect lab.hwd
```

Expected output; your vault IDs differ:

```text
schema v1 · 6 vault(s) · 4cccf3c
vault-…  binance  binance-keyring-vault-v1  password  [vault]
vault-…  coinbase  coinbase-indexeddb-secrets-v1  password  [secret]
vault-…  metamask  metamask-keyring-controller-vault-v1  password  [vault]
vault-…  okx  okx-keyring-controller-v2  password  [vault]
vault-…  phantom  phantom-encrypted-storage-v1  password  [master_key, seed]
vault-…  trust  trust-wallet-extension-v2  password  [unlock_secret, vault, stored_key:…]
```

All six must read `password`. `"$HWD" inspect lab.hwd --json` adds each layer's key derivation. The lab read these values on 2026-11-30; a change after a wallet update is the first sign of version drift:

| Wallet | Layer: key derivation, cost, source |
| --- | --- |
| binance | vault: PBKDF2-SHA256, 600,000, recorded |
| coinbase | secret: PBKDF2-SHA256, 300,000, assumed |
| metamask | vault: PBKDF2-SHA256, 600,000, recorded |
| okx | vault: PBKDF2-SHA256, recorded; OKX picks the count per vault |
| phantom | master_key and seed: scrypt N=4096, assumed |
| trust | unlock_secret: PBKDF2-SHA512, 210,000, recorded; vault: PBKDF2-SHA256, 10,000, assumed; stored_key: scrypt N=16384, recorded |

## 9. Restore

```console
"$HWD" restore lab.hwd --password-file "$PASSWORDS"
```

Each successful recovery prints the matched password and mnemonic to stdout immediately. Expect six such blocks and a summary on stderr, with exit code 0. The secrets below are placeholders:

```text
binance/vault-…
  Password: "<matched password>"
  Mnemonic: <recovered phrase>
…
[INF] wrote 6 recovered mnemonic(s) to results
[INF] restore summary: 6 vault(s) recovered; 0 failed
```

`results/mnemonic.json` has one entry per recovered phrase: vault ID, wallet, browser, profile, mnemonic, and matched password. The file is owner-only on Unix. `-f csv` writes `mnemonic.csv` without the password field, and `-d` picks another directory.

If you have several bundles in the working directory, run `"$HWD" restore --password-file "$PASSWORDS"` to restore them in one run. In this mode, the result for `lab.hwd` is `results/lab/mnemonic.json`.

Keep stdout and the result file private. If using your own test values, append `> /dev/null` (or `> $null` in PowerShell) to suppress the plaintext stdout while keeping the result file and stderr summary.

## 10. Verify the result

```console
jq -r '[.[].wallet] | sort | join(" ")' results/mnemonic.json
jq -r '.[].mnemonic' results/mnemonic.json | sort -u
```

A pass prints all six wallets and exactly one phrase, the lab mnemonic:

```text
binance coinbase metamask okx phantom trust
lizard cigar ski okay survey fame ticket camera raven answer tragic legend
```

The lab mnemonic is public. With a phrase of your own, suppress stdout in step 9, keep the phrase alone on one line in `$LAB/mnemonic.txt`, and use this comparison instead of printing it:

```console
[ "$(jq -r '.[].mnemonic' results/mnemonic.json | sort -u)" = "$(cat "$LAB/mnemonic.txt")" ] && echo match || echo MISMATCH
```

## 11. Clean up and rerun

```console
command rm -rf "$LAB/runs/lab.hwd" "$LAB/runs/results"
```

`command rm` bypasses an alias such as `rm=trash`, which would leave the bundle and plaintext results in the Trash. `archive` and `restore` never overwrite their output, so clear `runs/` before the next run, which starts at step 7. Keep the lab profile.

To redo one wallet, quit the lab Chrome, delete that wallet's storage, and start the lab Chrome again. The extension stays installed and opens its onboarding from the start. Use the ID from step 4:

```console
id=nkbihfbeogaeaoehlefnkodbefgpgknn
command rm -rf "$LAB/chrome-profile/Default/Local Extension Settings/$id"
find "$LAB/chrome-profile/Default/IndexedDB" -maxdepth 1 -name "chrome-extension_${id}_*" -exec rm -rf {} +
```

## 12. Other platforms

A bundle is portable: archive on one platform, then inspect and restore it on any other. Copy it byte for byte, for example with `scp` or a USB drive, never through a tool that rewrites it. To test every direction, archive on each platform and restore each bundle on the others.

On a Mac, `just build-dist` cross-builds four binaries into `dist/`. Both Linux binaries are statically linked with musl. You can also run `just build` on the Linux host.

- For **Linux amd64** (`x86_64` from `uname -m`), copy `dist/hack-wallet-data-x86_64-unknown-linux-musl`.
- For **Linux arm64** (`aarch64` from `uname -m`), copy `dist/hack-wallet-data-aarch64-unknown-linux-musl`.
- For **Windows amd64**, copy `dist/hack-wallet-data-x86_64-pc-windows-gnu.exe` to the Windows host as `hack-wallet-data.exe` and run the lab commands in PowerShell.

```powershell
$LAB = "$env:USERPROFILE\hwd-lab"
.\hack-wallet-data.exe archive -b chrome -p "$LAB\chrome-profile" -o lab.hwd
.\hack-wallet-data.exe inspect lab.hwd
.\hack-wallet-data.exe restore lab.hwd --password-file "$LAB\passwordsDict.txt"
```

Configure OKX on the machine that runs `archive` (step 6). So far the Rust build has passed this playbook on macOS arm64 only; when you run it on Linux or Windows, record the result in the README's [Supported](README.md#supported) section.

## 13. Troubleshooting

| Message or symptom | Cause | Fix |
| --- | --- | --- |
| `error: the following required arguments were not provided: <bundle.hwd>` | `inspect` or `restore` was given no bundle | Pass the bundle path |
| `error: the following required arguments were not provided: --browser <BROWSER>` | `-p` without `-b` | Add `-b chrome` |
| `[ERR] output file already exists: …` | `archive` and `restore` never overwrite | Clear `runs/` (step 11), or pass `-o` or `-d` |
| `[ERR] password is required; use --password or --password-file when stdin is not a terminal` | No password flag in a script or pipe | Pass `--password-file "$PASSWORDS"` |
| `[ERR] password file contains no candidates` | The dictionary is empty | Write the passwords (step 5) |
| An `absent` row in the `archive` summary | No wallet storage in that profile, or storage without a vault | Import the mnemonic into that wallet (step 6); check that `-p` matches the Profile Path in `chrome://version` |
| An `error` or `partial` row; exit code 3 | The `Detail` column gives the reason | Fix that wallet, clear `runs/`, and archive again |
| `[WRN] <wallet>/vault-… was not recovered: no candidate matched` | The wallet's password is not in the dictionary exactly as set, or the wallet changed a key-derivation parameter | Compare the dictionary with the table in step 5 (case, spaces, keyboard layout); compare `inspect --json` with step 8 |
| The same warning for OKX, with a note about the machine | The profile was archived on a machine other than the one OKX was configured on | Archive on the machine where OKX was set up |
| `webauthn-platform` in `inspect` | The wallet unlocks with the operating system's authenticator, such as Windows Hello | Redo that wallet with a password only (step 11) |

`echo $?` prints the exit code of the last command; the README lists [what each code means](README.md#exit-codes).

## Checklist

- [ ] `just verify` passes, and `"$HWD" version` names the commit under test
- [ ] The lab Chrome runs on `$LAB/chrome-profile`, not the daily profile
- [ ] All six wallets hold the lab mnemonic, each under its own lab password, with no biometric or passkey unlock
- [ ] MetaMask's Account 1 is `0x9299…F7E5`
- [ ] `archive` exits 0 with six `ok` rows
- [ ] `inspect` lists six `password` vaults
- [ ] `restore` exits 0, reports six vaults recovered and zero failed, and saves each matched password in the JSON result
- [ ] Step 10 prints all six wallets and the lab mnemonic once
- [ ] The bundle and results are deleted, and the lab wallets hold no funds
