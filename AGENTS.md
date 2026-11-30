# AGENTS.md

Repository-specific instructions for coding agents. Use HackWalletData only for authorized security research and defensive recovery.

## Project

- HackWalletData is a Rust CLI for collecting, inspecting, and recovering encrypted browser-extension wallet data.
- The workspace is three crates: `hwd-core` (bundle, storage, crypto, recovery), `hwd-wallets` (one module per wallet), and `hwd-cli` (the `hack-wallet-data` binary and its app layer).
- CLI concerns — argument parsing, password files, result export — stay in `hwd-cli`; `hwd-core` and `hwd-wallets` do not depend on clap.
- `README.md` defines supported behavior; keep it aligned with user-visible changes.
- `playbook.md` is the end-to-end lab procedure, from wallet setup to verified recovery; keep its commands and expected output aligned with the CLI.

## Toolchain and verification

- Use the Rust toolchain pinned in `rust-toolchain.toml` (install it and the tools with `mise install`), and keep versions synchronized across `rust-toolchain.toml`, `mise.toml`, `justfile`, and CI.
- Use the `just` recipes for routine work. Run `just fmt` while iterating and `just verify` before handoff or push.
- Run `just build-all` when a change affects platform-specific or release behavior, and `just snapshot` when it changes `.goreleaser.yml`.
- `crates/hwd-cli/tests/pipeline.rs` runs the binary end to end over a fake Chrome profile, pins `--help` and command output in `tests/snapshots/`, and checks that `restore` emits matched passwords and mnemonics only in its intended results, never in diagnostics. After an intended output change, run `just update-snapshots` and review the diff; never regenerate snapshots to silence an unexpected one.

## Safety

- Treat browser profiles, `.hwd` bundles, passwords, and recovered wallet material as sensitive.
- Read browser source data without modifying the browser profile.
- Never put passwords or recovered mnemonics in logs, diagnostics, commits, or documentation. The one exception is the lab vector in `playbook.md`: the mnemonic and six passwords of the zero-value lab wallets, published there on purpose. Never add any other phrase or password to documentation, and never fund the lab wallets.
- Never commit real wallet data, `*.hwd`, `recovered*.json`, or real credentials. Tests must use synthetic or deliberately public zero-value data.

## Code and repository workflow

- Keep wallet-specific behavior inside its wallet module and avoid coupling wallet implementations.
- A wallet's `WalletSpec` lists the vault formats it reads; when an extension changes how it stores a vault, add a format and its parser rather than changing what an existing format means. Make DTO fields required unless an older extension or bundle omits them, and label a KDF parameter not read from the record `ParamSource::Default` or `ParamSource::Assumed`.
- Add focused tests for changed behavior. Do not use broad lint exclusions; every `#[allow]` or `#[expect]` must name the lint and explain the exception.
- `.gitignore` is deny-first. Add a narrow `!` rule for each new tracked file type and verify it with `git check-ignore -v`.
- Do not commit unless explicitly asked. Commit and PR titles use an imperative Conventional Commit prefix and stay within 72 characters.
