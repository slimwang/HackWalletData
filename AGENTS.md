# AGENTS.md

Repository-specific instructions for coding agents. Use HackWalletData only for authorized security research and defensive recovery.

## Project

- HackWalletData is a Go CLI for collecting, inspecting, and recovering encrypted browser-extension wallet data.
- `README.md` defines supported behavior and `docs/` contains wallet-specific research. Keep them aligned with user-visible changes.

## Toolchain and verification

- Use Go 1.27 and keep tool versions synchronized across `go.mod`, `justfile`, and CI.
- Use the `just` recipes for routine work. Run `just fmt` while iterating and `just verify` before handoff or push.
- Run `just build-all` when a change affects platform-specific or release behavior, and `just snapshot` when it changes `.goreleaser.yml`.

## Safety

- Treat browser profiles, `.hwd` bundles, passwords, and recovered wallet material as sensitive.
- Read browser source data without modifying the browser profile.
- Never put passwords or recovered mnemonics in logs, diagnostics, commits, or documentation.
- Never commit real wallet data, `*.hwd`, `recovered*.json`, or real credentials. Tests must use synthetic or deliberately public zero-value data.

## Code and repository workflow

- Keep wallet-specific behavior inside its wallet package and avoid coupling wallet implementations.
- Add focused tests for changed behavior. Do not use broad linter exclusions; every `//nolint` must identify the linter and explain the exception.
- `.gitignore` is deny-first. Add a narrow `!` rule for each new tracked file type and verify it with `git check-ignore -v`.
- Do not commit unless explicitly asked. Commit and PR titles use an imperative Conventional Commit prefix and stay within 72 characters.
