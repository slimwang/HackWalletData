# Version stamp, read at compile time by option_env! in version.rs.
version    := `git describe --tags --always --dirty 2>/dev/null || echo dev`
commit     := `git rev-parse --short HEAD 2>/dev/null || echo unknown`
buildDate  := `date -u +%Y-%m-%dT%H:%M:%SZ`
rustc      := `rustc --version 2>/dev/null | cut -d' ' -f2`
stamp      := "HWD_VERSION=" + version + " HWD_COMMIT=" + commit + " HWD_BUILD_DATE=" + buildDate + " HWD_RUSTC_VERSION=" + rustc
cargoHome  := env("CARGO_HOME", home_directory() / ".cargo")
rustupHome := env("RUSTUP_HOME", home_directory() / ".rustup")
rustflags  := "--remap-path-prefix=" + cargoHome + "=/cargo --remap-path-prefix=" + rustupHome + "=/rustup"
targets    := "aarch64-apple-darwin x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu"

# List available recipes.
default:
    @just --list

# Format the code.
fmt:
    cargo fmt

# Check formatting.
fmt-check:
    cargo fmt --check

# Lint with warnings denied.
lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings

# Apply clippy's automatic fixes.
lint-fix:
    cargo clippy --fix --workspace --all-targets --allow-dirty

# Run the tests.
test:
    cargo test --workspace --locked

# Rewrite the CLI output snapshots after an intended output change; review the diff.
update-snapshots:
    UPDATE_SNAPSHOTS=1 cargo test -p hwd-cli --test pipeline --locked

# Everything CI checks before a push.
verify: fmt-check lint test english deny machete

# Fail when a crate declares a dependency it never uses.
machete:
    cargo machete

# Check dependency advisories, bans, licenses, and sources.
deny:
    cargo deny check

# Fail when a tracked file holds Chinese text; the repository is English-only.
english:
    #!/usr/bin/env sh
    git grep -nP '[\x{3000}-\x{303F}\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}\x{F900}-\x{FAFF}\x{FF00}-\x{FFEF}]'
    case $? in
        0) echo "tracked files contain Chinese text" >&2; exit 1 ;;
        1) exit 0 ;;
        *) exit 2 ;;
    esac

# Build the release binary to target/release/.
build:
    {{stamp}} RUSTFLAGS="{{rustflags}}" cargo build -p hwd-cli --release --locked

# Cross-build the local distribution targets.
build-all:
    #!/usr/bin/env sh
    set -eu
    for target in {{targets}}; do
        {{stamp}} RUSTFLAGS="{{rustflags}}" cargo zigbuild -p hwd-cli --release --target "$target"
    done

# Cross-build and copy the binaries into dist/.
build-dist:
    #!/usr/bin/env sh
    set -eu
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}"
    just build-all
    mkdir -p dist
    for target in {{targets}}; do
        suffix=
        case "$target" in
            *-windows-*) suffix=.exe ;;
        esac
        cp -- "$CARGO_TARGET_DIR/$target/release/hack-wallet-data$suffix" "dist/hack-wallet-data-$target$suffix"
    done

# Build release archives and checksums into dist/release/ from the current commit.
snapshot:
    HWD_RUSTC_VERSION="{{rustc}}" goreleaser release --snapshot --clean

# Install the pinned toolchain and tools (mise reads rust-toolchain.toml and mise.toml).
install-tools:
    mise install

# Remove generated bundles and build output.
clean:
    rm -f -- ./wallet-data.hwd
    rm -rf -- ./dist
    cargo clean
