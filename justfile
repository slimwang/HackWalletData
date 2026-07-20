default:
    @just --list

# Build the CLI.
build:
    go build -o HackWalletData ./cmd/HackWalletData

# Build macOS, Windows, and Linux binaries into dist/.
build-all:
    mkdir -p dist
    GOOS=darwin GOARCH=arm64 go build -o dist/HackWalletData-darwin-arm64 ./cmd/HackWalletData
    GOOS=windows GOARCH=amd64 go build -o dist/HackWalletData-windows-amd64.exe ./cmd/HackWalletData
    GOOS=linux GOARCH=amd64 go build -o dist/HackWalletData-linux-amd64 ./cmd/HackWalletData

# Remove generated binaries and the local Vault bundle.
clean:
    rm -f -- ./HackWalletData ./Vaults.hwd
    rm -rf -- ./dist
