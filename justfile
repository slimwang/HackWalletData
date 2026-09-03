# List available recipes.
default:
    @just --list

# Format code (gofumpt + goimports via golangci-lint).
fmt:
    golangci-lint fmt

# Verify formatting without writing changes.
fmt-check:
    golangci-lint fmt --diff

# Run linters.
lint:
    golangci-lint run

# Auto-fix lint issues where possible.
lint-fix:
    golangci-lint run --fix

# Run go vet.
vet:
    go vet ./...

# Run tests.
test:
    go test ./...

# Run tests with the race detector and coverage.
test-race:
    go test -race -covermode=atomic -coverprofile=coverage.out ./...

# Open an HTML coverage report.
cover: test-race
    go tool cover -html=coverage.out -o coverage.html

# Tidy module dependencies.
tidy:
    go mod tidy

# Core local gate: format check, lint, vet, and race tests.
verify: fmt-check lint vet test-race

# Build the CLI.
build:
    go build -trimpath -o HackWalletData ./cmd/HackWalletData

# Build macOS, Windows, and Linux release binaries into dist/.
build-all:
    mkdir -p dist
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-darwin-arm64 ./cmd/HackWalletData
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-windows-amd64.exe ./cmd/HackWalletData
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/HackWalletData-linux-amd64 ./cmd/HackWalletData

# Install pinned developer tooling.
install-tools:
    go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2

# Remove generated binaries, bundles, and coverage output.
clean:
    rm -f -- ./HackWalletData ./Vaults.hwd ./coverage.out ./coverage.html
    rm -rf -- ./dist
