binary := "hack-wallet-data"
pkg    := "./cmd/hack-wallet-data"

# Version stamp injected via -ldflags: tag/describe, short commit, UTC date.
version   := `git describe --tags --always --dirty 2>/dev/null || echo dev`
commit    := `git rev-parse --short HEAD 2>/dev/null || echo unknown`
buildDate := `date -u +%Y-%m-%dT%H:%M:%SZ`
ldflags   := "-s -w -X main.ldflagVersion=" + version + " -X main.ldflagCommit=" + commit + " -X main.ldflagBuildDate=" + buildDate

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

# Core local gate: format check, lint, vet, race tests, and the English-only check.
verify: fmt-check lint vet test-race english

# Fail when a tracked file holds Chinese text; the repository is English-only.
english:
    #!/usr/bin/env sh
    git grep -nP '[\x{3000}-\x{303F}\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}\x{F900}-\x{FAFF}\x{FF00}-\x{FFEF}]'
    case $? in
        0) echo "tracked files contain Chinese text" >&2; exit 1 ;;
        1) exit 0 ;;
        *) exit 2 ;;
    esac

# Build the CLI.
build:
    go build -trimpath -ldflags "{{ldflags}}" -o {{binary}} {{pkg}}

# Build macOS, Windows, and Linux release binaries into dist/.
build-all:
    mkdir -p dist
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "{{ldflags}}" -o dist/{{binary}}-darwin-arm64 {{pkg}}
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "{{ldflags}}" -o dist/{{binary}}-windows-amd64.exe {{pkg}}
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "{{ldflags}}" -o dist/{{binary}}-linux-amd64 {{pkg}}

# Build release archives and checksums into dist/release/ from the current commit, as the Release workflow does.
snapshot:
    goreleaser release --snapshot --clean

# Install pinned developer tooling.
install-tools:
    go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
    go install github.com/goreleaser/goreleaser/v2@v2.19.0

# Remove generated binaries, bundles, and coverage output.
clean:
    rm -f -- ./hack-wallet-data ./wallet-data.hwd ./coverage.out ./coverage.html
    rm -rf -- ./dist
