// Package wallet is the registry of browser-extension wallets this build supports.
package wallet

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/coinbase"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/okx"
	"github.com/slimwang/hackwalletdata/internal/wallet/phantom"
	"github.com/slimwang/hackwalletdata/internal/wallet/trust"
)

// Wallet is one supported browser-extension wallet: where it keeps its vault, and how to read and parse it.
// Each wallet package implements it without referring to any other wallet.
type Wallet interface {
	Name() string
	ExtensionID() string
	Storage() vault.StorageKind
	Format() string // the format every vault record of this wallet carries

	// Extract reads the raw vaults from a copy of the extension's storage. Records it found but could not read
	// come back in skipped, beside the vaults it could; storage that holds no vault is vault.ErrNone.
	Extract(db *leveldb.DB) (vaults []json.RawMessage, skipped []error, err error)

	// Parse decodes a raw vault without a password.
	Parse(raw json.RawMessage) (vault.Encrypted, error)
}

// registry is ordered by name so command output is stable.
var registry = []Wallet{
	binance.Wallet{},
	coinbase.Wallet{},
	metamask.Wallet{},
	okx.Wallet{},
	phantom.Wallet{},
	trust.Wallet{},
}

// All returns every supported wallet.
func All() []Wallet {
	return slices.Clone(registry)
}

// Lookup finds a wallet by name.
func Lookup(name string) (Wallet, bool) {
	for _, supported := range registry {
		if supported.Name() == name {
			return supported, true
		}
	}
	return nil, false
}

// Names returns a pipe-separated list of wallet names for CLI help text.
func Names() string {
	names := make([]string, len(registry))
	for i, supported := range registry {
		names[i] = supported.Name()
	}
	return strings.Join(names, "|")
}
