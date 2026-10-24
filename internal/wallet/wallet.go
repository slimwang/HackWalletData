// Package wallet is the registry of browser-extension wallets this build supports.
package wallet

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/slimwang/HackWalletData/internal/types"
	"github.com/slimwang/HackWalletData/internal/wallet/binance"
	"github.com/slimwang/HackWalletData/internal/wallet/coinbase"
	"github.com/slimwang/HackWalletData/internal/wallet/metamask"
	"github.com/slimwang/HackWalletData/internal/wallet/okx"
	"github.com/slimwang/HackWalletData/internal/wallet/phantom"
	"github.com/slimwang/HackWalletData/internal/wallet/trust"
)

// Wallet is one supported wallet: where its Vault lives in the browser, and how
// to extract, inspect, and recover it. Implementations live in the wallet's own
// package and never reference another wallet.
type Wallet interface {
	Name() string
	ExtensionID() string
	Storage() types.StorageKind

	// Extract reads Vault records from a copied LevelDB directory.
	Extract(levelDBDir, browser, profile string) ([]types.VaultRecord, []types.Warning, error)

	// Inspect parses a raw Vault into a wallet-specific summary without decrypting it.
	Inspect(raw json.RawMessage) (any, error)

	// Recover returns checksum-valid mnemonics, or types.ErrCandidateRejected
	// when the password is wrong.
	Recover(raw json.RawMessage, password string) ([]string, error)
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
